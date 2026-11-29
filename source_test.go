package traefik_geoblock_localdb

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fakeServer serves files by path and counts requests.
type fakeServer struct {
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int
}

func (f *fakeServer) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[req.URL.Path]++
	if req.Header.Get("User-Agent") != userAgent {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	b, ok := f.files[req.URL.Path]
	if !ok {
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	if req.Header.Get("If-None-Match") == `"v1"` {
		rw.WriteHeader(http.StatusNotModified)
		return
	}
	rw.Header().Set("ETag", `"v1"`)
	_, _ = rw.Write(b)
}

func (f *fakeServer) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

func newFake(t *testing.T, files map[string][]byte) (*fakeServer, *httptest.Server) {
	f := &fakeServer{files: files, hits: map[string]int{}}
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func testDownloadSource(t *testing.T, srv *httptest.Server, path string, now time.Time) *dbSource {
	s := newSource(sourceConfig{
		URL:       srv.URL + path,
		CacheDir:  t.TempDir(),
		Interval:  24 * time.Hour,
		MaxDBSize: 64 << 20,
	})
	s.client.Transport = srv.Client().Transport
	s.now = func() time.Time { return now }
	return s
}

func country(t *testing.T, s *dbSource, ip string) string {
	t.Helper()
	db := s.current()
	if db == nil {
		t.Fatal("no database loaded")
	}
	c, err := db.lookupCountry(netip.MustParseAddr(ip))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDownloadMonthlyWithFallback(t *testing.T) {
	db := gz(t, buildTestMMDB(t, testEntries, 24))
	f, srv := newFake(t, map[string][]byte{"/db-2026-10.mmdb.gz": db})
	now := time.Date(2026, 11, 1, 3, 0, 0, 0, time.UTC)
	s := testDownloadSource(t, srv, "/db-{YYYY}-{MM}.mmdb.gz", now)

	// November is not published yet: falls back to October and rechecks soon.
	if wait := s.update(context.Background()); wait != 24*time.Hour {
		t.Errorf("wait = %v", wait)
	}
	if got := country(t, s, "5.1.1.1"); got != "DE" {
		t.Errorf("country = %q", got)
	}
	if f.count("/db-2026-11.mmdb.gz") != 1 || f.count("/db-2026-10.mmdb.gz") != 1 {
		t.Errorf("unexpected requests: %v", f.hits)
	}

	// A restart within the interval loads the cache and makes no request.
	s2 := testDownloadSource(t, srv, "/db-{YYYY}-{MM}.mmdb.gz", now.Add(time.Hour))
	s2.cfg.CacheDir = s.cfg.CacheDir
	cached, _, err := s2.loadCache()
	if err != nil || cached == nil {
		t.Fatalf("loadCache: %v", err)
	}
	s2.set(cached)
	if wait := s2.update(context.Background()); wait != 23*time.Hour {
		t.Errorf("wait after restart = %v, want 23h", wait)
	}
	if f.count("/db-2026-10.mmdb.gz") != 1 {
		t.Errorf("cache was not reused: %v", f.hits)
	}

	// Next day: November is out and gets installed; October is not asked
	// for again.
	f.mu.Lock()
	f.files["/db-2026-11.mmdb.gz"] = gz(t, buildTestMMDB(t, []testEntry{
		{prefix: "1.1.1.0/24", country: "AU"},
		{prefix: "5.0.0.0/8", country: "AT"},
		{prefix: "8.8.8.0/24", country: "US"},
	}, 24))
	f.mu.Unlock()
	s2.now = func() time.Time { return now.Add(25 * time.Hour) }
	s2.update(context.Background())
	if got := country(t, s2, "5.1.1.1"); got != "AT" {
		t.Errorf("after update country = %q, want AT", got)
	}

	// Month-stamped files never change, so a later check makes no request.
	s2.now = func() time.Time { return now.Add(50 * time.Hour) }
	s2.update(context.Background())
	if f.count("/db-2026-11.mmdb.gz") != 2 {
		t.Errorf("month-stamped file fetched again: %v", f.hits)
	}
}

func TestConditionalRequestForFixedURL(t *testing.T) {
	f, srv := newFake(t, map[string][]byte{"/latest.mmdb": buildTestMMDB(t, testEntries, 28)})
	now := time.Date(2026, 5, 5, 0, 0, 0, 0, time.UTC)
	s := testDownloadSource(t, srv, "/latest.mmdb", now)
	s.update(context.Background())
	s.now = func() time.Time { return now.Add(48 * time.Hour) }
	s.update(context.Background()) // server answers 304 to If-None-Match
	if f.count("/latest.mmdb") != 2 || country(t, s, "8.8.8.8") != "US" {
		t.Errorf("hits=%v", f.hits)
	}
	meta, err := s.readMeta()
	if err != nil || !meta.Checked.Equal(now.Add(48*time.Hour)) {
		t.Errorf("meta not refreshed after 304: %+v %v", meta, err)
	}
}

func TestBadDownloadKeepsWorkingDatabase(t *testing.T) {
	good := buildTestMMDB(t, testEntries, 24)
	for name, body := range map[string][]byte{
		"html error page": []byte("<html>rate limited</html>"),
		"truncated":       good[:len(good)/2],
		"bad gzip":        {0x1f, 0x8b, 0x00, 0x01},
	} {
		t.Run(name, func(t *testing.T) {
			f, srv := newFake(t, map[string][]byte{"/db.mmdb": good})
			now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			s := testDownloadSource(t, srv, "/db.mmdb", now)
			s.update(context.Background())

			f.mu.Lock()
			f.files["/db.mmdb"] = body
			f.mu.Unlock()
			// Force a full download by forgetting the cache validators.
			if err := s.writeMeta(cacheMeta{}); err != nil {
				t.Fatal(err)
			}
			if wait := s.update(context.Background()); wait != retryInterval {
				t.Errorf("wait = %v, want retry interval", wait)
			}
			if got := country(t, s, "1.1.1.1"); got != "AU" {
				t.Errorf("working database replaced: %q", got)
			}
			dbPath, _ := s.cachePaths()
			if _, err := readDatabase(dbPath, 64<<20, kindCountry); err != nil {
				t.Errorf("cached file damaged: %v", err)
			}
			leftovers, _ := filepath.Glob(filepath.Join(s.cfg.CacheDir, ".download-*"))
			if len(leftovers) > 0 {
				t.Errorf("temporary files left behind: %v", leftovers)
			}
		})
	}
}

func TestDownloadSizeLimit(t *testing.T) {
	big := buildTestMMDB(t, testEntries, 24)
	_, srv := newFake(t, map[string][]byte{"/db.mmdb.gz": gz(t, append(big, make([]byte, 2<<20)...))})
	s := testDownloadSource(t, srv, "/db.mmdb.gz", time.Now())
	s.cfg.MaxDBSize = 1 << 20
	s.update(context.Background())
	if s.current() != nil {
		t.Fatal("oversized database was installed")
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		http.Redirect(rw, req, "http://example.invalid/db.mmdb", http.StatusFound)
	}))
	defer srv.Close()
	s := testDownloadSource(t, srv, "/db.mmdb", time.Now())
	if _, err := s.fetch(context.Background(), s.cfg.URL, cacheMeta{}); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
}

func TestLocalFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "country.mmdb")
	if err := os.WriteFile(path, buildTestMMDB(t, testEntries, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newSource(sourceConfig{File: path, MaxDBSize: 64 << 20})
	if _, err := s.loadFile(path); err != nil {
		t.Fatal(err)
	}
	if got := country(t, s, "77.88.0.1"); got != "RU" {
		t.Errorf("country = %q", got)
	}

	// A broken replacement keeps the previous database.
	if err := os.WriteFile(path, []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadFile(path); err == nil {
		t.Error("expected error for broken file")
	}
	if got := country(t, s, "77.88.0.1"); got != "RU" {
		t.Errorf("previous database lost: %q", got)
	}
}

func TestResolveURLs(t *testing.T) {
	got := resolveURLs("https://x/db-{YYYY}-{MM}.gz", time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC))
	if len(got) != 2 || got[0] != "https://x/db-2026-01.gz" || got[1] != "https://x/db-2025-12.gz" {
		t.Errorf("got %v", got)
	}
	if got := resolveURLs("https://x/fixed.mmdb", time.Now()); len(got) != 1 {
		t.Errorf("got %v", got)
	}
}

func TestRedactURL(t *testing.T) {
	got := redactURL("https://user:secret@example.com/db?license_key=abc")
	if strings.Contains(got, "secret") || strings.Contains(got, "abc") {
		t.Errorf("credentials leaked: %s", got)
	}
}

func TestRedactURLKeepsTemplate(t *testing.T) {
	if got := redactURL(defaultDatabaseURL); got != defaultDatabaseURL {
		t.Errorf("got %s", got)
	}
}

func TestSharedSource(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shared.mmdb")
	if err := os.WriteFile(path, buildTestMMDB(t, testEntries, 24), 0o600); err != nil {
		t.Fatal(err)
	}
	a := getSource(sourceConfig{File: path, MaxDBSize: 64 << 20, Interval: time.Hour})
	b := getSource(sourceConfig{File: path, MaxDBSize: 64 << 20, Interval: 2 * time.Hour})
	if a != b {
		t.Fatal("same database settings must share one source")
	}
	if a.config().Interval != 2*time.Hour {
		t.Error("interval not updated on reuse")
	}
}

// TestRealDatabase runs against a real database file when one is provided:
//
//	GEOBLOCK_TEST_DB=/path/to/dbip-country-lite.mmdb[.gz] go test -run TestRealDatabase
func TestRealDatabase(t *testing.T) {
	path := os.Getenv("GEOBLOCK_TEST_DB")
	if path == "" {
		t.Skip("GEOBLOCK_TEST_DB not set")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- test input
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := decompressTo(&buf, bytes.NewReader(raw), 512<<20); err != nil {
		t.Fatal(err)
	}
	db, err := openMMDB(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("type=%s nodes=%d record=%d", db.dbType, db.nodeCount, db.recordSize)
	for ip, want := range map[string]string{
		"8.8.8.8":                   "US",
		"193.0.6.139":               "NL", // RIPE NCC
		"99.224.0.1":                "CA",
		"2001:67c:2e8:22::c100:68b": "NL",
		"77.88.55.88":               "RU",
	} {
		got, err := db.lookupCountry(netip.MustParseAddr(ip))
		if err != nil || got != want {
			t.Errorf("%s: got %q (%v), want %s", ip, got, err, want)
		}
	}
	start := time.Now()
	ip := netip.MustParseAddr("99.224.0.1")
	for i := 0; i < 2000; i++ {
		_, _ = db.lookupCountry(ip)
	}
	t.Logf("lookup: %v per call", time.Since(start)/2000)
}

// A database must resolve well-known public IPs before it is used.
func TestDatabaseWithoutDataIsRejected(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, entries []testEntry) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, buildTestMMDB(t, entries, 24), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	noProbes := write("noprobes.mmdb", []testEntry{{prefix: "5.0.0.0/8", country: "DE"}})
	oneProbe := write("oneprobe.mmdb", []testEntry{{prefix: "1.1.1.0/24", country: "AU"}})
	countries := write("country.mmdb", testEntries)
	asn := write("asn.mmdb", []testEntry{
		{prefix: "1.1.1.0/24", country: "Cloudflare", layout: "asn"},
		{prefix: "8.8.8.0/24", country: "Google", layout: "asn"},
	})

	cases := []struct {
		path string
		kind dbKind
		ok   bool
	}{
		{noProbes, kindCountry, false},
		{oneProbe, kindCountry, false},
		{countries, kindCountry, true},
		{countries, kindASN, false}, // country database configured as ASN database
		{asn, kindASN, true},
		{asn, kindCountry, false}, // ASN database configured as country database
	}
	for _, c := range cases {
		_, err := readDatabase(c.path, 64<<20, c.kind)
		if (err == nil) != c.ok {
			t.Errorf("%s kind=%d: err=%v, want ok=%v", filepath.Base(c.path), c.kind, err, c.ok)
		}
	}

	// A download without usable data never replaces the working database.
	f, srv := newFake(t, map[string][]byte{"/latest.mmdb": buildTestMMDB(t, testEntries, 24)})
	s := testDownloadSource(t, srv, "/latest.mmdb", time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	s.update(context.Background())
	f.mu.Lock()
	f.files["/latest.mmdb"] = buildTestMMDB(t, []testEntry{{prefix: "5.0.0.0/8", country: "AT"}}, 24)
	f.mu.Unlock()
	s.now = func() time.Time { return time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC) }
	s.update(context.Background())
	if got := country(t, s, "5.1.1.1"); got != "DE" {
		t.Errorf("country = %q, want DE (empty download must be refused)", got)
	}
}
