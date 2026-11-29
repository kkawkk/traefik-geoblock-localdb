package traefik_geoblock_localdb

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Traefik logs whatever a plugin writes to stderr as an error (adding its
// own timestamp) and passes stdout through as-is. Routine messages therefore
// go to stdout with a Traefik-style "<time> INF" prefix, and only real
// problems go to stderr.
var (
	infoLog = log.New(prefixWriter{w: os.Stdout, level: "INF"}, "", 0)
	errLog  = log.New(os.Stderr, "", 0)
)

type prefixWriter struct {
	w     io.Writer
	level string
}

func (p prefixWriter) Write(b []byte) (int, error) {
	line := time.Now().UTC().Format(time.RFC3339) + " " + p.level + " " + string(b)
	if _, err := io.WriteString(p.w, line); err != nil {
		return 0, err
	}
	return len(b), nil
}

const (
	defaultDatabaseURL = "https://download.db-ip.com/free/dbip-country-lite-{YYYY}-{MM}.mmdb.gz"
	defaultInterval    = 7 * 24 * time.Hour
	minInterval        = time.Hour
	retryInterval      = time.Hour       // after a failed download
	fallbackRecheck    = 24 * time.Hour  // when the current month's file is not out yet
	filePollInterval   = time.Minute     // local file mode: how often to stat for changes
	downloadTimeout    = 5 * time.Minute //
	maxDownloadBytes   = 256 << 20       // compressed body limit
	defaultMaxDBBytes  = 256 << 20       // default decompressed limit
	userAgent          = "traefik-geoblock-localdb (+https://github.com/kkawkk/traefik-geoblock-localdb)"
	cacheDirName       = "traefik-geoblock-localdb"
	cacheFilePrefix    = "geoblock-"
	cacheFileMMDB      = ".mmdb"
	cacheFileMeta      = ".json"
)

// probeIPs are well-known public resolvers (Cloudflare, Google). Before a
// database is used, each of them must resolve to a country (country
// database) or an ASN (ASN database). A file that parses but carries no
// usable data, such as a wrong or truncated upstream file, would otherwise
// make every client "unknown" and, with defaultAction allow, let everyone in.
var probeIPs = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8"),
}

// dbKind says what a database is used for, which decides how it is checked.
type dbKind int

const (
	kindCountry dbKind = iota
	kindASN
)

// sourceConfig describes where the database comes from.
type sourceConfig struct {
	File      string        // local file (no downloads); polled for changes
	URL       string        // https URL, may contain {YYYY} and {MM}
	CacheDir  string        // where downloads are stored
	Interval  time.Duration // how often to check for a new database
	MaxDBSize int64         // decompressed size limit
	Kind      dbKind        // country (default) or ASN database
}

func (c sourceConfig) key() string {
	k := fmt.Sprintf("%d|", c.Kind)
	if c.File != "" {
		return k + "file:" + c.File
	}
	return k + "url:" + c.URL + "|" + c.CacheDir
}

// dbSource owns one database and keeps it up to date. Sources are shared by
// all middleware instances with the same database settings, so a Traefik
// configuration reload (which calls New again) neither starts a second
// updater nor downloads the file again.
type dbSource struct {
	mu   sync.RWMutex
	db   *mmdbReader
	cfg  sourceConfig
	name string // human readable, for logs

	client *http.Client
	now    func() time.Time
}

var (
	sourcesMu sync.Mutex
	sources   = map[string]*dbSource{}
)

// getSource returns the shared source for cfg, creating and starting it on
// first use. A later call with a different interval updates the interval.
func getSource(cfg sourceConfig) *dbSource {
	sourcesMu.Lock()
	defer sourcesMu.Unlock()

	if s, ok := sources[cfg.key()]; ok {
		s.mu.Lock()
		s.cfg.Interval = cfg.Interval
		s.cfg.MaxDBSize = cfg.MaxDBSize
		s.mu.Unlock()
		return s
	}

	s := newSource(cfg)
	sources[cfg.key()] = s
	s.start()
	return s
}

func newSource(cfg sourceConfig) *dbSource {
	s := &dbSource{
		cfg: cfg,
		now: time.Now,
		client: &http.Client{
			Timeout: downloadTimeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("refusing redirect to non-https URL %q", req.URL.Redacted())
				}
				return nil
			},
		},
	}
	if cfg.File != "" {
		s.name = cfg.File
	} else {
		s.name = redactURL(cfg.URL)
	}
	return s
}

// current returns the active database, or nil if none is loaded yet.
func (s *dbSource) current() *mmdbReader {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db
}

func (s *dbSource) set(db *mmdbReader) {
	s.mu.Lock()
	s.db = db
	s.mu.Unlock()
}

func (s *dbSource) config() sourceConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// start loads whatever is available synchronously (a local or cached file is
// only a read, so the middleware is usable immediately after a restart) and
// starts the background updater.
func (s *dbSource) start() {
	cfg := s.config()
	if cfg.File != "" {
		mtime, err := s.loadFile(cfg.File)
		if err != nil {
			errLog.Printf("geoblock-localdb: loading %s: %v", cfg.File, err)
		}
		go s.pollFile(cfg.File, mtime)
		return
	}

	if db, _, err := s.loadCache(); err == nil && db != nil {
		s.set(db)
		infoLog.Printf("geoblock-localdb: loaded cached database for %s", s.name)
	} else if err != nil {
		errLog.Printf("geoblock-localdb: ignoring cached database for %s: %v", s.name, err)
	}
	go s.updateLoop()
}

// ---- local file mode ------------------------------------------------------

func (s *dbSource) loadFile(path string) (time.Time, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}, err
	}
	db, err := readDatabase(path, s.config().MaxDBSize, s.config().Kind)
	if err != nil {
		return fi.ModTime(), err
	}
	s.set(db)
	infoLog.Printf("geoblock-localdb: loaded %s (%s)", path, db.dbType)
	return fi.ModTime(), nil
}

func (s *dbSource) pollFile(path string, last time.Time) {
	for {
		time.Sleep(filePollInterval)
		fi, err := os.Stat(path)
		if err != nil || fi.ModTime().Equal(last) {
			continue
		}
		mtime, err := s.loadFile(path)
		if err != nil {
			errLog.Printf("geoblock-localdb: reloading %s failed, keeping previous database: %v", path, err)
		}
		last = mtime
	}
}

// ---- download mode --------------------------------------------------------

// cacheMeta is stored next to the cached database.
type cacheMeta struct {
	URL          string    `json:"url"` // resolved URL the file was downloaded from
	LastModified string    `json:"lastModified,omitempty"`
	ETag         string    `json:"etag,omitempty"`
	Checked      time.Time `json:"checked"`
}

func (s *dbSource) cachePaths() (dbPath, metaPath string) {
	cfg := s.config()
	sum := sha256.Sum256([]byte(cfg.URL))
	base := cacheFilePrefix + hex.EncodeToString(sum[:8])
	return filepath.Join(cfg.CacheDir, base+cacheFileMMDB), filepath.Join(cfg.CacheDir, base+cacheFileMeta)
}

func (s *dbSource) readMeta() (cacheMeta, error) {
	var m cacheMeta
	_, metaPath := s.cachePaths()
	b, err := os.ReadFile(metaPath) // #nosec G304 -- path derived from operator config
	if err != nil {
		return m, err
	}
	err = json.Unmarshal(b, &m)
	return m, err
}

func (s *dbSource) writeMeta(m cacheMeta) error {
	_, metaPath := s.cachePaths()
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(metaPath, b)
}

func (s *dbSource) loadCache() (*mmdbReader, cacheMeta, error) {
	dbPath, _ := s.cachePaths()
	meta, _ := s.readMeta()
	if _, err := os.Stat(dbPath); errors.Is(err, os.ErrNotExist) {
		return nil, meta, nil
	}
	db, err := readDatabase(dbPath, s.config().MaxDBSize, s.config().Kind)
	return db, meta, err
}

func (s *dbSource) updateLoop() {
	for {
		wait := s.update(context.Background())
		time.Sleep(wait)
	}
}

// update checks for a newer database, installs it if there is one, and
// returns how long to wait before the next check.
func (s *dbSource) update(ctx context.Context) time.Duration {
	cfg := s.config()
	meta, _ := s.readMeta()

	// Not due yet (e.g. right after a restart with a fresh cache).
	if s.current() != nil && !meta.Checked.IsZero() {
		if since := s.now().Sub(meta.Checked); since >= 0 && since < cfg.Interval {
			return cfg.Interval - since
		}
	}

	candidates := resolveURLs(cfg.URL, s.now())
	for i, u := range candidates {
		fallback := i > 0
		changed, err := s.fetch(ctx, u, meta)
		if errors.Is(err, errNotFound) && i+1 < len(candidates) {
			continue // current month not published yet: try the previous one
		}
		if err != nil {
			errLog.Printf("geoblock-localdb: updating database from %s failed, keeping previous database: %v", redactURL(u), err)
			return retryInterval
		}
		if changed {
			infoLog.Printf("geoblock-localdb: installed database from %s", redactURL(u))
		}
		if fallback {
			return minDuration(cfg.Interval, fallbackRecheck)
		}
		return cfg.Interval
	}
	return retryInterval
}

var errNotFound = errors.New("not found")

// fetch downloads u into the cache unless the cache already holds it. It
// reports whether a new database was installed.
func (s *dbSource) fetch(ctx context.Context, u string, meta cacheMeta) (bool, error) {
	dbPath, _ := s.cachePaths()
	cfg := s.config()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", userAgent)
	cached := meta.URL == u && s.current() != nil
	if cached && u != cfg.URL {
		// A month-stamped URL (from {YYYY}/{MM}) never changes content, so
		// there is nothing to ask the server.
		meta.Checked = s.now()
		return false, s.writeMeta(meta)
	}
	if cached {
		if meta.ETag != "" {
			req.Header.Set("If-None-Match", meta.ETag)
		}
		if meta.LastModified != "" {
			req.Header.Set("If-Modified-Since", meta.LastModified)
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return false, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch {
	case resp.StatusCode == http.StatusNotModified && cached:
		meta.Checked = s.now()
		return false, s.writeMeta(meta)
	case resp.StatusCode == http.StatusNotFound:
		return false, errNotFound
	case resp.StatusCode != http.StatusOK:
		return false, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}

	if err := os.MkdirAll(cfg.CacheDir, 0o750); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(cfg.CacheDir, ".download-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after the rename succeeded

	if err := decompressTo(tmp, resp.Body, cfg.MaxDBSize); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}

	// Validate before installing: a broken or hostile file must never
	// replace a working database.
	db, err := readDatabase(tmpName, cfg.MaxDBSize, cfg.Kind)
	if err != nil {
		return false, fmt.Errorf("downloaded file is not a usable database: %w", err)
	}
	if err := os.Rename(tmpName, dbPath); err != nil {
		return false, err
	}
	s.set(db)

	return true, s.writeMeta(cacheMeta{
		URL:          u,
		LastModified: resp.Header.Get("Last-Modified"),
		ETag:         resp.Header.Get("ETag"),
		Checked:      s.now(),
	})
}

// decompressTo copies body to w, transparently gunzipping it, and enforces
// size limits on both the compressed and decompressed stream.
func decompressTo(w io.Writer, body io.Reader, maxDB int64) error {
	limited := &limitReader{r: body, n: maxDownloadBytes}
	br := bufio.NewReader(limited)

	var src io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer func() { _ = zr.Close() }()
		src = zr
	}

	n, err := io.Copy(w, io.LimitReader(src, maxDB+1))
	if err != nil {
		return err
	}
	if limited.exceeded {
		return fmt.Errorf("download exceeds %d bytes", maxDownloadBytes)
	}
	if n > maxDB {
		return fmt.Errorf("database exceeds %d bytes", maxDB)
	}
	return nil
}

// limitReader is io.LimitReader that remembers whether the limit was hit, so
// an oversized download is an error rather than a silently truncated file.
type limitReader struct {
	r        io.Reader
	n        int64
	exceeded bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		var one [1]byte
		if n, _ := l.r.Read(one[:]); n > 0 {
			l.exceeded = true
			return 0, errors.New("download size limit exceeded")
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// readDatabase loads and validates a database file.
func readDatabase(path string, maxSize int64, kind dbKind) (*mmdbReader, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxSize {
		return nil, fmt.Errorf("database is %d bytes, limit is %d", fi.Size(), maxSize)
	}
	buf, err := os.ReadFile(path) // #nosec G304 -- path derived from operator config
	if err != nil {
		return nil, err
	}
	db, err := openMMDB(buf)
	if err != nil {
		return nil, err
	}
	if err := checkDatabase(db, kind); err != nil {
		return nil, err
	}
	return db, nil
}

// checkDatabase verifies that db has the data the plugin needs.
func checkDatabase(db *mmdbReader, kind dbKind) error {
	for _, ip := range probeIPs {
		info, err := db.lookup(ip)
		if err != nil {
			return fmt.Errorf("test lookup of %s failed: %w", ip, err)
		}
		if kind == kindASN && info.ASN == 0 {
			return fmt.Errorf("test lookup of %s found no ASN; is this an ASN database?", ip)
		}
		if kind == kindCountry && info.Country == "" {
			return fmt.Errorf("test lookup of %s found no country; is this a country database?", ip)
		}
	}
	return nil
}

// resolveURLs expands {YYYY} and {MM} for the current month and, as a
// fallback, the previous month (DB-IP publishes at the start of each month).
// URLs without placeholders resolve to themselves.
func resolveURLs(tmpl string, now time.Time) []string {
	if !strings.Contains(tmpl, "{YYYY}") && !strings.Contains(tmpl, "{MM}") {
		return []string{tmpl}
	}
	now = now.UTC()
	cur := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	prev := cur.AddDate(0, -1, 0)
	expand := func(t time.Time) string {
		r := strings.NewReplacer("{YYYY}", fmt.Sprintf("%04d", t.Year()), "{MM}", fmt.Sprintf("%02d", int(t.Month())))
		return r.Replace(tmpl)
	}
	return []string{expand(cur), expand(prev)}
}

func validateDownloadURL(raw string) error {
	u, err := url.Parse(strings.NewReplacer("{YYYY}", "2000", "{MM}", "01").Replace(raw))
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return errors.New("must use https")
	}
	if u.Host == "" {
		return errors.New("missing host")
	}
	return nil
}

// redactURL hides credentials and query strings (which may carry license
// keys) in log output.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid url>"
	}
	u.User = nil
	if u.RawQuery != "" {
		u.RawQuery = "REDACTED"
	}
	return strings.NewReplacer("%7B", "{", "%7D", "}").Replace(u.String())
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
