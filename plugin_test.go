package traefik_geoblock_localdb

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testSource(t *testing.T) *dbSource {
	t.Helper()
	db, err := openMMDB(buildTestMMDB(t, testEntries, 24))
	if err != nil {
		t.Fatal(err)
	}
	s := newSource(sourceConfig{File: "test"})
	s.set(db)
	return s
}

func testMiddleware(t *testing.T, cfg *Config) (*GeoBlock, *http.Request) {
	t.Helper()
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("X-Seen-Country", req.Header.Get("X-Country"))
		rw.WriteHeader(http.StatusOK)
	})
	if cfg.DefaultAction == "" {
		// Shorthand for the table tests: pick the mode the lists imply.
		// Real configurations must set it (see TestDefaultActionRequired).
		cfg.DefaultAction = "allow"
		if len(cfg.AllowedCountries) > 0 {
			cfg.DefaultAction = "block"
		}
	}
	g, _, _, err := buildMiddleware(next, cfg, "test")
	if err != nil {
		t.Fatalf("buildMiddleware: %v", err)
	}
	g.src = testSource(t)
	return g, httptest.NewRequest(http.MethodGet, "https://example.com/x", nil)
}

func serve(g *GeoBlock, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, req)
	return rec
}

func TestDecisions(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		ip     string
		want   int
	}{
		{"allow-list hit", func(c *Config) { c.AllowedCountries = []string{"de", "AU"} }, "5.1.1.1", 200},
		{"allow-list miss", func(c *Config) { c.AllowedCountries = []string{"DE"} }, "8.8.8.8", 403},
		{"allow-list unknown country", func(c *Config) { c.AllowedCountries = []string{"DE"} }, "4.4.4.4", 403},
		{"block-list hit", func(c *Config) { c.BlockedCountries = []string{"RU"} }, "77.88.1.1", 403},
		{"block-list miss", func(c *Config) { c.BlockedCountries = []string{"RU"} }, "8.8.8.8", 200},
		{"block-list unknown country", func(c *Config) { c.BlockedCountries = []string{"RU"} }, "4.4.4.4", 200},
		{"block mode ignores blockedCountries", func(c *Config) {
			c.DefaultAction = "block"
			c.AllowedCountries = []string{"US", "RU"}
			c.BlockedCountries = []string{"US"}
		}, "8.8.8.8", 200},
		{"block mode, not allowed", func(c *Config) {
			c.DefaultAction = "block"
			c.AllowedCountries = []string{"CA"}
			c.BlockedCountries = []string{"RU"}
		}, "8.8.8.8", 403},
		{"allow mode ignores allowedCountries", func(c *Config) {
			c.DefaultAction = "allow"
			c.AllowedCountries = []string{"RU"}
			c.BlockedCountries = []string{"RU"}
		}, "77.88.1.1", 403},
		{"allow mode, not blocked", func(c *Config) {
			c.DefaultAction = "allow"
			c.AllowedCountries = []string{"CA"}
			c.BlockedCountries = []string{"RU"}
		}, "8.8.8.8", 200},
		{"block mode, empty allow list", func(c *Config) { c.DefaultAction = "block" }, "8.8.8.8", 403},
		{"ipinfo layout", func(c *Config) { c.AllowedCountries = []string{"CH"} }, "9.9.9.9", 200},
		{"ipv6", func(c *Config) { c.AllowedCountries = []string{"IE"} }, "2a00:1450::5", 200},
		{"private allowed", func(c *Config) { c.AllowedCountries = []string{"DE"} }, "192.168.1.10", 200},
		{"private blocked", func(c *Config) { c.AllowedCountries = []string{"DE"}; c.AllowPrivate = false }, "10.0.0.1", 403},
		{"loopback v6", func(c *Config) { c.AllowedCountries = []string{"DE"} }, "::1", 200},
		{"allowedIPs beats country", func(c *Config) {
			c.AllowedCountries = []string{"DE"}
			c.AllowedIPs = []string{"8.8.8.0/24"}
		}, "8.8.8.8", 200},
		{"blockedIPs beats country", func(c *Config) {
			c.AllowedCountries = []string{"DE"}
			c.BlockedIPs = []string{"5.6.7.8"}
		}, "5.6.7.8", 403},
		{"more specific allow wins", func(c *Config) {
			c.BlockedIPs = []string{"5.0.0.0/8"}
			c.AllowedIPs = []string{"5.6.0.0/16"}
		}, "5.6.7.8", 200},
		{"more specific block wins", func(c *Config) {
			c.AllowedIPs = []string{"5.0.0.0/8"}
			c.BlockedIPs = []string{"5.6.0.0/16"}
		}, "5.6.7.8", 403},
		{"tie blocks", func(c *Config) {
			c.AllowedIPs = []string{"5.6.0.0/16"}
			c.BlockedIPs = []string{"5.6.0.0/16"}
		}, "5.6.7.8", 403},
		{"blockedIPs beats private", func(c *Config) { c.BlockedIPs = []string{"10.0.0.0/8"} }, "10.1.1.1", 403},
		{"custom status", func(c *Config) { c.AllowedCountries = []string{"DE"}; c.BlockedStatusCode = 451 }, "8.8.8.8", 451},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := CreateConfig()
			c.mutate(cfg)
			g, req := testMiddleware(t, cfg)
			req.RemoteAddr = joinHostPort(c.ip, "4711")
			if got := serve(g, req).Code; got != c.want {
				t.Errorf("got %d, want %d", got, c.want)
			}
		})
	}
}

func joinHostPort(ip, port string) string {
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + port
	}
	return ip + ":" + port
}

func TestForwardedHeadersIgnoredFromUntrustedPeer(t *testing.T) {
	cfg := CreateConfig()
	cfg.AllowedCountries = []string{"DE"}
	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "8.8.8.8:1234" // US
	req.Header.Set("X-Forwarded-For", "5.1.1.1")
	req.Header.Set("X-Real-Ip", "5.1.1.1")
	if got := serve(g, req).Code; got != 403 {
		t.Fatalf("spoofed X-Forwarded-For was trusted: got %d", got)
	}
}

func TestForwardedForFromTrustedProxy(t *testing.T) {
	cfg := CreateConfig()
	cfg.AllowedCountries = []string{"DE"}
	cfg.TrustedProxies = []string{"172.16.0.0/12", "1.1.1.0/24"}
	cases := []struct {
		xff  []string
		want int
	}{
		{[]string{"5.1.1.1"}, 200},
		{[]string{"8.8.8.8"}, 403},
		// Client-forged left part is ignored; right-most untrusted hop decides.
		{[]string{"5.1.1.1, 8.8.8.8"}, 403},
		{[]string{"8.8.8.8, 5.1.1.1, 1.1.1.7"}, 200},
		{[]string{"8.8.8.8", "5.1.1.1, 1.1.1.7"}, 200}, // multiple header lines
		{[]string{"garbage, 5.1.1.1"}, 200},            // never reached
		{[]string{"5.1.1.1, garbage"}, 403},            // unparsable hop
		{nil, 200},                                     // falls back to the peer (private)
	}
	for _, c := range cases {
		g, req := testMiddleware(t, cfg)
		req.RemoteAddr = "172.17.0.2:5555"
		for _, v := range c.xff {
			req.Header.Add("X-Forwarded-For", v)
		}
		if got := serve(g, req).Code; got != c.want {
			t.Errorf("XFF %q: got %d, want %d", c.xff, got, c.want)
		}
	}
}

func TestSingleValueClientIPHeader(t *testing.T) {
	cfg := CreateConfig()
	cfg.AllowedCountries = []string{"DE"}
	cfg.TrustedProxies = []string{"1.1.1.0/24"}
	cfg.ClientIPHeader = "cf-connecting-ip"

	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "1.1.1.9:443"
	req.Header.Set("CF-Connecting-IP", "5.4.3.2")
	if got := serve(g, req).Code; got != 200 {
		t.Errorf("got %d, want 200", got)
	}

	g, req = testMiddleware(t, cfg)
	req.RemoteAddr = "1.1.1.9:443"
	req.Header.Add("CF-Connecting-IP", "5.4.3.2")
	req.Header.Add("CF-Connecting-IP", "8.8.8.8")
	if got := serve(g, req).Code; got != 403 {
		t.Errorf("duplicate header: got %d, want 403", got)
	}
}

func TestCountryHeader(t *testing.T) {
	cfg := CreateConfig()
	cfg.BlockedCountries = []string{"RU"}
	cfg.CountryHeader = "x-country"

	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "5.1.1.1:1"
	req.Header.Set("X-Country", "XX")
	if got := serve(g, req).Header().Get("X-Seen-Country"); got != "DE" {
		t.Errorf("country header = %q, want DE", got)
	}

	// Injected header is stripped when no country is known.
	g, req = testMiddleware(t, cfg)
	req.RemoteAddr = "10.0.0.1:1"
	req.Header.Set("X-Country", "DE")
	if got := serve(g, req).Header().Get("X-Seen-Country"); got != "" {
		t.Errorf("client-supplied country header passed through: %q", got)
	}
}

func TestReasonHeader(t *testing.T) {
	cases := []struct {
		mutate     func(*Config)
		remote     string
		wantReason string
	}{
		{func(c *Config) { c.BlockedCountries = []string{"RU"} }, "77.88.1.1:1", "country_blocked country=RU ip=77.88.1.1"},
		{func(c *Config) { c.AllowedCountries = []string{"DE"} }, "8.8.8.8:1", "country_not_allowed country=US ip=8.8.8.8"},
		{func(c *Config) { c.AllowedCountries = []string{"DE"} }, "4.4.4.4:1", "unknown_country ip=4.4.4.4"},
		{func(c *Config) { c.BlockedIPs = []string{"8.8.8.0/24"} }, "8.8.8.8:1", "ip_blocked ip=8.8.8.8"},
		{func(c *Config) { c.AllowPrivate = false }, "10.0.0.1:1", "private_address ip=10.0.0.1"},
		{func(c *Config) {}, "not-an-ip", "invalid_client_ip"},
	}
	for _, c := range cases {
		cfg := CreateConfig()
		c.mutate(cfg)
		g, req := testMiddleware(t, cfg)
		req.RemoteAddr = c.remote
		rec := serve(g, req)
		if got := req.Header.Get("X-Geoblock-Reason"); got != c.wantReason {
			t.Errorf("%s: reason %q, want %q", c.remote, got, c.wantReason)
		}
		if rec.Header().Get("X-Geoblock-Reason") != "" {
			t.Errorf("%s: reason leaked to the client", c.remote)
		}
	}

	// Allowed requests carry no reason, and a forged one is removed.
	cfg := CreateConfig()
	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "5.1.1.1:1"
	req.Header.Set("X-Geoblock-Reason", "forged")
	serve(g, req)
	if got := req.Header.Get("X-Geoblock-Reason"); got != "" {
		t.Errorf("forged reason header kept: %q", got)
	}

	// "-" disables it.
	cfg = CreateConfig()
	cfg.ReasonHeader = "-"
	cfg.AllowedCountries = []string{"DE"}
	g, req = testMiddleware(t, cfg)
	req.RemoteAddr = "8.8.8.8:1"
	serve(g, req)
	if got := req.Header.Get("X-Geoblock-Reason"); got != "" {
		t.Errorf("disabled reason header set: %q", got)
	}
}

func TestEnrichmentHeaders(t *testing.T) {
	cfg := CreateConfig()
	cfg.BlockedCountries = []string{"US"}
	cfg.CountryHeader = "X-Geoblock-Country"
	cfg.ASNHeader = "X-Geoblock-ASN"
	cfg.ASOrgHeader = "X-Geoblock-AS-Org"

	// ASN data from the main database (IPinfo layout), with an org name
	// that tries header injection.
	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "9.9.9.9:1"
	req.Header.Set("X-Geoblock-ASN", "AS1") // forged, must be replaced
	serve(g, req)
	if got := req.Header.Get("X-Geoblock-Country"); got != "CH" {
		t.Errorf("country = %q", got)
	}
	if got := req.Header.Get("X-Geoblock-ASN"); got != "AS64500" {
		t.Errorf("asn = %q", got)
	}
	if got := req.Header.Get("X-Geoblock-AS-Org"); strings.ContainsAny(got, "\r\n") || !strings.HasPrefix(got, "Example") {
		t.Errorf("as org not sanitized: %q", got)
	}

	// Separate ASN database; blocked requests are enriched too (for the
	// access log), and enrichment happens even when an IP rule decided.
	asnDB, err := openMMDB(buildTestMMDB(t, []testEntry{{prefix: "8.8.8.0/24", country: "Google LLC", layout: "asn"}}, 24))
	if err != nil {
		t.Fatal(err)
	}
	g, req = testMiddleware(t, cfg)
	g.asn = newSource(sourceConfig{File: "asn"})
	g.asn.set(asnDB)
	req.RemoteAddr = "8.8.8.8:1"
	if rec := serve(g, req); rec.Code != 403 {
		t.Fatalf("got %d", rec.Code)
	}
	want := map[string]string{"X-Geoblock-Country": "US", "X-Geoblock-ASN": "AS15169", "X-Geoblock-AS-Org": "Google LLC"}
	for h, v := range want {
		if got := req.Header.Get(h); got != v {
			t.Errorf("%s = %q, want %q", h, got, v)
		}
	}

	// Private addresses get no enrichment (and forged values are gone).
	g, req = testMiddleware(t, cfg)
	req.RemoteAddr = "10.0.0.1:1"
	req.Header.Set("X-Geoblock-Country", "CA")
	serve(g, req)
	if got := req.Header.Get("X-Geoblock-Country"); got != "" {
		t.Errorf("private address enriched / forged header kept: %q", got)
	}
}

func TestDatabaseNotLoaded(t *testing.T) {
	for _, failOpen := range []bool{false, true} {
		cfg := CreateConfig()
		cfg.AllowedCountries = []string{"DE"}
		cfg.FailOpen = failOpen
		g, req := testMiddleware(t, cfg)
		g.src = newSource(sourceConfig{File: "missing"})
		req.RemoteAddr = "5.1.1.1:1"
		want := 403
		if failOpen {
			want = 200
		}
		if got := serve(g, req).Code; got != want {
			t.Errorf("failOpen=%v: got %d, want %d", failOpen, got, want)
		}
	}
}

func TestBlockedResponse(t *testing.T) {
	cfg := CreateConfig()
	cfg.AllowedCountries = []string{"DE"}

	// Default: status code only, no body (like the old plugin), so an errors
	// middleware in front can serve its own page.
	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "8.8.8.8:1"
	rec := serve(g, req)
	if rec.Code != 403 || rec.Body.Len() != 0 || rec.Header().Get("Content-Type") != "" {
		t.Errorf("default response: %d %q %q", rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
	}

	cfg.BlockedBody = "Blocked. IP Geolocation by DB-IP <https://db-ip.com>"
	g, req = testMiddleware(t, cfg)
	req.RemoteAddr = "8.8.8.8:1"
	rec = serve(g, req)
	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "db-ip.com") {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing nosniff")
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.AllowedCountries = []string{"Germany"} },
		func(c *Config) { c.AllowedIPs = []string{"300.1.1.1"} },
		func(c *Config) { c.BlockedIPs = []string{"10.0.0.0/33"} },
		func(c *Config) { c.TrustedProxies = []string{"nope"} },
		func(c *Config) { c.DefaultAction = "maybe" },
		func(c *Config) { c.BlockedStatusCode = 999 },
		func(c *Config) { c.BlockedStatusCode = 101 },
		func(c *Config) { c.CountryHeader = "X-Bad Header" },
		func(c *Config) { c.ClientIPHeader = "X:Y" },
		func(c *Config) { c.UpdateInterval = "5m" },
		func(c *Config) { c.UpdateInterval = "soon" },
		func(c *Config) { c.DatabaseURL = "http://download.db-ip.com/x.mmdb" },
		func(c *Config) { c.DatabaseURL = "file:///etc/passwd" },
		func(c *Config) { c.MaxDatabaseSizeMB = 100000 },
		func(c *Config) { c.BlockedBody = strings.Repeat("x", 5000) },
	}
	for i, mutate := range bad {
		cfg := CreateConfig()
		mutate(cfg)
		if _, _, _, err := buildMiddleware(http.NotFoundHandler(), cfg, "t"); err == nil {
			t.Errorf("case %d: expected a configuration error", i)
		}
	}

	if _, err := New(context.Background(), nil, CreateConfig(), "t"); err == nil {
		t.Error("expected error for nil next handler")
	}
}

func TestDefaultActionRequired(t *testing.T) {
	cfg := CreateConfig()
	cfg.AllowedCountries = []string{"US"}
	_, _, _, err := buildMiddleware(http.NotFoundHandler(), cfg, "t")
	if err == nil || !strings.Contains(err.Error(), "defaultAction is required") {
		t.Fatalf("got %v", err)
	}
	for _, v := range []string{"allow", "BLOCK", " block "} {
		cfg.DefaultAction = v
		if _, _, _, err := buildMiddleware(http.NotFoundHandler(), cfg, "t"); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestParseInterval(t *testing.T) {
	cases := map[string]string{"": "168h0m0s", "7d": "168h0m0s", "1d": "24h0m0s", "12h": "12h0m0s", "90m": "1h30m0s"}
	for in, want := range cases {
		d, err := parseInterval(in)
		if err != nil || d.String() != want {
			t.Errorf("%q: got %v %v, want %s", in, d, err, want)
		}
	}
}

func TestBlockedLogLineCannotBeForged(t *testing.T) {
	var buf strings.Builder
	old := infoLog.Writer()
	infoLog.SetOutput(&buf)
	defer infoLog.SetOutput(old)

	cfg := CreateConfig()
	cfg.DefaultAction = "block"
	cfg.LogBlocked = true
	cfg.TrustedProxies = []string{"10.0.0.0/8"}
	g, req := testMiddleware(t, cfg)
	req.RemoteAddr = "10.0.0.1:1"
	req.Host = "evil\r\n2026-01-01T00:00:00Z INF forged entry"
	req.URL.Path = "/a\nforged"
	req.Header.Set("X-Forwarded-For", "1.2.3.4\nINF forged")
	serve(g, req)

	out := buf.String()
	if strings.Count(out, "\n") != 1 || strings.Contains(out, "\r") {
		t.Errorf("log output spans several lines: %q", out)
	}
}

func TestSanitizeForLog(t *testing.T) {
	if got := sanitizeForLog("/a\nFAKE LOG LINE\r"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("control characters survived: %q", got)
	}
}

// Clients must not be able to smuggle our headers in under another spelling
// that a CGI-style backend would map to the same variable.
func TestForgedHeaderVariantsStripped(t *testing.T) {
	cfg := CreateConfig()
	cfg.BlockedCountries = []string{"RU"}
	cfg.CountryHeader = "X-Geoblock-Country"
	cfg.ASNHeader = "X-Geoblock-ASN"
	var seen http.Header
	g, req := testMiddleware(t, cfg)
	g.next = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		rw.WriteHeader(http.StatusOK)
	})
	req.RemoteAddr = "192.168.1.10:1" // private: no country, so nothing is set
	req.Header["X_Geoblock_Country"] = []string{"US"}
	req.Header["x-geoblock-country"] = []string{"US"}
	req.Header["X-GEOBLOCK_ASN"] = []string{"AS1"}
	req.Header["X_geoblock_reason"] = []string{"ip_allowed"}
	req.Header.Set("X-Geoblock-Countryx", "keep") // different header
	if rec := serve(g, req); rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
	for k := range seen {
		if n := normalizeHeaderName(k); n == "x-geoblock-country" || n == "x-geoblock-asn" || n == "x-geoblock-reason" {
			t.Errorf("forged header %q reached the backend", k)
		}
	}
	if seen.Get("X-Geoblock-Countryx") != "keep" {
		t.Error("unrelated header was removed")
	}
}
