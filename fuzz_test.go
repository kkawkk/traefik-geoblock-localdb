package traefik_geoblock_localdb

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// Fuzz targets. `go test` runs them on their seed inputs only; CI fuzzes
// each one for a while with:
//
//	go test -run '^$' -fuzz '^FuzzOpenMMDB$' -fuzztime 60s

// FuzzOpenMMDB feeds arbitrary bytes to the database reader. It must never
// panic, and whatever it returns must be safe to put into headers.
func FuzzOpenMMDB(f *testing.F) {
	for _, rs := range []int{24, 28, 32} {
		f.Add(buildTestMMDB(f, testEntries, rs))
	}
	f.Add(buildTestMMDB(f, []testEntry{{prefix: "8.8.8.0/24", country: "Google LLC", layout: "asn"}}, 24))
	f.Add([]byte{})
	f.Add(metadataMarker)

	ips := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("100.100.1.1"),
		netip.MustParseAddr("2a00:1450::1"), netip.MustParseAddr("2001:db8:1::1"),
		netip.MustParseAddr("4.4.4.4"),
	}
	f.Fuzz(func(t *testing.T, buf []byte) {
		db, err := openMMDB(buf)
		if err != nil {
			return
		}
		_ = checkDatabase(db, kindCountry)
		_ = checkDatabase(db, kindASN)
		for _, ip := range ips {
			info, err := db.cachedLookup(ip)
			if err != nil {
				continue
			}
			if info.Country != "" && validCountry(info.Country) != info.Country {
				t.Fatalf("invalid country %q", info.Country)
			}
		}
	})
}

// FuzzClientIP feeds arbitrary forwarding headers and peer addresses to the
// client IP logic and the whole middleware.
func FuzzClientIP(f *testing.F) {
	f.Add("172.17.0.2:5555", "5.1.1.1", "X-Forwarded-For")
	f.Add("172.17.0.2:5555", "8.8.8.8, 5.1.1.1, 1.1.1.7", "X-Forwarded-For")
	f.Add("172.17.0.2:5555", "[2a00:1450::1]", "CF-Connecting-IP")
	f.Add("[::ffff:172.17.0.2]:1", "fe80::1%eth0, ::ffff:8.8.8.8", "X-Forwarded-For")
	f.Add("garbage", ",,,", "X-Real-IP")

	trusted, err := parsePrefixes([]string{"172.16.0.0/12", "1.1.1.0/24"})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, remote, value, header string) {
		cfg := CreateConfig()
		cfg.DefaultAction = "block"
		cfg.AllowedCountries = []string{"DE"}
		cfg.CountryHeader = "X-Geoblock-Country"
		if h, err := parseHeaderName(header, ""); err == nil && h != "" {
			cfg.ClientIPHeader = h
		}
		g, req := testMiddleware(t, cfg)
		g.trustedProxies = trusted
		req.RemoteAddr = remote
		req.Header.Set(g.clientIPHeader, value)

		ip, err := g.clientIP(req)
		if err == nil && !ip.IsValid() {
			t.Fatalf("no error but invalid address for %q / %q", remote, value)
		}
		if err == nil && ip.Is4In6() {
			t.Fatalf("address not unmapped: %s", ip)
		}

		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK && rec.Code != http.StatusForbidden {
			t.Fatalf("unexpected status %d", rec.Code)
		}
		if c := req.Header.Get("X-Geoblock-Country"); c != "" && validCountry(c) != c {
			t.Fatalf("invalid country header %q", c)
		}
	})
}
