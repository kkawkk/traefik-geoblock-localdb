// Package traefik_geoblock_localdb is a Traefik middleware that allows or
// blocks requests by the client's country. Countries are resolved against a
// local MMDB database (DB-IP Country Lite by default) that the plugin
// downloads and refreshes itself, so no request ever triggers a call to an
// external API.
package traefik_geoblock_localdb

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config is the middleware configuration.
type Config struct {
	// DefaultAction is required: "block" or "allow".
	//   block: block everything except allowedCountries (blockedCountries
	//          is not consulted).
	//   allow: allow everything except blockedCountries (allowedCountries
	//          is not consulted).
	// It also applies to public addresses the database has no country for.
	DefaultAction string `json:"defaultAction,omitempty"`

	// Countries are ISO 3166-1 alpha-2 codes, e.g. "US". Both lists may be
	// set; defaultAction decides which one is used.
	AllowedCountries []string `json:"allowedCountries,omitempty"`
	BlockedCountries []string `json:"blockedCountries,omitempty"`

	// IPs or CIDRs that are allowed / blocked regardless of country. When an
	// address matches both lists, the more specific (longer) prefix wins; on
	// a tie, blocking wins.
	AllowedIPs []string `json:"allowedIPs,omitempty"`
	BlockedIPs []string `json:"blockedIPs,omitempty"`

	// AllowPrivate allows private, loopback and link-local client addresses,
	// which have no country.
	AllowPrivate bool `json:"allowPrivate,omitempty"`

	// TrustedProxies lists the IPs/CIDRs of proxies in front of Traefik
	// (load balancer, CDN). Only when the direct peer is one of them is the
	// client address taken from ClientIPHeader. Never trust a header from
	// an arbitrary client: it can be forged.
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// ClientIPHeader is read when the peer is a trusted proxy. For
	// X-Forwarded-For the right-most untrusted address is used; any other
	// header must hold exactly one address (e.g. CF-Connecting-IP).
	ClientIPHeader string `json:"clientIPHeader,omitempty"`

	// Enrichment headers. When set, they are added to every request (allowed
	// requests carry them to the backend; for blocked ones they are visible
	// to Traefik's access log) and always stripped from incoming requests,
	// so clients cannot inject them.
	CountryHeader string `json:"countryHeader,omitempty"` // e.g. X-Geoblock-Country: US
	ASNHeader     string `json:"asnHeader,omitempty"`     // e.g. X-Geoblock-ASN: AS15169
	ASOrgHeader   string `json:"asOrgHeader,omitempty"`   // e.g. X-Geoblock-AS-Org: Google LLC

	// BlockedStatusCode is returned to blocked clients.
	BlockedStatusCode int `json:"blockedStatusCode,omitempty"`
	// BlockedBody is an optional plain-text body for blocked clients (at
	// most 4096 bytes). Default: no body, just the status code, so Traefik's
	// errors middleware (or the client) decides what to show.
	BlockedBody string `json:"blockedBody,omitempty"`
	// FailOpen lets requests through while no database is available (for
	// example during the very first download). Default: block them.
	FailOpen bool `json:"failOpen,omitempty"`
	// ReasonHeader names a request header that is set on blocked requests
	// to the reason, e.g. "country_blocked country=RU ip=77.88.1.1". It is
	// not sent to the client; add it to Traefik's access log with
	// accessLog.fields.headers.names.<ReasonHeader>: keep. Set to "-" to
	// disable.
	ReasonHeader string `json:"reasonHeader,omitempty"`
	// LogBlocked logs every blocked request.
	LogBlocked bool `json:"logBlocked,omitempty"`

	// DatabaseFile uses a local MMDB file you manage yourself instead of
	// downloading one. It is reloaded automatically when it changes.
	DatabaseFile string `json:"databaseFile,omitempty"`
	// DatabaseURL is an https URL of an MMDB file (optionally gzipped).
	// {YYYY} and {MM} expand to the current year and month.
	DatabaseURL string `json:"databaseURL,omitempty"`
	// ASNDatabaseURL / ASNDatabaseFile name an ASN database (e.g. DB-IP ASN
	// Lite) for asnHeader / asOrgHeader. Without one, ASN data is read from
	// the main database if it has any (IPinfo Lite does).
	ASNDatabaseURL  string `json:"asnDatabaseURL,omitempty"`
	ASNDatabaseFile string `json:"asnDatabaseFile,omitempty"`
	// CacheDir stores the downloaded database so restarts need no download.
	// Mount it on a volume to keep it across container restarts.
	CacheDir string `json:"cacheDir,omitempty"`
	// UpdateInterval is how often to check for a new database, e.g. "24h"
	// or "7d". Minimum 1h.
	UpdateInterval string `json:"updateInterval,omitempty"`
	// MaxDatabaseSizeMB caps the decompressed database size.
	MaxDatabaseSizeMB int `json:"maxDatabaseSizeMB,omitempty"`
}

// CreateConfig returns the default configuration.
func CreateConfig() *Config {
	return &Config{
		AllowPrivate:      true,
		ClientIPHeader:    "X-Forwarded-For",
		ReasonHeader:      "X-Geoblock-Reason",
		BlockedStatusCode: http.StatusForbidden,
		DatabaseURL:       defaultDatabaseURL,
		CacheDir:          filepath.Join(os.TempDir(), cacheDirName),
		UpdateInterval:    "7d",
		MaxDatabaseSizeMB: defaultMaxDBBytes >> 20,
	}
}

// GeoBlock is the middleware.
type GeoBlock struct {
	next http.Handler
	name string
	src  *dbSource
	asn  *dbSource // optional ASN database

	allowedCountries map[string]bool
	blockedCountries map[string]bool
	allowedIPs       []netip.Prefix
	blockedIPs       []netip.Prefix
	defaultAllow     bool
	allowPrivate     bool
	trustedProxies   []netip.Prefix
	clientIPHeader   string
	countryHeader    string
	asnHeader        string
	asOrgHeader      string
	reasonHeader     string
	ownHeaders       map[string]bool // normalized names of the headers above
	statusCode       int
	blockedBody      []byte
	failOpen         bool
	logBlocked       bool
}

// New creates the middleware. Configuration errors are returned instead of
// being silently ignored, so a typo cannot quietly disable blocking.
func New(_ context.Context, next http.Handler, cfg *Config, name string) (http.Handler, error) {
	if next == nil {
		return nil, errors.New("geoblock-localdb: no next handler")
	}
	if cfg == nil {
		cfg = CreateConfig()
	}
	g, srcCfg, asnCfg, err := buildMiddleware(next, cfg, name)
	if err != nil {
		return nil, fmt.Errorf("geoblock-localdb %s: %w", name, err)
	}
	g.src = getSource(srcCfg)
	if asnCfg != nil {
		g.asn = getSource(*asnCfg)
	}
	return g, nil
}

func buildMiddleware(next http.Handler, cfg *Config, name string) (*GeoBlock, sourceConfig, *sourceConfig, error) {
	var sc sourceConfig
	var asn *sourceConfig
	g := &GeoBlock{
		next:         next,
		name:         name,
		allowPrivate: cfg.AllowPrivate,
		failOpen:     cfg.FailOpen,
		logBlocked:   cfg.LogBlocked,
		statusCode:   cfg.BlockedStatusCode,
	}

	var err error
	if g.allowedCountries, err = parseCountries(cfg.AllowedCountries); err != nil {
		return nil, sc, asn, fmt.Errorf("allowedCountries: %w", err)
	}
	if g.blockedCountries, err = parseCountries(cfg.BlockedCountries); err != nil {
		return nil, sc, asn, fmt.Errorf("blockedCountries: %w", err)
	}
	if g.allowedIPs, err = parsePrefixes(cfg.AllowedIPs); err != nil {
		return nil, sc, asn, fmt.Errorf("allowedIPs: %w", err)
	}
	if g.blockedIPs, err = parsePrefixes(cfg.BlockedIPs); err != nil {
		return nil, sc, asn, fmt.Errorf("blockedIPs: %w", err)
	}
	if g.trustedProxies, err = parsePrefixes(cfg.TrustedProxies); err != nil {
		return nil, sc, asn, fmt.Errorf("trustedProxies: %w", err)
	}

	switch strings.ToLower(strings.TrimSpace(cfg.DefaultAction)) {
	case "":
		return nil, sc, asn, errors.New(`defaultAction is required: "block" (allow only allowedCountries) or "allow" (block only blockedCountries)`)
	case "allow":
		g.defaultAllow = true
	case "block":
		g.defaultAllow = false
	default:
		return nil, sc, asn, fmt.Errorf("defaultAction must be \"allow\" or \"block\", got %q", cfg.DefaultAction)
	}

	if g.statusCode == 0 {
		g.statusCode = http.StatusForbidden
	}
	if g.statusCode < 200 || g.statusCode > 599 || http.StatusText(g.statusCode) == "" {
		return nil, sc, asn, fmt.Errorf("blockedStatusCode %d is not a valid HTTP status", g.statusCode)
	}

	if len(cfg.BlockedBody) > 4096 {
		return nil, sc, asn, errors.New("blockedBody must be at most 4096 bytes")
	}
	if cfg.BlockedBody != "" {
		g.blockedBody = []byte(cfg.BlockedBody)
	}

	if g.clientIPHeader, err = parseHeaderName(cfg.ClientIPHeader, "X-Forwarded-For"); err != nil {
		return nil, sc, asn, fmt.Errorf("clientIPHeader: %w", err)
	}
	if g.countryHeader, err = parseHeaderName(cfg.CountryHeader, ""); err != nil {
		return nil, sc, asn, fmt.Errorf("countryHeader: %w", err)
	}
	if g.asnHeader, err = parseHeaderName(cfg.ASNHeader, ""); err != nil {
		return nil, sc, asn, fmt.Errorf("asnHeader: %w", err)
	}
	if g.asOrgHeader, err = parseHeaderName(cfg.ASOrgHeader, ""); err != nil {
		return nil, sc, asn, fmt.Errorf("asOrgHeader: %w", err)
	}
	if strings.TrimSpace(cfg.ReasonHeader) != "-" {
		if g.reasonHeader, err = parseHeaderName(cfg.ReasonHeader, ""); err != nil {
			return nil, sc, asn, fmt.Errorf("reasonHeader: %w", err)
		}
	}

	g.ownHeaders = map[string]bool{}
	for _, h := range []string{g.countryHeader, g.asnHeader, g.asOrgHeader, g.reasonHeader} {
		if h != "" {
			g.ownHeaders[normalizeHeaderName(h)] = true
		}
	}

	// Database source.
	maxMB := cfg.MaxDatabaseSizeMB
	if maxMB <= 0 {
		maxMB = defaultMaxDBBytes >> 20
	}
	if maxMB > 4096 {
		return nil, sc, asn, errors.New("maxDatabaseSizeMB must be at most 4096")
	}
	sc.MaxDBSize = int64(maxMB) << 20

	if sc.Interval, err = parseInterval(cfg.UpdateInterval); err != nil {
		return nil, sc, asn, fmt.Errorf("updateInterval: %w", err)
	}

	cacheDir := cfg.CacheDir
	if cacheDir == "" {
		cacheDir = filepath.Join(os.TempDir(), cacheDirName)
	}
	cacheDir = filepath.Clean(cacheDir)

	dbURL := strings.TrimSpace(cfg.DatabaseURL)
	if dbURL == "" {
		dbURL = defaultDatabaseURL
	}
	if err := sc.setLocation(cfg.DatabaseFile, dbURL, cacheDir); err != nil {
		return nil, sc, asn, fmt.Errorf("databaseURL: %w", err)
	}
	if cfg.ASNDatabaseFile != "" || strings.TrimSpace(cfg.ASNDatabaseURL) != "" {
		a := sourceConfig{Interval: sc.Interval, MaxDBSize: sc.MaxDBSize, Kind: kindASN}
		if err := a.setLocation(cfg.ASNDatabaseFile, strings.TrimSpace(cfg.ASNDatabaseURL), cacheDir); err != nil {
			return nil, sc, asn, fmt.Errorf("asnDatabaseURL: %w", err)
		}
		asn = &a
	}

	// Point out lists that the chosen mode ignores.
	if g.defaultAllow && len(g.allowedCountries) > 0 {
		infoLog.Printf("geoblock-localdb %s: defaultAction is allow, so allowedCountries has no effect", name)
	}
	if !g.defaultAllow && len(g.blockedCountries) > 0 {
		infoLog.Printf("geoblock-localdb %s: defaultAction is block, so blockedCountries has no effect", name)
	}
	return g, sc, asn, nil
}

// setLocation points c at a local file (if given) or a download URL.
func (c *sourceConfig) setLocation(file, rawURL, cacheDir string) error {
	if file != "" {
		c.File = filepath.Clean(file)
		return nil
	}
	if err := validateDownloadURL(rawURL); err != nil {
		return err
	}
	c.URL = rawURL
	c.CacheDir = cacheDir
	return nil
}

// Reason codes. They are stable, so access-log filters can rely on them.
const (
	reasonIPAllowed         = "ip_allowed"
	reasonIPBlocked         = "ip_blocked"
	reasonPrivate           = "private_address"
	reasonCountryAllowed    = "country_allowed"
	reasonCountryBlocked    = "country_blocked"
	reasonCountryNotAllowed = "country_not_allowed" // block mode, country not on allowedCountries
	reasonDefault           = "default_action"      // allow mode, country not blocked
	reasonUnknownCountry    = "unknown_country"
	reasonNoDatabase        = "database_unavailable"
	reasonLookupError       = "lookup_error"
	reasonBadClientIP       = "invalid_client_ip"
)

// ServeHTTP implements http.Handler.
func (g *GeoBlock) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	g.stripOwnHeaders(req.Header)

	ip, err := g.clientIP(req)
	if err != nil {
		g.block(rw, req, netip.Addr{}, "", reasonBadClientIP, err.Error())
		return
	}

	allow, country, reason := g.decide(ip)
	g.enrich(req, ip)
	if !allow {
		g.block(rw, req, ip, country, reason, "")
		return
	}
	g.next.ServeHTTP(rw, req)
}

// stripOwnHeaders removes client-supplied copies of our headers, so neither
// the backend nor the access log can be fed forged values. Spellings with
// "_" instead of "-" (X_Geoblock_Country) and any letter case are removed
// too: Go keeps them as separate headers, but CGI-style backends (PHP, some
// WSGI servers) turn both into the same HTTP_X_GEOBLOCK_COUNTRY variable.
func (g *GeoBlock) stripOwnHeaders(h http.Header) {
	if len(g.ownHeaders) == 0 {
		return
	}
	var forged []string
	for k := range h {
		if g.ownHeaders[normalizeHeaderName(k)] {
			forged = append(forged, k)
		}
	}
	for _, k := range forged {
		delete(h, k)
	}
}

// normalizeHeaderName folds case and treats "_" like "-".
func normalizeHeaderName(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "_", "-")
}

// decide applies the rules to ip. It returns whether the request is allowed,
// the resolved country (if any) and a reason code.
func (g *GeoBlock) decide(ip netip.Addr) (allow bool, country string, reason string) {
	allowLen := longestMatch(g.allowedIPs, ip)
	blockLen := longestMatch(g.blockedIPs, ip)
	if blockLen >= 0 && blockLen >= allowLen {
		return false, "", reasonIPBlocked
	}
	if allowLen >= 0 {
		return true, "", reasonIPAllowed
	}

	if isNonPublic(ip) {
		return g.allowPrivate, "", reasonPrivate
	}

	db := g.src.current()
	if db == nil {
		return g.failOpen, "", reasonNoDatabase
	}

	info, err := db.cachedLookup(ip)
	if err != nil {
		return false, "", reasonLookupError
	}
	country = info.Country

	switch {
	case country == "":
		return g.defaultAllow, "", reasonUnknownCountry
	case g.defaultAllow && g.blockedCountries[country]:
		return false, country, reasonCountryBlocked
	case g.defaultAllow:
		return true, country, reasonDefault
	case g.allowedCountries[country]:
		return true, country, reasonCountryAllowed
	default:
		return false, country, reasonCountryNotAllowed
	}
}

// enrich sets the configured enrichment headers. Lookups are cached, so the
// second lookup of the same address (after decide) is a map hit.
func (g *GeoBlock) enrich(req *http.Request, ip netip.Addr) {
	if (g.countryHeader == "" && g.asnHeader == "" && g.asOrgHeader == "") || isNonPublic(ip) {
		return
	}
	var info geoInfo
	if db := g.src.current(); db != nil {
		info, _ = db.cachedLookup(ip)
	}
	if g.asn != nil {
		// A separate ASN database replaces whatever the main one had.
		// (Plain assignments: Yaegi has dropped values in tuple
		// assignments that mix constants and variables.)
		var a geoInfo
		if db := g.asn.current(); db != nil {
			a, _ = db.cachedLookup(ip)
		}
		info.ASN = a.ASN
		info.ASOrg = a.ASOrg
	}
	if g.countryHeader != "" && info.Country != "" {
		req.Header.Set(g.countryHeader, headerSafe(info.Country))
	}
	if g.asnHeader != "" && info.ASN != 0 {
		req.Header.Set(g.asnHeader, "AS"+strconv.FormatUint(info.ASN, 10))
	}
	if g.asOrgHeader != "" && info.ASOrg != "" {
		req.Header.Set(g.asOrgHeader, headerSafe(info.ASOrg))
	}
}

// headerSafe makes database text safe for a header value: no control
// characters (header injection), bounded length.
func headerSafe(s string) string {
	return strings.TrimSpace(sanitizeForLog(truncate(s, 128)))
}

// block rejects the request. The reason is recorded in reasonHeader on the
// *request*: Traefik's access log shares the request's header map, so it can
// log it (as request_<Header>), while the client never sees it.
func (g *GeoBlock) block(rw http.ResponseWriter, req *http.Request, ip netip.Addr, country, reason, detail string) {
	summary := reason
	if country != "" {
		summary += " country=" + country
	}
	if ip.IsValid() {
		summary += " ip=" + ip.String()
	}

	if g.reasonHeader != "" {
		req.Header.Set(g.reasonHeader, summary)
	}
	if g.logBlocked {
		if detail != "" {
			summary += " (" + sanitizeForLog(detail) + ")"
		}
		line := fmt.Sprintf("geoblock-localdb %s: blocked %s %s%s: %s",
			g.name, sanitizeForLog(req.Method), sanitizeForLog(req.Host), sanitizeForLog(req.URL.Path), summary)
		// Strip line breaks from the finished line as well, so no request
		// value can start a forged log entry. (Explicit ReplaceAll calls are
		// what CodeQL's go/log-injection check recognizes as sanitizing.)
		line = strings.ReplaceAll(line, "\n", "")
		line = strings.ReplaceAll(line, "\r", "")
		infoLog.Print(line) // #nosec G706 -- sanitized above
	}

	h := rw.Header()
	h.Set("Cache-Control", "no-store")
	if len(g.blockedBody) == 0 || g.statusCode == http.StatusNoContent || g.statusCode == http.StatusNotModified {
		rw.WriteHeader(g.statusCode)
		return
	}
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	rw.WriteHeader(g.statusCode)
	_, _ = rw.Write(g.blockedBody)
}

// clientIP determines the client address. The TCP peer is authoritative
// unless it is a trusted proxy, in which case the configured header is used.
func (g *GeoBlock) clientIP(req *http.Request) (netip.Addr, error) {
	peer, err := parseRemoteAddr(req.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	if !containsAddr(g.trustedProxies, peer) {
		return peer, nil
	}

	values := req.Header.Values(g.clientIPHeader)
	if len(values) == 0 {
		return peer, nil
	}

	if g.clientIPHeader != "X-Forwarded-For" {
		if len(values) != 1 {
			return netip.Addr{}, fmt.Errorf("multiple %s headers", g.clientIPHeader)
		}
		return parseIP(values[0])
	}

	// Walk X-Forwarded-For right to left: entries were appended by each
	// proxy, so the right-most address not belonging to a trusted proxy is
	// the first one a client could not have forged.
	var hops []string
	for _, v := range values {
		hops = append(hops, strings.Split(v, ",")...)
	}
	var last netip.Addr
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := parseIP(hops[i])
		if err != nil {
			return netip.Addr{}, fmt.Errorf("X-Forwarded-For: %w", err)
		}
		if !containsAddr(g.trustedProxies, ip) {
			return ip, nil
		}
		last = ip
	}
	return last, nil // every hop is a trusted proxy
}

// ---- helpers ----------------------------------------------------------------

func parseRemoteAddr(s string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap(), nil
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	return parseIP(s)
}

func parseIP(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid client address %q", sanitizeForLog(truncate(s, 64)))
	}
	return ip.WithZone("").Unmap(), nil
}

func parseCountries(list []string) (map[string]bool, error) {
	m := make(map[string]bool, len(list))
	for _, c := range list {
		c = strings.ToUpper(strings.TrimSpace(c))
		if len(c) != 2 || c[0] < 'A' || c[0] > 'Z' || c[1] < 'A' || c[1] > 'Z' {
			return nil, fmt.Errorf("%q is not an ISO 3166-1 alpha-2 country code", c)
		}
		m[c] = true
	}
	return m, nil
}

func parsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", s)
			}
			if p.Addr().Is4In6() {
				bits := p.Bits() - 96
				if bits < 0 {
					return nil, fmt.Errorf("invalid CIDR %q", s)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), bits)
			}
			out = append(out, p.Masked())
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP %q", s)
		}
		ip = ip.Unmap()
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return out, nil
}

// longestMatch returns the prefix length of the most specific prefix
// containing ip, or -1.
func longestMatch(prefixes []netip.Prefix, ip netip.Addr) int {
	best := -1
	for _, p := range prefixes {
		if p.Bits() > best && p.Contains(ip) {
			best = p.Bits()
		}
	}
	return best
}

func containsAddr(prefixes []netip.Prefix, ip netip.Addr) bool {
	return longestMatch(prefixes, ip) >= 0
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isNonPublic(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() || cgnat.Contains(ip)
}

func parseHeaderName(s, def string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return def, nil
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c == '-' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !ok {
			return "", fmt.Errorf("invalid header name %q", s)
		}
	}
	return http.CanonicalHeaderKey(s), nil
}

func parseInterval(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return defaultInterval, nil
	}
	var d time.Duration
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 || n > 3650 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
	}
	if d < minInterval {
		return 0, fmt.Errorf("must be at least %s", minInterval)
	}
	return d, nil
}

// sanitizeForLog keeps request-controlled text from forging log lines.
func sanitizeForLog(s string) string {
	s = truncate(s, 256)
	s = strings.ReplaceAll(s, "\n", "?")
	s = strings.ReplaceAll(s, "\r", "?")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
