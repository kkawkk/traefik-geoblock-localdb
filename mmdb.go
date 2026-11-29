package traefik_geoblock_localdb

// A small, self-contained reader for the MaxMind DB (MMDB) format, which is
// what DB-IP, MaxMind GeoLite2 and IPinfo publish their databases in.
//
// It is written against the public format specification
// (https://maxmind.github.io/MaxMind-DB/) using only the standard library,
// because Traefik runs plugins in the Yaegi interpreter, which cannot load
// packages that use unsafe, cgo or mmap.
//
// Every read is bounds-checked: a truncated or malicious database file must
// return an error, never panic or loop.

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

const (
	maxMetadataSize = 128 * 1024 // the spec bounds the metadata section to 128 KiB
	maxDecodeDepth  = 32         // nesting limit for maps/arrays
	maxDecodeSteps  = 1 << 16    // values one decoder may visit (pointer bombs)
	maxCacheEntries = 16384      // lookup cache size; flushed when full
)

// Data section type numbers from the specification.
const (
	mmdbExtended = 0
	mmdbPointer  = 1
	mmdbString   = 2
	mmdbDouble   = 3
	mmdbBytes    = 4
	mmdbUint16   = 5
	mmdbUint32   = 6
	mmdbMap      = 7
	mmdbInt32    = 8
	mmdbUint64   = 9
	mmdbUint128  = 10
	mmdbArray    = 11
	mmdbContain  = 12
	mmdbEnd      = 13
	mmdbBool     = 14
	mmdbFloat    = 15
)

var errCorrupt = errors.New("mmdb: corrupt database")

// mmdbReader is an immutable, in-memory MMDB database. It is safe for
// concurrent use.
type mmdbReader struct {
	buf         []byte
	nodeCount   uint
	recordSize  uint
	ipVersion   uint
	treeSize    uint
	ipv4Start   uint // node reached after walking 96 zero bits (IPv6 trees)
	ipv4Depth   int
	dbType      string
	buildEpoch  uint64
	dataSection []byte

	// Lookups are slow-ish under Yaegi (hundreds of microseconds), so
	// results are cached per database. A new database brings a new, empty
	// cache. When full the cache is flushed, which bounds memory even if a
	// client rotates through many addresses.
	cacheMu sync.Mutex
	cache   map[netip.Addr]geoInfo
}

// openMMDB parses buf as an MMDB database. buf must not be modified afterwards.
func openMMDB(buf []byte) (*mmdbReader, error) {
	start := len(buf) - maxMetadataSize
	if start < 0 {
		start = 0
	}
	idx := bytes.LastIndex(buf[start:], metadataMarker)
	if idx < 0 {
		return nil, errors.New("mmdb: metadata marker not found (not an MMDB file?)")
	}
	metaStart := start + idx + len(metadataMarker)
	meta := &mmdbDecoder{buf: buf[metaStart:]}

	raw, _, err := meta.decode(0, 0)
	if err != nil {
		return nil, fmt.Errorf("mmdb: reading metadata: %w", err)
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return nil, errors.New("mmdb: metadata is not a map")
	}

	r := &mmdbReader{buf: buf}
	r.nodeCount = metaUint(m, "node_count")
	r.recordSize = metaUint(m, "record_size")
	r.ipVersion = metaUint(m, "ip_version")
	r.buildEpoch = uint64(metaUint(m, "build_epoch"))
	if s, ok := m["database_type"].(string); ok {
		r.dbType = s
	}

	if major := metaUint(m, "binary_format_major_version"); major != 2 {
		return nil, fmt.Errorf("mmdb: unsupported binary format version %d", major)
	}
	if r.recordSize != 24 && r.recordSize != 28 && r.recordSize != 32 {
		return nil, fmt.Errorf("mmdb: unsupported record size %d", r.recordSize)
	}
	if r.ipVersion != 4 && r.ipVersion != 6 {
		return nil, fmt.Errorf("mmdb: unsupported ip version %d", r.ipVersion)
	}
	if r.nodeCount == 0 {
		return nil, errors.New("mmdb: empty search tree")
	}

	r.treeSize = r.nodeCount * r.recordSize / 4 // two records per node, recordSize bits each
	dataStart := r.treeSize + 16                // 16 zero bytes separate tree and data
	if r.treeSize/r.nodeCount != r.recordSize/4 || dataStart > uint(start+idx) {
		return nil, errCorrupt
	}
	r.dataSection = buf[dataStart : start+idx]

	if r.ipVersion == 6 {
		node := uint(0)
		depth := 0
		for ; depth < 96 && node < r.nodeCount; depth++ {
			node, err = r.readRecord(node, 0)
			if err != nil {
				return nil, err
			}
		}
		r.ipv4Start, r.ipv4Depth = node, depth
	}

	return r, nil
}

func metaUint(m map[string]interface{}, key string) uint {
	switch v := m[key].(type) {
	case uint64:
		if v > math.MaxUint32 && key != "build_epoch" {
			return 0
		}
		return uint(v)
	default:
		return 0
	}
}

// readRecord returns the left (bit == 0) or right (bit == 1) record of node.
func (r *mmdbReader) readRecord(node uint, bit uint) (uint, error) {
	b := r.buf
	switch r.recordSize {
	case 24:
		off := node*6 + bit*3
		if off+3 > uint(len(b)) {
			return 0, errCorrupt
		}
		return uint(b[off])<<16 | uint(b[off+1])<<8 | uint(b[off+2]), nil
	case 28:
		off := node * 7
		if off+7 > uint(len(b)) {
			return 0, errCorrupt
		}
		if bit == 0 {
			return uint(b[off+3]&0xf0)<<20 | uint(b[off])<<16 | uint(b[off+1])<<8 | uint(b[off+2]), nil
		}
		return uint(b[off+3]&0x0f)<<24 | uint(b[off+4])<<16 | uint(b[off+5])<<8 | uint(b[off+6]), nil
	default: // 32
		off := node*8 + bit*4
		if off+4 > uint(len(b)) {
			return 0, errCorrupt
		}
		return uint(b[off])<<24 | uint(b[off+1])<<16 | uint(b[off+2])<<8 | uint(b[off+3]), nil
	}
}

// lookupOffset walks the search tree for ip. It returns the offset of the
// record in the data section and the prefix length of the matching network,
// or found == false when the database has no data for ip.
func (r *mmdbReader) lookupOffset(ip netip.Addr) (offset uint, prefixLen int, found bool, err error) {
	ip = ip.Unmap()
	var bits []byte
	node := uint(0)
	depth := 0

	if ip.Is4() {
		a := ip.As4()
		bits = a[:]
		if r.ipVersion == 6 {
			node = r.ipv4Start
			depth = r.ipv4Depth
		}
	} else {
		if r.ipVersion == 4 {
			return 0, 0, false, nil // IPv6 address, IPv4-only database
		}
		a := ip.As16()
		bits = a[:]
	}

	total := len(bits) * 8
	for i := 0; i < total && node < r.nodeCount; i++ {
		bit := uint(bits[i>>3]>>(7-uint(i&7))) & 1
		node, err = r.readRecord(node, bit)
		if err != nil {
			return 0, 0, false, err
		}
		depth++
	}

	switch {
	case node == r.nodeCount:
		return 0, depth, false, nil
	case node < r.nodeCount:
		return 0, 0, false, errCorrupt // ran out of address bits inside the tree
	}

	off := node - r.nodeCount - 16
	if node-r.nodeCount < 16 || off >= uint(len(r.dataSection)) {
		return 0, 0, false, errCorrupt
	}
	if ip.Is4() && r.ipVersion == 6 {
		depth -= 96 // report an IPv4 prefix length
		if depth < 0 {
			depth = 0
		}
	}
	return off, depth, true, nil
}

// geoInfo is what the plugin reads from a database record. Fields the
// database doesn't have stay empty.
type geoInfo struct {
	Country string // ISO 3166-1 alpha-2, upper case
	ASN     uint64 // autonomous system number, 0 if unknown
	ASOrg   string // autonomous system organization
}

// cachedLookup is lookup with a bounded result cache.
func (r *mmdbReader) cachedLookup(ip netip.Addr) (geoInfo, error) {
	r.cacheMu.Lock()
	g, ok := r.cache[ip]
	r.cacheMu.Unlock()
	if ok {
		return g, nil
	}
	g, err := r.lookup(ip)
	if err != nil {
		return geoInfo{}, err
	}
	r.cacheMu.Lock()
	if r.cache == nil || len(r.cache) >= maxCacheEntries {
		r.cache = make(map[netip.Addr]geoInfo, 1024)
	}
	r.cache[ip] = g
	r.cacheMu.Unlock()
	return g, nil
}

// Field locations, tried in order. They cover DB-IP and MaxMind GeoLite2
// (country and ASN databases) and IPinfo Lite.
var (
	countryPaths = [][]string{{"country", "iso_code"}, {"registered_country", "iso_code"}, {"country_code"}}
	asnPaths     = [][]string{{"autonomous_system_number"}, {"asn"}}
	asOrgPaths   = [][]string{{"autonomous_system_organization"}, {"as_name"}}
)

// lookup returns what the database knows about ip (zero geoInfo if nothing).
func (r *mmdbReader) lookup(ip netip.Addr) (geoInfo, error) {
	var g geoInfo
	off, _, found, err := r.lookupOffset(ip)
	if err != nil || !found {
		return g, err
	}
	d := &mmdbDecoder{buf: r.dataSection}

	first := func(paths [][]string) (interface{}, error) {
		for _, p := range paths {
			v, err := d.lookupPath(off, p)
			if err != nil {
				return nil, err
			}
			if v != nil && v != "" {
				return v, nil
			}
		}
		return nil, nil
	}

	v, err := first(countryPaths)
	if err != nil {
		return g, err
	}
	if s, ok := v.(string); ok {
		g.Country = validCountry(s)
	}

	if v, err = first(asnPaths); err != nil {
		return g, err
	}
	switch n := v.(type) {
	case uint64:
		g.ASN = n
	case string: // IPinfo: "AS13335"
		if u, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(n), "AS"), 10, 32); err == nil {
			g.ASN = u
		}
	}

	if v, err = first(asOrgPaths); err != nil {
		return g, err
	}
	if s, ok := v.(string); ok {
		g.ASOrg = s
	}
	return g, nil
}

// validCountry returns s upper-cased if it is a two-letter code, otherwise
// "" (unknown). Database text ends up in headers and logs, so anything else
// is rejected rather than passed on.
func validCountry(s string) string {
	if len(s) != 2 {
		return ""
	}
	s = strings.ToUpper(s)
	if s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return ""
	}
	return s
}

// lookupCountry returns the country code for ip, or "" if unknown.
func (r *mmdbReader) lookupCountry(ip netip.Addr) (string, error) {
	g, err := r.lookup(ip)
	return g.Country, err
}

// mmdbDecoder decodes values from a data (or metadata) section.
type mmdbDecoder struct {
	buf []byte
	// steps counts the values visited. Pointers let a hostile file reuse
	// one value many times (8 pointers per level, 15 levels = 8^15 values
	// from a few hundred bytes), so depth alone does not bound the work.
	steps int
}

// step charges one visited value against the budget.
func (d *mmdbDecoder) step() error {
	d.steps++
	if d.steps > maxDecodeSteps {
		return errors.New("mmdb: corrupt database (decode limit exceeded)")
	}
	return nil
}

// ctrl decodes a control byte (and size / extended type bytes) at off. For
// pointers, size holds the decoded pointer target.
func (d *mmdbDecoder) ctrl(off uint) (typ int, size uint, next uint, err error) {
	b := d.buf
	if off >= uint(len(b)) {
		return 0, 0, 0, errCorrupt
	}
	c := b[off]
	off++
	typ = int(c >> 5)

	if typ == mmdbPointer {
		ss := uint(c>>3) & 3
		need := ss + 1
		if off+need > uint(len(b)) {
			return 0, 0, 0, errCorrupt
		}
		v := uint(c & 7)
		switch ss {
		case 0:
			size = v<<8 | uint(b[off])
		case 1:
			size = (v<<16 | uint(b[off])<<8 | uint(b[off+1])) + 2048
		case 2:
			size = (v<<24 | uint(b[off])<<16 | uint(b[off+1])<<8 | uint(b[off+2])) + 526336
		default:
			size = uint(b[off])<<24 | uint(b[off+1])<<16 | uint(b[off+2])<<8 | uint(b[off+3])
		}
		return typ, size, off + need, nil
	}

	if typ == mmdbExtended {
		if off >= uint(len(b)) {
			return 0, 0, 0, errCorrupt
		}
		typ = 7 + int(b[off])
		off++
		if typ < 8 || typ > mmdbFloat {
			return 0, 0, 0, fmt.Errorf("mmdb: invalid extended type %d", typ)
		}
	}

	size = uint(c & 0x1f)
	if size >= 29 {
		n := size - 28
		if off+n > uint(len(b)) {
			return 0, 0, 0, errCorrupt
		}
		switch n {
		case 1:
			size = 29 + uint(b[off])
		case 2:
			size = 285 + (uint(b[off])<<8 | uint(b[off+1]))
		default:
			size = 65821 + (uint(b[off])<<16 | uint(b[off+1])<<8 | uint(b[off+2]))
		}
		off += n
	}
	return typ, size, off, nil
}

// resolve follows a pointer at off, if there is one, and returns the offset
// where the value actually lives.
func (d *mmdbDecoder) resolve(off uint) (uint, error) {
	typ, size, _, err := d.ctrl(off)
	if err != nil {
		return 0, err
	}
	if typ != mmdbPointer {
		return off, nil
	}
	if size >= uint(len(d.buf)) {
		return 0, errCorrupt
	}
	// Pointers to pointers are invalid per the spec.
	if t, _, _, err := d.ctrl(size); err != nil || t == mmdbPointer {
		return 0, errCorrupt
	}
	return size, nil
}

// skip returns the offset just past the value at off.
func (d *mmdbDecoder) skip(off uint, depth int) (uint, error) {
	if depth > maxDecodeDepth {
		return 0, errCorrupt
	}
	if err := d.step(); err != nil {
		return 0, err
	}
	typ, size, next, err := d.ctrl(off)
	if err != nil {
		return 0, err
	}
	switch typ {
	case mmdbPointer, mmdbBool:
		return next, nil
	case mmdbMap:
		for i := uint(0); i < size*2; i++ {
			if next, err = d.skip(next, depth+1); err != nil {
				return 0, err
			}
		}
		return next, nil
	case mmdbArray:
		for i := uint(0); i < size; i++ {
			if next, err = d.skip(next, depth+1); err != nil {
				return 0, err
			}
		}
		return next, nil
	default:
		if next+size > uint(len(d.buf)) {
			return 0, errCorrupt
		}
		return next + size, nil
	}
}

// lookupPath navigates nested maps starting at off and decodes the value at
// path. It returns nil when a key is missing or a non-map is encountered.
//
// Written without := shadowing inside the loops: Yaegi (Traefik's
// interpreter) has mishandled shadowed variables in nested loops.
func (d *mmdbDecoder) lookupPath(off uint, path []string) (interface{}, error) {
	var (
		err   error
		typ   int
		size  uint
		pos   uint
		key   interface{}
		found bool
	)
	for _, want := range path {
		off, err = d.resolve(off)
		if err != nil {
			return nil, err
		}
		typ, size, pos, err = d.ctrl(off)
		if err != nil {
			return nil, err
		}
		if typ != mmdbMap {
			return nil, nil
		}
		found = false
		for i := uint(0); i < size && !found; i++ {
			key, pos, err = d.decode(pos, 1)
			if err != nil {
				return nil, err
			}
			ks, ok := key.(string)
			if !ok {
				return nil, errCorrupt
			}
			if ks == want {
				off = pos
				found = true
			} else {
				pos, err = d.skip(pos, 1)
				if err != nil {
					return nil, err
				}
			}
		}
		if !found {
			return nil, nil
		}
	}
	v, _, err := d.decode(off, 0)
	return v, err
}

// decode fully decodes the value at off. Maps become map[string]interface{},
// arrays []interface{}, unsigned integers uint64, signed int64, floats
// float64. It returns the offset after the value.
func (d *mmdbDecoder) decode(off uint, depth int) (interface{}, uint, error) {
	if depth > maxDecodeDepth {
		return nil, 0, errCorrupt
	}
	if err := d.step(); err != nil {
		return nil, 0, err
	}
	typ, size, next, err := d.ctrl(off)
	if err != nil {
		return nil, 0, err
	}

	if typ == mmdbPointer {
		if size >= uint(len(d.buf)) {
			return nil, 0, errCorrupt
		}
		if t, _, _, err := d.ctrl(size); err != nil || t == mmdbPointer {
			return nil, 0, errCorrupt
		}
		v, _, err := d.decode(size, depth+1)
		return v, next, err
	}

	switch typ {
	case mmdbMap:
		m := make(map[string]interface{}, int(minUint(size, 64)))
		for i := uint(0); i < size; i++ {
			k, n, err := d.decode(next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, 0, errCorrupt
			}
			v, n2, err := d.decode(n, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[ks] = v
			next = n2
		}
		return m, next, nil
	case mmdbArray:
		a := make([]interface{}, 0, int(minUint(size, 64)))
		for i := uint(0); i < size; i++ {
			v, n, err := d.decode(next, depth+1)
			if err != nil {
				return nil, 0, err
			}
			a = append(a, v)
			next = n
		}
		return a, next, nil
	case mmdbBool:
		if size > 1 {
			return nil, 0, errCorrupt
		}
		return size == 1, next, nil
	case mmdbEnd, mmdbContain:
		return nil, next, nil
	}

	if next+size > uint(len(d.buf)) {
		return nil, 0, errCorrupt
	}
	b := d.buf[next : next+size]
	end := next + size

	switch typ {
	case mmdbString:
		return string(b), end, nil
	case mmdbBytes:
		return append([]byte(nil), b...), end, nil
	case mmdbDouble:
		if size != 8 {
			return nil, 0, errCorrupt
		}
		return math.Float64frombits(beUint(b)), end, nil
	case mmdbFloat:
		if size != 4 {
			return nil, 0, errCorrupt
		}
		return float64(math.Float32frombits(uint32(beUint(b)))), end, nil // #nosec G115 -- size == 4 checked above
	case mmdbUint16, mmdbUint32, mmdbUint64:
		limit := map[int]uint{mmdbUint16: 2, mmdbUint32: 4, mmdbUint64: 8}[typ]
		if size > limit {
			return nil, 0, errCorrupt
		}
		return beUint(b), end, nil
	case mmdbInt32:
		if size > 4 {
			return nil, 0, errCorrupt
		}
		// #nosec G115 -- size <= 4 checked above; the spec stores int32 as two's complement
		return int64(int32(uint32(beUint(b)))), end, nil
	case mmdbUint128:
		if size > 16 {
			return nil, 0, errCorrupt
		}
		return append([]byte(nil), b...), end, nil // not needed for lookups; keep raw
	}
	return nil, 0, fmt.Errorf("mmdb: unknown type %d", typ)
}

func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func minUint(a, b uint) uint {
	if a < b {
		return a
	}
	return b
}
