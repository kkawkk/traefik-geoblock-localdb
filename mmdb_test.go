package traefik_geoblock_localdb

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// ---- a minimal MMDB writer, for tests only -----------------------------------

type testEntry struct {
	prefix  string
	country string
	layout  string // "dbip" (default), "ipinfo", "pointer", "registered"
}

func encCtrl(typ int, size int) []byte {
	if size >= 285 {
		panic("test writer: value too long")
	}
	// Separate assignments on purpose: Yaegi mis-evaluated the tuple
	// assignment `sz, extra = 29, ...` here (it kept the old sz).
	sz := byte(size)
	var extra []byte
	if size >= 29 {
		sz = 29
		extra = []byte{byte(size - 29)}
	}
	out := []byte{byte(typ<<5) | sz}
	if typ > 7 {
		out = []byte{sz, byte(typ - 7)} // extended type
	}
	return append(out, extra...)
}

func encString(s string) []byte { return append(encCtrl(mmdbString, len(s)), s...) }
func encMapHdr(n int) []byte    { return encCtrl(mmdbMap, n) }

func encUint(typ int, v uint64) []byte {
	var b []byte
	for v > 0 {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
	}
	return append(encCtrl(typ, len(b)), b...)
}

func encPointer(off int) []byte {
	if off >= 2048 {
		panic("test writer: pointer too large")
	}
	return []byte{byte(mmdbPointer<<5) | byte(off>>8), byte(off)}
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func countryMap(c string) []byte {
	return cat(encMapHdr(2),
		encString("names"), encMapHdr(1), encString("en"), encString("Country "+c),
		encString("iso_code"), encString(c))
}

// buildTestMMDB writes an IPv6 database (IPv4 under ::/96) with the given
// non-overlapping networks.
func buildTestMMDB(t testing.TB, entries []testEntry, recordSize int) []byte {
	t.Helper()

	// Data section. A shared country map first, for the pointer layout.
	data := []byte{}
	sharedOff := map[string]int{}
	offsets := make([]int, len(entries))
	for _, e := range entries {
		if e.layout == "pointer" {
			if _, ok := sharedOff[e.country]; !ok {
				sharedOff[e.country] = len(data)
				data = append(data, countryMap(e.country)...)
			}
		}
	}
	for i, e := range entries {
		offsets[i] = len(data)
		var rec []byte
		switch e.layout {
		case "ipinfo":
			rec = cat(encMapHdr(3), encString("asn"), encString("AS64500"),
				encString("as_name"), encString("Example\r\nInjected: yes"),
				encString("country_code"), encString(e.country))
		case "asn": // DB-IP / GeoLite2 ASN layout; country field holds the org
			rec = cat(encMapHdr(2),
				encString("autonomous_system_number"), encUint(mmdbUint32, 15169),
				encString("autonomous_system_organization"), encString(e.country))
		case "pointer":
			rec = cat(encMapHdr(2), encString("continent"), encMapHdr(1), encString("code"), encString("EU"),
				encString("country"), encPointer(sharedOff[e.country]))
		case "registered":
			rec = cat(encMapHdr(1), encString("registered_country"), countryMap(e.country))
		default:
			rec = cat(encMapHdr(3),
				encString("continent"), encMapHdr(1), encString("code"), encString("EU"),
				encString("country"), countryMap(e.country),
				encString("geoname_id"), encUint(mmdbUint32, 123456))
		}
		data = append(data, rec...)
	}

	// Search tree. Record values: >= 0 node index, -1 empty, <= -2 data.
	nodes := [][2]int{{-1, -1}}
	for i, e := range entries {
		p := netip.MustParsePrefix(e.prefix).Masked()
		var bits []byte
		n := p.Bits()
		if p.Addr().Is4() {
			a := p.Addr().As4()
			bits = append(make([]byte, 12), a[:]...)
			n += 96
		} else {
			a := p.Addr().As16()
			bits = a[:]
		}
		node := 0
		for d := 0; d < n; d++ {
			bit := int(bits[d/8]>>(7-uint(d%8))) & 1
			rec := nodes[node][bit]
			if d == n-1 {
				if rec != -1 {
					t.Fatalf("overlapping test networks at %s", e.prefix)
				}
				nodes[node][bit] = -2 - i
				break
			}
			if rec <= -2 {
				t.Fatalf("overlapping test networks at %s", e.prefix)
			}
			if rec == -1 {
				nodes = append(nodes, [2]int{-1, -1})
				rec = len(nodes) - 1
				nodes[node][bit] = rec
			}
			node = rec
		}
	}

	nodeCount := len(nodes)
	resolve := func(v int) uint32 {
		switch {
		case v >= 0:
			return uint32(v)
		case v == -1:
			return uint32(nodeCount)
		default:
			return uint32(nodeCount + 16 + offsets[-2-v])
		}
	}
	var tree []byte
	for _, nd := range nodes {
		l, r := resolve(nd[0]), resolve(nd[1])
		switch recordSize {
		case 24:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l), byte(r>>16), byte(r>>8), byte(r))
		case 28:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l),
				byte((l>>24)<<4)|byte(r>>24&0x0f), byte(r>>16), byte(r>>8), byte(r))
		case 32:
			tree = append(tree, byte(l>>24), byte(l>>16), byte(l>>8), byte(l),
				byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
		}
	}

	meta := cat(encMapHdr(7),
		encString("node_count"), encUint(mmdbUint32, uint64(nodeCount)),
		encString("record_size"), encUint(mmdbUint16, uint64(recordSize)),
		encString("ip_version"), encUint(mmdbUint16, 6),
		encString("database_type"), encString("Test-Country"),
		encString("binary_format_major_version"), encUint(mmdbUint16, 2),
		encString("binary_format_minor_version"), encUint(mmdbUint16, 0),
		encString("build_epoch"), encUint(mmdbUint64, 1700000000),
	)

	return cat(tree, make([]byte, 16), data, metadataMarker, meta)
}

var testEntries = []testEntry{
	{prefix: "1.1.1.0/24", country: "AU"},
	{prefix: "5.0.0.0/8", country: "DE"},
	{prefix: "8.8.8.0/24", country: "US", layout: "pointer"},
	{prefix: "9.9.9.0/24", country: "CH", layout: "ipinfo"},
	{prefix: "77.88.0.0/16", country: "RU", layout: "pointer"},
	{prefix: "100.100.0.0/16", country: "NL", layout: "registered"},
	{prefix: "2a00:1450::/32", country: "IE"},
	{prefix: "2001:db8:1::/48", country: "FR", layout: "ipinfo"},
}

func TestMMDBLookup(t *testing.T) {
	cases := []struct {
		ip, want string
		bits     int
	}{
		{"1.1.1.1", "AU", 24},
		{"5.6.7.8", "DE", 8},
		{"8.8.8.8", "US", 24},
		{"9.9.9.9", "CH", 24},
		{"77.88.55.66", "RU", 16},
		{"100.100.1.1", "NL", 16},
		{"::ffff:5.1.2.3", "DE", 8},
		{"2a00:1450:4001::1", "IE", 32},
		{"2001:db8:1:2::3", "FR", 48},
		{"4.4.4.4", "", 0},
		{"2001:db8:2::1", "", 0},
	}
	for _, rs := range []int{24, 28, 32} {
		db, err := openMMDB(buildTestMMDB(t, testEntries, rs))
		if err != nil {
			t.Fatalf("record size %d: open: %v", rs, err)
		}
		if db.dbType != "Test-Country" || db.buildEpoch != 1700000000 {
			t.Errorf("metadata not decoded: %q %d", db.dbType, db.buildEpoch)
		}
		for _, c := range cases {
			got, err := db.lookupCountry(netip.MustParseAddr(c.ip))
			if err != nil {
				t.Errorf("rs=%d %s: %v", rs, c.ip, err)
				continue
			}
			if got != c.want {
				t.Errorf("rs=%d %s: got %q, want %q", rs, c.ip, got, c.want)
			}
			if c.want != "" {
				_, bits, _, _ := db.lookupOffset(netip.MustParseAddr(c.ip))
				if bits != c.bits {
					t.Errorf("rs=%d %s: prefix length %d, want %d", rs, c.ip, bits, c.bits)
				}
			}
		}
	}
}

func TestMMDBRejectsGarbage(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("hello"), bytes.Repeat([]byte{0}, 4096), metadataMarker} {
		if _, err := openMMDB(b); err == nil {
			t.Errorf("expected error for %q", truncate(string(b), 20))
		}
	}
}

// Every truncation and many single-byte corruptions of a valid file must be
// handled without panicking.
func TestMMDBCorruptionDoesNotPanic(t *testing.T) {
	valid := buildTestMMDB(t, testEntries, 28)
	ips := []netip.Addr{
		netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2a00:1450::1"), netip.MustParseAddr("4.4.4.4"),
	}
	check := func(buf []byte) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("panic: %v", r)
			}
		}()
		db, err := openMMDB(buf)
		if err != nil {
			return
		}
		for _, ip := range ips {
			_, _ = db.lookupCountry(ip)
		}
	}
	for n := 0; n < len(valid); n++ {
		check(valid[:n])
	}
	for i := 0; i < len(valid); i++ {
		for _, v := range []byte{0x00, 0xff, 0x20, 0xe0} {
			buf := append([]byte(nil), valid...)
			buf[i] = v
			check(buf)
		}
	}
}

func TestDecoderPointerSizes(t *testing.T) {
	cases := []struct {
		in   []byte
		want uint
	}{
		{[]byte{0x20 | 0x01, 0x02}, 0x0102},
		{[]byte{0x28 | 0x01, 0x02, 0x03}, 0x010203 + 2048},
		{[]byte{0x30 | 0x01, 0x02, 0x03, 0x04}, 0x01020304 + 526336},
		{[]byte{0x38, 0x01, 0x02, 0x03, 0x04}, 0x01020304},
	}
	for _, c := range cases {
		d := &mmdbDecoder{buf: c.in}
		typ, size, next, err := d.ctrl(0)
		if err != nil || typ != mmdbPointer || size != c.want || next != uint(len(c.in)) {
			t.Errorf("%x: got typ=%d size=%d next=%d err=%v, want %d", c.in, typ, size, next, err, c.want)
		}
	}
}

func TestDecoderLongStrings(t *testing.T) {
	for _, n := range []int{28, 29, 200, 284, 285, 1000, 70000} {
		s := string(bytes.Repeat([]byte("x"), n))
		var enc []byte
		switch {
		case n < 29:
			enc = append([]byte{0x40 | byte(n)}, s...)
		case n < 285:
			enc = append([]byte{0x40 | 29, byte(n - 29)}, s...)
		case n < 65821:
			v := n - 285
			enc = append([]byte{0x40 | 30, byte(v >> 8), byte(v)}, s...)
		default:
			v := n - 65821
			enc = append([]byte{0x40 | 31, byte(v >> 16), byte(v >> 8), byte(v)}, s...)
		}
		d := &mmdbDecoder{buf: enc}
		v, next, err := d.decode(0, 0)
		if err != nil || v != s || next != uint(len(enc)) {
			t.Errorf("len %d: err=%v next=%d", n, err, next)
		}
	}
}

// Country values from the database must be two letters; anything else
// (which would end up in headers and logs) is treated as unknown.
func TestCountryCodeValidated(t *testing.T) {
	db, err := openMMDB(buildTestMMDB(t, []testEntry{
		{prefix: "1.0.0.0/8", country: "us"},
		{prefix: "2.0.0.0/8", country: "U\r\nInjected: yes"},
		{prefix: "3.0.0.0/8", country: "USA"},
		{prefix: "4.0.0.0/8", country: "1A"},
		{prefix: "6.0.0.0/8", country: "", layout: "ipinfo"},
	}, 24))
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{"1.1.1.1": "US", "2.1.1.1": "", "3.1.1.1": "", "4.1.1.1": "", "6.1.1.1": ""} {
		got, err := db.lookupCountry(netip.MustParseAddr(ip))
		if err != nil || got != want {
			t.Errorf("%s: got %q err=%v, want %q", ip, got, err, want)
		}
	}
}

// A hostile file can make values point at shared values: an array of eight
// pointers to an array of eight pointers to ... decodes 8^depth values from
// a few hundred bytes, well within the nesting limit. The decoder must give up instead of spinning.
func TestDecoderPointerBomb(t *testing.T) {
	buf := encString("leaf")
	prev := 0
	for i := 0; i < 15; i++ { // 15 levels of 8 pointers: 8^15 values
		off := len(buf)
		buf = append(buf, encCtrl(mmdbArray, 8)...)
		for j := 0; j < 8; j++ {
			buf = append(buf, encPointer(prev)...)
		}
		prev = off
	}
	done := make(chan error, 1)
	go func() {
		d := &mmdbDecoder{buf: buf}
		_, _, err := d.decode(uint(prev), 0)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("pointer bomb decoded without error")
		}
		if testing.Verbose() {
			t.Logf("err: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pointer bomb: decoder did not give up")
	}
}
