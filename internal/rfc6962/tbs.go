package rfc6962

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

type derTLV struct {
	tag   byte
	clazz int
	body  []byte
	full  []byte
}

func readTLV(b []byte) (derTLV, []byte, bool) {
	if len(b) < 2 {
		return derTLV{}, nil, false
	}
	tag := b[0]
	clazz := int(tag >> 6)
	l := int(b[1])
	hdr := 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 4 || len(b) < 2+n {
			return derTLV{}, nil, false
		}
		var ul uint64
		for i := 0; i < n; i++ {
			ul = ul<<8 | uint64(b[2+i])
		}
		if ul > uint64(^uint(0)>>1) {
			return derTLV{}, nil, false
		}
		l = int(ul)
		hdr = 2 + n
	}
	if len(b) < hdr+l {
		return derTLV{}, nil, false
	}
	return derTLV{tag: tag, clazz: clazz, body: b[hdr : hdr+l], full: b[:hdr+l]}, b[hdr+l:], true
}

// Raw DER value bytes for OIDs 2.5.29.17 (SAN) and 1.3.6.1.4.1.11129.2.4.2 (SCT).
var (
	oidSubjectAltBytes = []byte{0x55, 0x1d, 0x11}
	oidSCTListBytes    = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02}
)

func namesFromTBS(tbs []byte) ([]string, []int64, error) {
	outer, _, ok := readTLV(tbs)
	if !ok || outer.tag != 0x30 {
		return nil, nil, fmt.Errorf("invalid TBS sequence")
	}
	var extRaw []byte
	for rest := outer.body; len(rest) > 0; {
		c, next, ok := readTLV(rest)
		if !ok {
			return nil, nil, fmt.Errorf("truncated DER")
		}
		rest = next
		if c.clazz == 2 && c.tag&0x1f == 3 && c.tag&0x20 != 0 {
			extRaw = c.body
			break
		}
	}
	if extRaw == nil {
		return nil, nil, nil
	}
	extSeq, _, ok := readTLV(extRaw)
	if !ok || extSeq.tag != 0x30 {
		return nil, nil, fmt.Errorf("invalid extensions sequence")
	}
	var names []string
	var scts []int64
	gotSAN, gotSCT := false, false
	for rest := extSeq.body; len(rest) > 0; {
		e, next, ok := readTLV(rest)
		if !ok {
			return nil, nil, fmt.Errorf("truncated DER")
		}
		rest = next
		if e.tag != 0x30 {
			continue
		}
		oidTLV, rem, ok := readTLV(e.body)
		if !ok || oidTLV.tag != 0x06 {
			continue
		}
		isSAN := !gotSAN && bytes.Equal(oidTLV.body, oidSubjectAltBytes)
		isSCT := !isSAN && !gotSCT && bytes.Equal(oidTLV.body, oidSCTListBytes)
		if !isSAN && !isSCT {
			continue
		}
		// Extension is SEQUENCE { extnID OID, critical BOOLEAN OPTIONAL, extnValue OCTET STRING }.
		var valTLV derTLV
		found := false
		for len(rem) > 0 {
			f, nrem, ok := readTLV(rem)
			if !ok {
				found = false
				break
			}
			valTLV = f
			found = true
			rem = nrem
		}
		if !found {
			continue
		}
		if isSAN {
			names = parseSAN(valTLV.body)
			gotSAN = true
		} else {
			scts = parseSCTList(valTLV.body)
			gotSCT = true
		}
		if gotSAN && gotSCT {
			break
		}
	}
	return names, scts, nil
}

func parseSAN(octets []byte) []string {
	inner, _, ok := readTLV(octets)
	if !ok || inner.tag != 0x30 {
		return nil
	}
	var out []string
	for rest := inner.body; len(rest) > 0; {
		k, next, ok := readTLV(rest)
		if !ok {
			return nil
		}
		rest = next
		if k.clazz == 2 && k.tag&0x20 == 0 && k.tag&0x1f == 2 {
			out = append(out, string(k.body))
		}
	}
	return out
}

func parseSCTList(octets []byte) []int64 {
	// RFC 6962 §3.3: extnValue is an OCTET STRING wrapping the TLS
	// SignedCertificateTimestampList.
	inner, rest, ok := readTLV(octets)
	if !ok || inner.tag != 0x04 || len(inner.body) < 2 || len(rest) > 0 {
		return nil
	}
	list := inner.body
	total := int(binary.BigEndian.Uint16(list))
	if len(list) < 2+total {
		return nil
	}
	b := list[2 : 2+total]
	var out []int64
	for len(b) >= 2 {
		n := int(binary.BigEndian.Uint16(b))
		b = b[2:]
		if len(b) < n {
			break
		}
		if ts := parseSingleSCT(b[:n]); ts > 0 {
			out = append(out, ts)
		}
		b = b[n:]
	}
	return out
}

func parseSingleSCT(b []byte) int64 {
	if len(b) < 1+32+8 {
		return 0
	}
	return int64(binary.BigEndian.Uint64(b[33:41]))
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return strings.ToLower(s)
		}
	}
	return s
}

func trimTrailingDot(s string) string {
	return strings.TrimSuffix(s, ".")
}
