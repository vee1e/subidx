// Package rfc6962 implements the RFC 6962 pieces subidx needs: a CT
// log client with pinned-key signed tree head verification, entry
// decoding, and Merkle inclusion proof checking.
package rfc6962

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	kgzip "github.com/klauspost/compress/gzip"
)

type STH struct {
	TreeSize          int64  `json:"tree_size"`
	Timestamp         int64  `json:"timestamp"`
	SHA256RootHash    []byte `json:"sha256_root_hash"`
	TreeHeadSignature []byte `json:"tree_head_signature"`
}

// leafEntryWire decodes only leaf_input from get-entries responses.
// extra_data carries the full intermediate certificate chain (often 3-5x
// larger than leaf_input) and is never read by subidx.
type leafEntryWire struct {
	LeafInput []byte `json:"leaf_input"`
}

type getEntriesWireResp struct {
	Entries []leafEntryWire `json:"entries"`
}

var sharedTransport = &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DisableCompression:    true, // handled explicitly via pooled klauspost/gzip
	MaxIdleConns:          64,
	MaxIdleConnsPerHost:   4,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: 1 * time.Second,
}

var (
	gzipReaderPool sync.Pool
	respBufPool    = sync.Pool{
		New: func() any {
			b := bytes.NewBuffer(make([]byte, 0, 256<<10))
			return b
		},
	}
)

type Client struct {
	BaseURL string
	HTTP    *http.Client
	pubKey  crypto.PublicKey
	logID   []byte
}

func NewClient(baseURL, keyB64 string) (*Client, error) {
	if keyB64 == "" {
		return nil, fmt.Errorf("missing log key")
	}
	baseURL = strings.TrimRight(baseURL, "/")
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("bad log url: %w", err)
	}
	if u.Scheme != "https" && !isLoopbackHost(u.Hostname()) {
		return nil, fmt.Errorf("log url must be https, got %q", u.Scheme)
	}
	c := &Client{
		BaseURL: baseURL,
		HTTP: &http.Client{
			Transport: sharedTransport,
			Timeout:   30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	der, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil {
		return nil, fmt.Errorf("bad log key: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("bad log key: %w", err)
	}
	c.pubKey = pub
	sum := sha256.Sum256(der)
	c.logID = sum[:]
	return c, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) LogID() string {
	return base64.StdEncoding.EncodeToString(c.logID)
}

func (c *Client) ShortID() string {
	if len(c.logID) == 0 {
		return "unknown"
	}
	return fmt.Sprintf("%x", c.logID[:8])
}

func (c *Client) STH(ctx context.Context) (*STH, error) {
	var out STH
	if err := c.getJSON(ctx, "/ct/v1/get-sth", &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) Entries(ctx context.Context, start, end int64) ([]LeafEntry, error) {
	path := fmt.Sprintf("/ct/v1/get-entries?start=%d&end=%d", start, end)
	buf, err := c.getRaw(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if buf.Cap() <= 8<<20 {
			buf.Reset()
			respBufPool.Put(buf)
		}
	}()
	// Fast path: SIMD-scan directly for "leaf_input" strings, skipping the
	// ~77% unused extra_data bytes and decoding base64 into a single slab.
	if entries, ok := parseEntriesFast(buf.Bytes()); ok {
		return entries, nil
	}
	// Fallback to stdlib JSON for any unusual formatting.
	var wire getEntriesWireResp
	if err := json.Unmarshal(buf.Bytes(), &wire); err != nil {
		return nil, err
	}
	out := make([]LeafEntry, len(wire.Entries))
	for i := range wire.Entries {
		out[i].LeafInput = wire.Entries[i].LeafInput
	}
	return out, nil
}

// parseEntriesFast accepts the usual CT response shape and falls back to
// encoding/json for uncommon fields, escaping, or alternate formatting.
func parseEntriesFast(raw []byte) ([]LeafEntry, bool) {
	i := 0
	skip := func() {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\n' || raw[i] == '\r' || raw[i] == '\t') {
			i++
		}
	}
	take := func(c byte) bool {
		skip()
		if i >= len(raw) || raw[i] != c {
			return false
		}
		i++
		return true
	}
	str := func() ([]byte, bool) {
		skip()
		if i >= len(raw) || raw[i] != '"' {
			return nil, false
		}
		i++
		n := bytes.IndexByte(raw[i:], '"')
		if n < 0 {
			return nil, false
		}
		v := raw[i : i+n]
		if bytes.IndexByte(v, '\\') >= 0 {
			return nil, false
		}
		j := 0
		for ; j+8 <= len(v); j += 8 {
			word := binary.LittleEndian.Uint64(v[j:])
			if word&0x8080808080808080 != 0 || ((word-0x2020202020202020)&^word&0x8080808080808080) != 0 {
				return nil, false
			}
		}
		for ; j < len(v); j++ {
			if v[j] < 0x20 || v[j] >= 0x80 {
				return nil, false
			}
		}
		i += n + 1
		return v, true
	}
	if !take('{') {
		return nil, false
	}
	key, ok := str()
	if !ok || !bytes.Equal(key, []byte("entries")) || !take(':') || !take('[') {
		return nil, false
	}
	var buf [512][]byte
	vals := buf[:0]
	skip()
	if i < len(raw) && raw[i] != ']' {
		for {
			if !take('{') {
				return nil, false
			}
			seenLeaf, seenExtra := false, false
			var leaf []byte
			for {
				k, ok := str()
				if !ok || !take(':') {
					return nil, false
				}
				v, ok := str()
				if !ok {
					return nil, false
				}
				switch string(k) {
				case "leaf_input":
					if seenLeaf {
						return nil, false
					}
					seenLeaf = true
					leaf = v
				case "extra_data":
					if seenExtra {
						return nil, false
					}
					seenExtra = true
				default:
					return nil, false
				}
				skip()
				if i < len(raw) && raw[i] == ',' {
					i++
					continue
				}
				break
			}
			if !seenLeaf || !take('}') {
				return nil, false
			}
			vals = append(vals, leaf)
			skip()
			if i < len(raw) && raw[i] == ',' {
				i++
				continue
			}
			break
		}
	}
	if !take(']') || !take('}') {
		return nil, false
	}
	skip()
	if i != len(raw) {
		return nil, false
	}
	total := 0
	for _, v := range vals {
		total += base64.StdEncoding.DecodedLen(len(v))
	}
	slab := make([]byte, total)
	out := make([]LeafEntry, len(vals))
	off := 0
	for n, v := range vals {
		size, err := base64.StdEncoding.Decode(slab[off:], v)
		if err != nil {
			return nil, false
		}
		out[n].LeafInput = slab[off : off+size : off+size]
		off += size
	}
	return out, true
}

type InclusionProof struct {
	LeafIndex int64    `json:"leaf_index"`
	AuditPath [][]byte `json:"audit_path"`
}

func (c *Client) ProofByHash(ctx context.Context, leafHash []byte, treeSize int64) (*InclusionProof, error) {
	q := url.Values{}
	q.Set("hash", base64.StdEncoding.EncodeToString(leafHash))
	q.Set("tree_size", strconv.FormatInt(treeSize, 10))
	var out InclusionProof
	if err := c.getJSON(ctx, "/ct/v1/get-proof-by-hash?"+q.Encode(), &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) getRaw(ctx context.Context, path string) (*bytes.Buffer, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.BaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	buf := respBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	returnBuf := func(b *bytes.Buffer) {
		if b.Cap() <= 8<<20 {
			b.Reset()
			respBufPool.Put(b)
		}
	}

	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		// Read compressed response into a pooled buffer so klauspost/gzip reads
		// from a bytes.Reader (implements io.ByteReader directly, avoiding
		// bufio.Reader.ReadByte overhead on every Huffman symbol).
		comp := respBufPool.Get().(*bytes.Buffer)
		comp.Reset()
		_, err := io.Copy(comp, io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			returnBuf(comp)
			returnBuf(buf)
			return nil, err
		}
		br := bytes.NewReader(comp.Bytes())
		var gr *kgzip.Reader
		if pooled := gzipReaderPool.Get(); pooled != nil {
			gr = pooled.(*kgzip.Reader)
			err = gr.Reset(br)
		} else {
			gr, err = kgzip.NewReader(br)
		}
		if err != nil {
			returnBuf(comp)
			returnBuf(buf)
			return nil, err
		}
		limit := int64(32 << 20)
		if resp.StatusCode != 200 {
			limit = 512
		}
		_, copyErr := io.Copy(buf, io.LimitReader(gr, limit))
		gr.Close()
		gzipReaderPool.Put(gr)
		returnBuf(comp)
		if copyErr != nil {
			returnBuf(buf)
			return nil, copyErr
		}
		if resp.StatusCode != 200 {
			body := append([]byte(nil), buf.Bytes()...)
			returnBuf(buf)
			return nil, &HTTPError{Status: resp.StatusCode, Body: body}
		}
		return buf, nil
	}

	if resp.StatusCode != 200 {
		returnBuf(buf)
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		if err != nil {
			return nil, err
		}
		return nil, &HTTPError{Status: resp.StatusCode, Body: body}
	}

	if _, err := io.Copy(buf, io.LimitReader(resp.Body, 32<<20)); err != nil {
		returnBuf(buf)
		return nil, err
	}
	return buf, nil
}

func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	buf, err := c.getRaw(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if buf.Cap() <= 8<<20 {
			buf.Reset()
			respBufPool.Put(buf)
		}
	}()
	return json.Unmarshal(buf.Bytes(), v)
}

type HTTPError struct {
	Status int
	Body   []byte
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("log http %d: %s", e.Status, e.Body)
}

func (c *Client) VerifySTH(sth *STH) error {
	if c.pubKey == nil {
		return fmt.Errorf("no log key pinned")
	}
	if len(sth.TreeHeadSignature) == 0 {
		return fmt.Errorf("sth has no signature")
	}
	if len(sth.SHA256RootHash) != 32 {
		return fmt.Errorf("sth root hash has %d bytes; want 32", len(sth.SHA256RootHash))
	}
	if sth.TreeSize < 0 {
		return fmt.Errorf("sth tree size %d is negative", sth.TreeSize)
	}
	ds, err := decodeDigitallySigned(sth.TreeHeadSignature)
	if err != nil {
		return err
	}
	input := make([]byte, 0, 2+8+8+32)
	input = append(input, 0, 1)
	input = binary.BigEndian.AppendUint64(input, uint64(sth.Timestamp))
	input = binary.BigEndian.AppendUint64(input, uint64(sth.TreeSize))
	input = append(input, sth.SHA256RootHash...)
	digest := sha256.Sum256(input)
	switch key := c.pubKey.(type) {
	case *ecdsa.PublicKey:
		if ds.HashAlg != 4 || ds.SigAlg != 3 {
			return fmt.Errorf("sth signature algorithm (%d,%d); want ecdsa+sha256 (4,3)", ds.HashAlg, ds.SigAlg)
		}
		if !ecdsa.VerifyASN1(key, digest[:], ds.Sig) {
			return fmt.Errorf("sth signature verify failed")
		}
		return nil
	case *rsa.PublicKey:
		if ds.HashAlg != 4 || ds.SigAlg != 1 {
			return fmt.Errorf("sth signature algorithm (%d,%d); want rsa+sha256 (4,1)", ds.HashAlg, ds.SigAlg)
		}
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], ds.Sig)
	default:
		return fmt.Errorf("unsupported log key type %T", c.pubKey)
	}
}

type digitallySigned struct {
	HashAlg byte
	SigAlg  byte
	Sig     []byte
}

func decodeDigitallySigned(b []byte) (*digitallySigned, error) {
	if len(b) < 4 {
		return nil, fmt.Errorf("truncated signature")
	}
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if len(b) < 4+n {
		return nil, fmt.Errorf("truncated signature body")
	}
	return &digitallySigned{HashAlg: b[0], SigAlg: b[1], Sig: b[4 : 4+n]}, nil
}
