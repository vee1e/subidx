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
	DisableCompression:    true, // handled explicitly with pooled klauspost/gzip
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
			return bytes.NewBuffer(make([]byte, 0, 256<<10))
		},
	}
	compBufPool = sync.Pool{
		New: func() any {
			return bytes.NewBuffer(make([]byte, 0, 128<<10))
		},
	}
	copyBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, 64<<10)
			return &b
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
	// Log list URLs are joined with "/ct/v1/..." paths below; a trailing
	// slash would produce "//ct/v1/..." and every request would 404.
	baseURL = strings.TrimRight(baseURL, "/")
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("bad log url: %w", err)
	}
	// Endpoints come from externally fetched log lists, so treat them as
	// untrusted input: plain http is only tolerated on loopback (local
	// test servers), and redirects are never followed — a hijacked list
	// source must not be able to aim the tailer at internal hosts.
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
	defer putRespBuf(buf)

	if entries, ok := parseEntriesFast(buf.Bytes()); ok {
		return entries, nil
	}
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

func putRespBuf(buf *bytes.Buffer) {
	if buf != nil && buf.Cap() <= 8<<20 {
		buf.Reset()
		respBufPool.Put(buf)
	}
}

func putCompBuf(buf *bytes.Buffer) {
	if buf != nil && buf.Cap() <= 4<<20 {
		buf.Reset()
		compBufPool.Put(buf)
	}
}

// parseEntriesFast scans the standard RFC 6962 get-entries response using
// bytes.IndexByte so the ~75-80% unused extra_data bytes are skipped at SIMD
// speed, and decodes all leaf_input fields into a single contiguous slab.
// Any unexpected structure, escaping, or invalid base64 falls back to
// encoding/json.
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
		// Ensure strict ASCII printable range (no control bytes or non-ASCII),
		// 8 bytes at a time; anything unusual falls back to encoding/json.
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

	var stackVals [512][]byte
	vals := stackVals[:0]
	totalB64 := 0

	skip()
	if i < len(raw) && raw[i] != ']' {
		for {
			if !take('{') {
				return nil, false
			}
			var leaf []byte
			seenLeaf := false
			for {
				k, ok := str()
				if !ok || !take(':') {
					return nil, false
				}
				v, ok := str()
				if !ok {
					return nil, false
				}
				if bytes.Equal(k, []byte("leaf_input")) {
					if seenLeaf {
						return nil, false
					}
					leaf = v
					seenLeaf = true
				} else if !bytes.Equal(k, []byte("extra_data")) {
					return nil, false
				}
				skip()
				if i >= len(raw) {
					return nil, false
				}
				if raw[i] == ',' {
					i++
					continue
				}
				if raw[i] == '}' {
					i++
					break
				}
				return nil, false
			}
			vals = append(vals, leaf)
			totalB64 += len(leaf)
			skip()
			if i >= len(raw) {
				return nil, false
			}
			if raw[i] == ',' {
				i++
				continue
			}
			if raw[i] == ']' {
				break
			}
			return nil, false
		}
	}
	if !take(']') || !take('}') {
		return nil, false
	}
	skip()
	if i != len(raw) {
		return nil, false
	}

	out := make([]LeafEntry, len(vals))
	slab := make([]byte, base64.StdEncoding.DecodedLen(totalB64)+len(vals)*3)
	off := 0
	for idx, b64 := range vals {
		if len(b64) == 0 {
			continue
		}
		n, err := base64.StdEncoding.Decode(slab[off:], b64)
		if err != nil {
			return nil, false
		}
		out[idx].LeafInput = slab[off : off+n]
		off += n
	}
	return out, true
}

type InclusionProof struct {
	LeafIndex int64    `json:"leaf_index"`
	AuditPath [][]byte `json:"audit_path"`
}

// ProofByHash fetches get-proof-by-hash for leafHash at the given tree
// size. Verify the result with VerifyInclusion against a signed root.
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

	const maxBody = 32 << 20
	scratchPtr := copyBufPool.Get().(*[]byte)
	defer copyBufPool.Put(scratchPtr)

	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		// Buffer compressed bytes with large 64 KiB reads so we issue far fewer
		// socket read syscalls and feed a bytes.Reader (implements io.ByteReader)
		// to klauspost/gzip, avoiding its slower bufio.Reader path.
		compBuf := compBufPool.Get().(*bytes.Buffer)
		compBuf.Reset()
		defer putCompBuf(compBuf)
		if _, err := io.CopyBuffer(compBuf, io.LimitReader(resp.Body, maxBody), *scratchPtr); err != nil {
			return nil, err
		}
		br := bytes.NewReader(compBuf.Bytes())
		var gz *kgzip.Reader
		if pooled := gzipReaderPool.Get(); pooled != nil {
			gz = pooled.(*kgzip.Reader)
			if err := gz.Reset(br); err != nil {
				gzipReaderPool.Put(gz)
				return nil, err
			}
		} else {
			gz, err = kgzip.NewReader(br)
			if err != nil {
				return nil, err
			}
		}
		defer func() {
			_ = gz.Close()
			gzipReaderPool.Put(gz)
		}()
		if resp.StatusCode != 200 {
			body, err := io.ReadAll(io.LimitReader(gz, 512))
			if err != nil {
				return nil, err
			}
			return nil, &HTTPError{Status: resp.StatusCode, Body: body}
		}
		buf := respBufPool.Get().(*bytes.Buffer)
		buf.Reset()
		if _, err := io.CopyBuffer(buf, io.LimitReader(gz, maxBody), *scratchPtr); err != nil {
			putRespBuf(buf)
			return nil, err
		}
		return buf, nil
	}

	if resp.StatusCode != 200 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 512))
		if err != nil {
			return nil, err
		}
		return nil, &HTTPError{Status: resp.StatusCode, Body: body}
	}

	buf := respBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	if _, err := io.CopyBuffer(buf, io.LimitReader(resp.Body, maxBody), *scratchPtr); err != nil {
		putRespBuf(buf)
		return nil, err
	}
	return buf, nil
}

func (c *Client) getJSON(ctx context.Context, path string, v any) error {
	buf, err := c.getRaw(ctx, path)
	if err != nil {
		return err
	}
	defer putRespBuf(buf)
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
		// RFC 6962 DigitallySigned must be ecdsa_secp256r1_sha256 (4,3).
		if ds.HashAlg != 4 || ds.SigAlg != 3 {
			return fmt.Errorf("sth signature algorithm (%d,%d); want ecdsa+sha256 (4,3)", ds.HashAlg, ds.SigAlg)
		}
		if !ecdsa.VerifyASN1(key, digest[:], ds.Sig) {
			return fmt.Errorf("sth signature verify failed")
		}
		return nil
	case *rsa.PublicKey:
		// rsa_pkcs1_sha256 is (4,1).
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
