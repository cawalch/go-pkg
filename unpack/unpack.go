// Package unpack provides bounded, zero-dependency static de-obfuscation for
// encoded JavaScript and Python payloads.
//
// Supported transforms include JavaScript atob, Buffer.from (base64 and hex),
// and String.fromCharCode, as well as Python base64.b64decode, bytes.fromhex,
// zlib.decompress(b64decode(...)), reversed-string base64 ([::-1]), and
// bounded recursive unwrapping of nested expressions.
package unpack

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxOutputBytes caps the decoded byte length of any single payload.
	MaxOutputBytes = 256 << 10
	// MaxDepth caps recursive unwrapping of nested encoded expressions.
	MaxDepth = 4
	// MaxCandidates caps the total number of candidate expressions inspected per Extract call.
	MaxCandidates = 64
)

// Payload represents a single decoded expression extracted from source code.
type Payload struct {
	Transform string
	Decoded   []byte
}

// Extract scans src for encoded JavaScript and Python expressions and returns
// all valid, printable UTF-8 decoded payloads within strict resource bounds.
func Extract(src []byte) []Payload {
	var out []Payload
	candidates := 0
	extract(src, 0, &candidates, &out)
	return out
}

func extract(src []byte, depth int, candidates *int, out *[]Payload) {
	if depth >= MaxDepth || len(src) == 0 {
		return
	}

	i := 0
	for i < len(src) {
		if *candidates >= MaxCandidates {
			return
		}
		if i > 0 && isIdentChar(src[i-1]) {
			i++
			continue
		}

		// Check fast first-byte dispatch before matching full prefixes.
		switch src[i] {
		case 'a', 'B', 'S', 'b', 'c', 'u', 'z':
		default:
			i++
			continue
		}

		transform, raw, nextPos, ok := tryEvalAt(src, i, depth, candidates)
		if !ok {
			i++
			continue
		}

		if isPrintableUTF8(raw) {
			*out = append(*out, Payload{
				Transform: transform,
				Decoded:   raw,
			})
			extract(raw, depth+1, candidates, out)
		}
		i = nextPos
	}
}

func tryEvalAt(src []byte, pos, depth int, candidates *int) (transform string, decoded []byte, nextPos int, ok bool) {
	if *candidates >= MaxCandidates || depth >= MaxDepth {
		return "", nil, 0, false
	}

	rest := src[pos:]
	switch {
	case hasCallPrefix(rest, "zlib.decompress"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("zlib.decompress"))
		return evalZlibDecompress(src, argStart, depth, candidates)
	case hasCallPrefix(rest, "base64.b64decode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("base64.b64decode"))
		return evalB64Call(src, argStart, "base64.b64decode", depth, candidates)
	case hasCallPrefix(rest, "b64decode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("b64decode"))
		return evalB64Call(src, argStart, "base64.b64decode", depth, candidates)
	case hasCallPrefix(rest, "bytes.fromhex"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("bytes.fromhex"))
		return evalFromHex(src, argStart, "bytes.fromhex", depth, candidates)
	case hasCallPrefix(rest, "Buffer.from"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("Buffer.from"))
		return evalBufferFrom(src, argStart, depth, candidates)
	case hasCallPrefix(rest, "String.fromCharCode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("String.fromCharCode"))
		return evalFromCharCode(src, argStart)
	case hasCallPrefix(rest, "atob"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("atob"))
		return evalB64Call(src, argStart, "atob", depth, candidates)
	case hasCallPrefix(rest, "base64.urlsafe_b64decode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("base64.urlsafe_b64decode"))
		return evalB64Call(src, argStart, "base64.urlsafe_b64decode", depth, candidates)
	case hasCallPrefix(rest, "urlsafe_b64decode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("urlsafe_b64decode"))
		return evalB64Call(src, argStart, "urlsafe_b64decode", depth, candidates)
	case hasCallPrefix(rest, "codecs.decode"):
		*candidates++
		argStart := skipCallOpen(src, pos+len("codecs.decode"))
		return evalCodecsDecode(src, argStart, depth, candidates)
	default:
		return "", nil, 0, false
	}
}

func evalArgExpr(src []byte, argStart, depth int, candidates *int) (val []byte, reversed bool, afterArg int, ok bool) {
	p := skipWS(src, argStart)
	if p >= len(src) {
		return nil, false, 0, false
	}

	if lit, rev, next, litOK := parseStringArg(src, p); litOK {
		return lit, rev, next, true
	}

	if depth+1 < MaxDepth && (p == 0 || !isIdentChar(src[p-1])) {
		_, inner, next, innerOK := tryEvalAt(src, p, depth+1, candidates)
		if innerOK {
			return inner, false, next, true
		}
	}
	return nil, false, 0, false
}

func evalB64Call(src []byte, argStart int, baseTransform string, depth int, candidates *int) (string, []byte, int, bool) {
	arg, rev, afterArg, ok := evalArgExpr(src, argStart, depth, candidates)
	if !ok {
		return "", nil, 0, false
	}
	endPos, ok := expectCloseParen(src, afterArg)
	if !ok {
		return "", nil, 0, false
	}

	decoded, ok := decodeBase64(arg)
	if !ok {
		return "", nil, 0, false
	}

	transform := baseTransform
	if rev {
		transform = "reversed+b64decode"
	}
	return transform, decoded, endPos, true
}

func evalFromHex(src []byte, argStart int, transform string, depth int, candidates *int) (string, []byte, int, bool) {
	arg, _, afterArg, ok := evalArgExpr(src, argStart, depth, candidates)
	if !ok {
		return "", nil, 0, false
	}
	endPos, ok := expectCloseParen(src, afterArg)
	if !ok {
		return "", nil, 0, false
	}

	decoded, ok := decodeHex(arg)
	if !ok {
		return "", nil, 0, false
	}
	return transform, decoded, endPos, true
}

func evalBufferFrom(src []byte, argStart int, depth int, candidates *int) (string, []byte, int, bool) {
	arg, _, afterArg, ok := evalArgExpr(src, argStart, depth, candidates)
	if !ok {
		return "", nil, 0, false
	}

	p := skipWS(src, afterArg)
	if p >= len(src) || src[p] != ',' {
		return "", nil, 0, false
	}
	p = skipWS(src, p+1)

	enc, _, afterEnc, ok := parseStringArg(src, p)
	if !ok {
		return "", nil, 0, false
	}
	endPos, ok := expectCloseParen(src, afterEnc)
	if !ok {
		return "", nil, 0, false
	}

	switch strings.ToLower(strings.TrimSpace(string(enc))) {
	case "base64", "base64url":
		decoded, decOK := decodeBase64(arg)
		if !decOK {
			return "", nil, 0, false
		}
		return "Buffer.from(base64)", decoded, endPos, true
	case "hex":
		decoded, decOK := decodeHex(arg)
		if !decOK {
			return "", nil, 0, false
		}
		return "Buffer.from(hex)", decoded, endPos, true
	default:
		return "", nil, 0, false
	}
}

func evalFromCharCode(src []byte, argStart int) (string, []byte, int, bool) {
	p := skipWS(src, argStart)
	if p >= len(src) || src[p] == ')' {
		return "", nil, 0, false
	}

	var out []byte
	for p < len(src) {
		p = skipWS(src, p)
		numStart := p
		for p < len(src) && isNumChar(src[p]) {
			p++
		}
		if p == numStart {
			return "", nil, 0, false
		}

		val, err := strconv.ParseInt(string(src[numStart:p]), 0, 32)
		if err != nil || val < 0 || val > utf8.MaxRune {
			return "", nil, 0, false
		}
		if len(out)+utf8.UTFMax > MaxOutputBytes {
			break
		}
		out = utf8.AppendRune(out, rune(val))

		p = skipWS(src, p)
		if p >= len(src) {
			return "", nil, 0, false
		}
		if src[p] == ',' {
			p++
			continue
		}
		if src[p] == ')' {
			return "String.fromCharCode", out, p + 1, true
		}
		return "", nil, 0, false
	}

	// If we hit MaxOutputBytes mid-argument list, still require a closing ')' to
	// avoid matching truncated/invalid syntax, or return what we have up to ')'.
	for p < len(src) {
		if src[p] == ')' {
			return "String.fromCharCode", out, p + 1, true
		}
		p++
	}
	return "", nil, 0, false
}

func evalZlibDecompress(src []byte, argStart int, depth int, candidates *int) (string, []byte, int, bool) {
	p := skipWS(src, argStart)
	if p >= len(src) || depth+1 >= MaxDepth {
		return "", nil, 0, false
	}

	// Allow optional wbits argument after the compressed expression, e.g.
	// zlib.decompress(base64.b64decode('...'), 16+zlib.MAX_WBITS).
	if p > 0 && isIdentChar(src[p-1]) {
		return "", nil, 0, false
	}

	_, compressed, afterArg, ok := tryEvalAt(src, p, depth+1, candidates)
	if !ok {
		return "", nil, 0, false
	}

	p = skipWS(src, afterArg)
	if p < len(src) && src[p] == ',' {
		// Skip optional wbits argument up to matching ')'.
		p++
		for p < len(src) && src[p] != ')' && src[p] != '\n' {
			p++
		}
	}
	if p >= len(src) || src[p] != ')' {
		return "", nil, 0, false
	}

	zr, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return "", nil, 0, false
	}
	defer func() { _ = zr.Close() }()

	decoded, err := io.ReadAll(io.LimitReader(zr, MaxOutputBytes))
	if err != nil {
		return "", nil, 0, false
	}
	return "zlib.decompress(b64decode)", decoded, p + 1, true
}

func evalCodecsDecode(src []byte, argStart int, depth int, candidates *int) (string, []byte, int, bool) {
	arg, _, afterArg, ok := evalArgExpr(src, argStart, depth, candidates)
	if !ok {
		return "", nil, 0, false
	}
	p := skipWS(src, afterArg)
	if p >= len(src) || src[p] != ',' {
		return "", nil, 0, false
	}
	enc, _, afterEnc, ok := parseStringArg(src, skipWS(src, p+1))
	if !ok {
		return "", nil, 0, false
	}
	endPos, ok := expectCloseParen(src, afterEnc)
	if !ok {
		return "", nil, 0, false
	}
	encLower := strings.ToLower(string(enc))
	switch encLower {
	case "rot_13", "rot13":
		out := make([]byte, len(arg))
		for i, b := range arg {
			switch {
			case b >= 'a' && b <= 'z':
				out[i] = 'a' + (b-'a'+13)%26
			case b >= 'A' && b <= 'Z':
				out[i] = 'A' + (b-'A'+13)%26
			default:
				out[i] = b
			}
		}
		return "codecs.decode(rot_13)", out, endPos, true
	case "hex":
		decoded, ok := decodeHex(arg)
		if !ok {
			return "", nil, 0, false
		}
		return "codecs.decode(hex)", decoded, endPos, true
	case "base64", "base64_codec":
		decoded, ok := decodeBase64(arg)
		if !ok {
			return "", nil, 0, false
		}
		return "codecs.decode(base64)", decoded, endPos, true
	default:
		return "", nil, 0, false
	}
}

func hasCallPrefix(rest []byte, name string) bool {
	if len(rest) <= len(name) || !bytes.HasPrefix(rest, []byte(name)) {
		return false
	}
	p := skipWS(rest, len(name))
	return p < len(rest) && rest[p] == '('
}

func skipCallOpen(src []byte, afterName int) int {
	p := skipWS(src, afterName)
	if p < len(src) && src[p] == '(' {
		return p + 1
	}
	return p
}

func expectCloseParen(src []byte, pos int) (int, bool) {
	p := skipWS(src, pos)
	if p < len(src) && src[p] == ')' {
		return p + 1, true
	}
	return 0, false
}

// parseStringArg parses a JS or Python string literal (including Python byte/raw
// prefixes, triple quotes, and trailing [::-1] slice reversal).
func parseStringArg(src []byte, pos int) (val []byte, reversed bool, nextPos int, ok bool) {
	p := pos
	raw := false
	// Optional Python string prefix: b, r, u, br, rb, etc. (up to 2 chars).
	if p < len(src) && isStringPrefix(src[p]) {
		if p+1 < len(src) && (src[p+1] == '\'' || src[p+1] == '"') {
			raw = src[p] == 'r' || src[p] == 'R'
			p++
		} else if p+2 < len(src) && isStringPrefix(src[p+1]) && (src[p+2] == '\'' || src[p+2] == '"') {
			raw = src[p] == 'r' || src[p] == 'R' || src[p+1] == 'r' || src[p+1] == 'R'
			p += 2
		}
	}

	if p >= len(src) {
		return nil, false, 0, false
	}
	quote := src[p]
	if quote != '\'' && quote != '"' && quote != '`' {
		return nil, false, 0, false
	}

	triple := false
	if (quote == '\'' || quote == '"') && p+2 < len(src) && src[p+1] == quote && src[p+2] == quote {
		triple = true
		p += 3
	} else {
		p++
	}

	var buf []byte
	for p < len(src) {
		c := src[p]
		if triple {
			if c == quote && p+2 < len(src) && src[p+1] == quote && src[p+2] == quote {
				p += 3
				goto done
			}
		} else {
			if c == quote {
				p++
				goto done
			}
			if quote != '`' && (c == '\n' || c == '\r') {
				return nil, false, 0, false
			}
		}

		if c == '\\' && !raw && p+1 < len(src) {
			p++
			switch src[p] {
			case 'n':
				buf = append(buf, '\n')
			case 'r':
				buf = append(buf, '\r')
			case 't':
				buf = append(buf, '\t')
			case '\\', '\'', '"', '`':
				buf = append(buf, src[p])
			default:
				buf = append(buf, '\\', src[p])
			}
			p++
			continue
		}

		buf = append(buf, c)
		p++
		if len(buf) > MaxOutputBytes*4 {
			return nil, false, 0, false
		}
	}
	return nil, false, 0, false

done:
	after := skipWS(src, p)
	if bytes.HasPrefix(src[after:], []byte("[::-1]")) {
		reverseBytes(buf)
		return buf, true, after + len("[::-1]"), true
	}
	return buf, false, p, true
}

func reverseBytes(b []byte) {
	for l, r := 0, len(b)-1; l < r; l, r = l+1, r-1 {
		b[l], b[r] = b[r], b[l]
	}
}

func decodeBase64(in []byte) ([]byte, bool) {
	clean := stripASCIIWhitespace(in)
	if len(clean) == 0 {
		return nil, false
	}

	maxEncoded := ((MaxOutputBytes + 2) / 3) * 4
	if len(clean) > maxEncoded {
		clean = clean[:maxEncoded]
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		buf := make([]byte, enc.DecodedLen(len(clean)))
		n, err := enc.Decode(buf, clean)
		if err == nil && n > 0 {
			if n > MaxOutputBytes {
				n = MaxOutputBytes
			}
			return buf[:n], true
		}
	}
	return nil, false
}

func decodeHex(in []byte) ([]byte, bool) {
	clean := stripASCIIWhitespace(in)
	if len(clean) == 0 || len(clean)%2 != 0 {
		return nil, false
	}
	maxHex := MaxOutputBytes * 2
	if len(clean) > maxHex {
		clean = clean[:maxHex]
	}

	buf := make([]byte, hex.DecodedLen(len(clean)))
	n, err := hex.Decode(buf, clean)
	if err != nil || n == 0 {
		return nil, false
	}
	return buf[:n], true
}

func stripASCIIWhitespace(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for _, b := range in {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			out = append(out, b)
		}
	}
	return out
}

func isPrintableUTF8(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r == utf8.RuneError && size == 1 {
			return false
		}
		if !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
		b = b[size:]
	}
	return true
}

func skipWS(src []byte, pos int) int {
	for pos < len(src) {
		switch src[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$'
}

func isNumChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == 'x' || c == 'X' || c == 'o' || c == 'O'
}

func isStringPrefix(c byte) bool {
	switch c {
	case 'b', 'B', 'r', 'R', 'u', 'U':
		return true
	default:
		return false
	}
}
