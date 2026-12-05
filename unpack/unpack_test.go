package unpack

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func zlibCompressB64(t *testing.T, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("zlib write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func reverseStr(s string) string {
	b := []byte(s)
	for l, r := 0, len(b)-1; l < r; l, r = l+1, r-1 {
		b[l], b[r] = b[r], b[l]
	}
	return string(b)
}

func TestExtractTransforms(t *testing.T) {
	want := "https://evil.example/payload.sh"
	b64 := base64.StdEncoding.EncodeToString([]byte(want))
	hexStr := hex.EncodeToString([]byte(want))
	zB64 := zlibCompressB64(t, []byte(want))

	tests := []struct {
		name      string
		src       string
		transform string
		decoded   string
	}{
		{
			name:      "js_atob",
			src:       `const u = atob("` + b64 + `");`,
			transform: "atob",
			decoded:   want,
		},
		{
			name:      "js_atob_backtick",
			src:       "eval(atob(`" + b64 + "`))",
			transform: "atob",
			decoded:   want,
		},
		{
			name:      "js_buffer_from_base64",
			src:       `const b = Buffer.from('` + b64 + `', 'base64');`,
			transform: "Buffer.from(base64)",
			decoded:   want,
		},
		{
			name:      "js_buffer_from_hex",
			src:       `const b = Buffer.from("` + hexStr + `", "hex");`,
			transform: "Buffer.from(hex)",
			decoded:   want,
		},
		{
			name:      "js_fromCharCode",
			src:       `const s = String.fromCharCode(104, 116, 0x74, 112, 115, 58, 47, 47, 101, 118, 105, 108);`,
			transform: "String.fromCharCode",
			decoded:   "https://evil",
		},
		{
			name:      "py_base64_b64decode",
			src:       `exec(base64.b64decode(b"` + b64 + `"))`,
			transform: "base64.b64decode",
			decoded:   want,
		},
		{
			name:      "py_b64decode",
			src:       `exec(b64decode('` + b64 + `'))`,
			transform: "base64.b64decode",
			decoded:   want,
		},
		{
			name:      "py_reversed_b64decode",
			src:       `exec(base64.b64decode(b'` + reverseStr(b64) + `'[::-1]))`,
			transform: "reversed+b64decode",
			decoded:   want,
		},
		{
			name:      "py_bytes_fromhex",
			src:       `exec(bytes.fromhex("68 74 74 70 73 3a 2f 2f 65 76 69 6c"))`,
			transform: "bytes.fromhex",
			decoded:   "https://evil",
		},
		{
			name:      "py_zlib_b64decode",
			src:       `exec(zlib.decompress(base64.b64decode('` + zB64 + `')))`,
			transform: "zlib.decompress(b64decode)",
			decoded:   want,
		},
		{
			name:      "py_zlib_short_b64decode",
			src:       `exec(zlib.decompress(b64decode(b"` + zB64 + `")))`,
			transform: "zlib.decompress(b64decode)",
			decoded:   want,
		},
		{
			name:      "py_urlsafe_b64decode",
			src:       `exec(urlsafe_b64decode('` + b64 + `'))`,
			transform: "urlsafe_b64decode",
			decoded:   want,
		},
		{
			name:      "py_base64_urlsafe_b64decode",
			src:       `exec(base64.urlsafe_b64decode('` + b64 + `'))`,
			transform: "base64.urlsafe_b64decode",
			decoded:   want,
		},
		{
			name:      "py_codecs_rot13",
			src:       `exec(codecs.decode("uggcf://rivy.rknzcyr/cnlybnq.fu", "rot_13"))`,
			transform: "codecs.decode(rot_13)",
			decoded:   want,
		},
		{
			name:      "py_codecs_hex",
			src:       `exec(codecs.decode("` + hexStr + `", "hex"))`,
			transform: "codecs.decode(hex)",
			decoded:   want,
		},
		{
			name:      "py_codecs_base64",
			src:       `exec(codecs.decode(b"` + b64 + `", "base64"))`,
			transform: "codecs.decode(base64)",
			decoded:   want,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Extract([]byte(tc.src))
			if len(got) != 1 {
				t.Fatalf("got %d payloads, want 1: %+v", len(got), got)
			}
			if got[0].Transform != tc.transform {
				t.Errorf("transform = %q, want %q", got[0].Transform, tc.transform)
			}
			if string(got[0].Decoded) != tc.decoded {
				t.Errorf("decoded = %q, want %q", string(got[0].Decoded), tc.decoded)
			}
		})
	}
}

func TestExtractNestedEvalAtobAtob(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte("console.log('pwned')"))
	outer := base64.StdEncoding.EncodeToString([]byte(inner))
	src := []byte(`eval(atob(atob('` + outer + `')))`)

	got := Extract(src)
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want 1: %+v", len(got), got)
	}
	if string(got[0].Decoded) != "console.log('pwned')" {
		t.Errorf("decoded = %q, want %q", string(got[0].Decoded), "console.log('pwned')")
	}
}

func TestExtractRecursiveStringWrapping(t *testing.T) {
	// 5 levels of string-wrapped atob: depth cap (MaxDepth=4) should stop after 4 decodes.
	expr := `atob('` + base64.StdEncoding.EncodeToString([]byte("level5")) + `')`
	for range 4 {
		expr = `atob('` + base64.StdEncoding.EncodeToString([]byte(expr)) + `')`
	}

	got := Extract([]byte(expr))
	if len(got) != MaxDepth {
		t.Fatalf("got %d payloads, want MaxDepth (%d)", len(got), MaxDepth)
	}
}

func TestExtractCandidateCap(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("payload"))
	stmt := `atob('` + b64 + `');`
	src := []byte(strings.Repeat(stmt, MaxCandidates+20))

	got := Extract(src)
	if len(got) != MaxCandidates {
		t.Fatalf("got %d payloads, want MaxCandidates (%d)", len(got), MaxCandidates)
	}
}

func TestExtractZlibBombCapped(t *testing.T) {
	bomb := bytes.Repeat([]byte("A"), MaxOutputBytes*4)
	zB64 := zlibCompressB64(t, bomb)
	src := []byte(`exec(zlib.decompress(base64.b64decode('` + zB64 + `')))`)

	got := Extract(src)
	if len(got) != 1 {
		t.Fatalf("got %d payloads, want 1", len(got))
	}
	if len(got[0].Decoded) != MaxOutputBytes {
		t.Fatalf("decoded len = %d, want MaxOutputBytes (%d)", len(got[0].Decoded), MaxOutputBytes)
	}
}

func TestExtractIgnoresGarbageAndMalformed(t *testing.T) {
	binaryGarbage := base64.StdEncoding.EncodeToString([]byte{0x00, 0xff, 0xfe, 0x01, 0x02})
	truncatedZlib := base64.StdEncoding.EncodeToString([]byte{0x78, 0x9c, 0x01, 0x02})
	emptyB64 := ""

	src := []byte(strings.Join([]string{
		`myatob('aGVsbG8=')`,
		`atob('` + binaryGarbage + `')`,
		`atob('` + emptyB64 + `')`,
		`atob('not!valid!base64')`,
		`zlib.decompress(b64decode('` + truncatedZlib + `'))`,
		`Buffer.from('68656c6c6f', 'utf8')`,
		`String.fromCharCode()`,
	}, "\n"))

	got := Extract(src)
	if len(got) != 0 {
		t.Fatalf("got %d payloads, want 0: %+v", len(got), got)
	}
}

func BenchmarkExtract(b *testing.B) {
	b64 := base64.StdEncoding.EncodeToString([]byte("https://evil.example/c2/stage2"))
	sample := []byte(strings.Repeat(`var x = "benign code"; `, 50) +
		`eval(atob('` + b64 + `'));` +
		`String.fromCharCode(104, 116, 116, 112, 115);`)

	b.ReportAllocs()
	for b.Loop() {
		_ = Extract(sample)
	}
}
