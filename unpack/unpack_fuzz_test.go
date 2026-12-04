package unpack

import "testing"

func FuzzExtract(f *testing.F) {
	f.Add([]byte(`eval(atob('aGVsbG8='))`))
	f.Add([]byte(`Buffer.from('68656c6c6f', 'hex')`))
	f.Add([]byte(`String.fromCharCode(104, 101, 108, 108, 111)`))
	f.Add([]byte(`zlib.decompress(base64.b64decode(b'eJzLSM3JyQcABiwCFQ=='))`))
	f.Add([]byte(`base64.b64decode('=83lGVsbG8'[::-1])`))

	f.Fuzz(func(t *testing.T, data []byte) {
		payloads := Extract(data)
		if len(payloads) > MaxCandidates {
			t.Fatalf("extracted %d payloads > MaxCandidates (%d)", len(payloads), MaxCandidates)
		}
		for _, p := range payloads {
			if len(p.Decoded) > MaxOutputBytes {
				t.Fatalf("payload len %d > MaxOutputBytes (%d)", len(p.Decoded), MaxOutputBytes)
			}
		}
	})
}
