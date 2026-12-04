package js

import "testing"

func FuzzScan(f *testing.F) {
	f.Add([]byte(`import x from "child_process"; fetch("https://example.com"); eval(atob("AAAA"));`))
	f.Add([]byte(`const re = /foo\/bar/; // comment`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Scan(data)
	})
}
