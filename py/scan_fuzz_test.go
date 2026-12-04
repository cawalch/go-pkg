package py

import "testing"

func FuzzScan(f *testing.F) {
	f.Add([]byte("import os\n\"\"\"docstring\"\"\"\nopen('~/.npmrc').read()\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = Scan(data)
	})
}
