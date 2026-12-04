package pkg

import "testing"

func FuzzParseNPMManifest(f *testing.F) {
	f.Add([]byte(`{"name":"x","version":"1.0.0","scripts":{"postinstall":"node setup.js"}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseNPMManifest(data)
		_ = ClassifyRole("package/index.js", data)
		_ = IsGeneratedJS(data)
	})
}

func FuzzParsePyProject(f *testing.F) {
	f.Add([]byte("[build-system]\nbuild-backend = \"setuptools.build_meta\"\n[project]\nname = \"x\"\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParsePyProject(data)
	})
}
