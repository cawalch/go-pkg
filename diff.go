package pkg

import (
	"path"
	"slices"
	"strings"

	"github.com/cawalch/go-pkg/js"
	"github.com/cawalch/go-pkg/py"
	"github.com/cawalch/go-pkg/unpack"
)

// ArchiveDiff summarizes security-relevant capability changes between two
// versions of a package archive.
type ArchiveDiff struct {
	FactsChanged       bool
	AddedInstallHook   bool
	AddedNetworkCall   bool
	AddedBulkEnvRead   bool
	AddedSecretEnvRead bool
	AddedEncodedExec   bool
	AddedPersistence   bool
	AddedCollectorURL  bool
	AddedNativeLoad    bool
	AddedCredFileReads []string
	AddedURLs          []string
	RiskSpike          bool
}

type archiveSummary struct {
	hasNetwork   bool
	hasBulkEnv   bool
	hasSecretEnv bool
	hasEncExec   bool
	hasPersist   bool
	hasCollector bool
	hasNative    bool
	creds        map[string]bool
	urls         map[string]bool
}

func (s *archiveSummary) addJS(surf js.Surface) {
	s.hasNetwork = s.hasNetwork || surf.HasNetworkCall
	s.hasBulkEnv = s.hasBulkEnv || surf.HasBulkEnvRead
	s.hasSecretEnv = s.hasSecretEnv || surf.HasSecretEnvRead
	s.hasEncExec = s.hasEncExec || surf.HasEncodedExec
	s.hasPersist = s.hasPersist || surf.HasPersistence
	s.hasCollector = s.hasCollector || surf.HasCollectorURL
	for _, u := range surf.URLs {
		s.urls[u] = true
	}
}

func (s *archiveSummary) addPy(surf py.Surface) {
	s.hasNetwork = s.hasNetwork || surf.HasNetworkCall
	s.hasBulkEnv = s.hasBulkEnv || surf.HasBulkEnvRead
	s.hasEncExec = s.hasEncExec || surf.HasEncodedExec || surf.HasSysModulesExec
	s.hasCollector = s.hasCollector || surf.HasExfilEndpoint
	s.hasNative = s.hasNative || surf.HasNativeLoad
	for _, c := range surf.CredFileReads {
		s.creds[c] = true
	}
	for _, u := range surf.URLs {
		s.urls[u] = true
	}
}

func summarizeArchive(files map[string][]byte) archiveSummary {
	s := archiveSummary{
		creds: make(map[string]bool),
		urls:  make(map[string]bool),
	}
	for k, src := range files {
		lower := strings.ToLower(path.Clean(strings.ReplaceAll(k, "\\", "/")))
		switch {
		case strings.HasSuffix(lower, ".d.ts") || strings.HasSuffix(lower, ".d.mts") || strings.HasSuffix(lower, ".d.cts"):
			continue
		case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs"):
			s.addJS(js.Scan(src))
			if !IsGeneratedJS(src) {
				for _, p := range unpack.Extract(src) {
					s.addJS(js.Scan(p.Decoded))
				}
			}
		case strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pth"):
			s.addPy(py.Scan(src))
			for _, p := range unpack.Extract(src) {
				s.addPy(py.Scan(p.Decoded))
			}
		}
	}
	return s
}

// DiffArchives compares two versions of a package archive (before -> after)
// and reports newly introduced install hooks and execution capabilities.
func DiffArchives(beforeManifest, afterManifest Manifest, beforeFiles, afterFiles map[string][]byte) ArchiveDiff {
	b := summarizeArchive(beforeFiles)
	a := summarizeArchive(afterFiles)

	d := ArchiveDiff{
		FactsChanged:       beforeManifest.FactsHash != afterManifest.FactsHash,
		AddedInstallHook:   !beforeManifest.HasInstallHook() && afterManifest.HasInstallHook(),
		AddedNetworkCall:   !b.hasNetwork && a.hasNetwork,
		AddedBulkEnvRead:   !b.hasBulkEnv && a.hasBulkEnv,
		AddedSecretEnvRead: !b.hasSecretEnv && a.hasSecretEnv,
		AddedEncodedExec:   !b.hasEncExec && a.hasEncExec,
		AddedPersistence:   !b.hasPersist && a.hasPersist,
		AddedCollectorURL:  !b.hasCollector && a.hasCollector,
		AddedNativeLoad:    !b.hasNative && a.hasNative,
	}
	for c := range a.creds {
		if !b.creds[c] {
			d.AddedCredFileReads = append(d.AddedCredFileReads, c)
		}
	}
	slices.Sort(d.AddedCredFileReads)
	for u := range a.urls {
		if !b.urls[u] {
			d.AddedURLs = append(d.AddedURLs, u)
		}
	}
	slices.Sort(d.AddedURLs)

	d.RiskSpike = d.AddedInstallHook ||
		d.AddedEncodedExec ||
		d.AddedCollectorURL ||
		d.AddedPersistence ||
		len(d.AddedCredFileReads) > 0 ||
		(d.AddedNetworkCall && (d.AddedSecretEnvRead || d.AddedBulkEnvRead))

	return d
}
