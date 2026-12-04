package pkg

import (
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/cawalch/go-pkg/js"
	"github.com/cawalch/go-pkg/py"
	"github.com/cawalch/go-pkg/unpack"
)

// ReachabilityReport summarizes the transitive install-time closure of an
// archive starting from its manifest lifecycle hooks or Python startup hooks.
type ReachabilityReport struct {
	EntryPoints      []string
	ReachableFiles   []string
	HasNetworkCall   bool
	HasBulkEnvRead   bool
	HasSecretEnvRead bool
	HasEncodedExec   bool
	HasPersistence   bool
	HasCollectorURL  bool
	HasNativeLoad    bool
	CredFileReads    []string
	URLs             []string
}

// ReachabilityGraph computes the transitive closure of files reachable at
// install time (or Python interpreter startup for wheels) across the provided
// archive file map (clean archive path -> file bytes).
func ReachabilityGraph(m Manifest, files map[string][]byte) ReachabilityReport {
	var rep ReachabilityReport
	if len(files) == 0 {
		return rep
	}

	// Normalize keys deterministically.
	rawKeys := slices.Sorted(maps.Keys(files))
	norm := make(map[string][]byte, len(files))
	for _, k := range rawKeys {
		clean := path.Clean(strings.ReplaceAll(k, "\\", "/"))
		norm[clean] = files[k]
	}
	normKeys := slices.Sorted(maps.Keys(norm))

	var queue []string
	seen := make(map[string]bool)
	enqueue := func(p string, isEntry bool) {
		c := path.Clean(strings.ReplaceAll(p, "\\", "/"))
		if _, ok := norm[c]; !ok {
			return
		}
		if !seen[c] {
			seen[c] = true
			if isEntry {
				rep.EntryPoints = append(rep.EntryPoints, c)
			}
			queue = append(queue, c)
		}
	}

	switch m.Kind {
	case KindNPM:
		for _, hk := range m.Hooks {
			if hk.Name != "preinstall" && hk.Name != "install" && hk.Name != "postinstall" {
				continue
			}
			if hk.DirectNode != "" {
				enqueue(hk.DirectNode, true)
			}
		}
	case KindSdist:
		backendMod := m.BuildBackend
		if mod, _, ok := strings.Cut(backendMod, ":"); ok {
			backendMod = mod
		}
		backendRel := strings.ReplaceAll(backendMod, ".", "/")
		for _, k := range normKeys {
			base := path.Base(k)
			if base == "setup.py" || (backendRel != "" && (strings.HasSuffix(k, "/"+backendRel+".py") || k == backendRel+".py" || strings.HasSuffix(k, "/"+backendRel+"/__init__.py") || k == backendRel+"/__init__.py")) {
				enqueue(k, true)
			}
		}
	case KindWheel:
		for _, k := range normKeys {
			if ClassifyRole(k, nil) == RoleStartupHook {
				enqueue(k, true)
			}
		}
	case KindUnknown:
		return rep
	}

	seenCreds := make(map[string]bool)
	seenURLs := make(map[string]bool)
	recordURLs := func(urls []string) {
		for _, u := range urls {
			if !seenURLs[u] {
				seenURLs[u] = true
				rep.URLs = append(rep.URLs, u)
			}
		}
	}
	recordJSSurface := func(surf js.Surface) {
		rep.HasNetworkCall = rep.HasNetworkCall || surf.HasNetworkCall
		rep.HasBulkEnvRead = rep.HasBulkEnvRead || surf.HasBulkEnvRead
		rep.HasSecretEnvRead = rep.HasSecretEnvRead || surf.HasSecretEnvRead
		rep.HasEncodedExec = rep.HasEncodedExec || surf.HasEncodedExec
		rep.HasPersistence = rep.HasPersistence || surf.HasPersistence
		rep.HasCollectorURL = rep.HasCollectorURL || surf.HasCollectorURL
		recordURLs(surf.URLs)
	}
	recordPySurface := func(surf py.Surface) {
		rep.HasNetworkCall = rep.HasNetworkCall || surf.HasNetworkCall
		rep.HasBulkEnvRead = rep.HasBulkEnvRead || surf.HasBulkEnvRead
		rep.HasEncodedExec = rep.HasEncodedExec || surf.HasEncodedExec || surf.HasSysModulesExec
		rep.HasCollectorURL = rep.HasCollectorURL || surf.HasExfilEndpoint
		rep.HasNativeLoad = rep.HasNativeLoad || surf.HasNativeLoad
		for _, c := range surf.CredFileReads {
			if !seenCreds[c] {
				seenCreds[c] = true
				rep.CredFileReads = append(rep.CredFileReads, c)
			}
		}
		recordURLs(surf.URLs)
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		rep.ReachableFiles = append(rep.ReachableFiles, cur)

		src := norm[cur]
		lower := strings.ToLower(cur)
		dir := path.Dir(cur)
		switch {
		case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs"):
			surf := js.Scan(src)
			recordJSSurface(surf)
			if !IsGeneratedJS(src) {
				for _, p := range unpack.Extract(src) {
					recordJSSurface(js.Scan(p.Decoded))
				}
			}
			for _, imp := range surf.Imports {
				if strings.HasPrefix(imp, "./") || strings.HasPrefix(imp, "../") {
					target := path.Clean(path.Join(dir, imp))
					for _, cand := range jsImportCandidates(target) {
						enqueue(cand, false)
					}
				}
			}
		case strings.HasSuffix(lower, ".start"):
			for _, line := range strings.Split(string(src), "\n") {
				mod, _, ok := strings.Cut(strings.TrimSpace(line), ":")
				if !ok || mod == "" {
					continue
				}
				rel := strings.ReplaceAll(strings.TrimSpace(mod), ".", "/")
				enqueue(rel+".py", false)
				enqueue(rel+"/__init__.py", false)
			}
		case strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pth"):
			surf := py.Scan(src)
			recordPySurface(surf)
			for _, p := range unpack.Extract(src) {
				recordPySurface(py.Scan(p.Decoded))
			}
			for _, imp := range surf.Imports {
				rel := strings.ReplaceAll(imp, ".", "/")
				enqueue(rel+".py", false)
				enqueue(rel+"/__init__.py", false)
				enqueue("src/"+rel+".py", false)
				if dir != "." {
					enqueue(path.Join(dir, rel+".py"), false)
					enqueue(path.Join(dir, rel+"/__init__.py"), false)
				}
			}
		}
	}

	return rep
}

func jsImportCandidates(target string) []string {
	if strings.HasSuffix(target, ".js") || strings.HasSuffix(target, ".mjs") || strings.HasSuffix(target, ".cjs") {
		return []string{target}
	}
	return []string{
		target + ".js",
		target + ".mjs",
		target + ".cjs",
		path.Join(target, "index.js"),
		path.Join(target, "index.mjs"),
		path.Join(target, "index.cjs"),
	}
}
