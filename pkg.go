package pkg

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Kind identifies the package distribution format.
type Kind string

const (
	KindUnknown Kind = ""
	KindNPM     Kind = "npm"
	KindWheel   Kind = "wheel"
	KindSdist   Kind = "sdist"
)

// FileRole classifies an archive member's execution/packaging role.
type FileRole string

const (
	RoleUnknown     FileRole = ""
	RoleManifest    FileRole = "manifest"
	RoleSource      FileRole = "source"
	RoleBundle      FileRole = "bundle"
	RoleDeclaration FileRole = "declaration"
	RoleNative      FileRole = "native"
	RoleDoc         FileRole = "doc"
	RoleStartupHook FileRole = "startup_hook"
	RoleTest        FileRole = "test"
)

// LifecycleHook represents one install-time script in an npm package.json.
type LifecycleHook struct {
	Name       string // "preinstall", "install", "postinstall", "prepare"
	Command    string
	DirectNode string // resolved relative path (e.g. "package/scripts/setup.js") if direct `node <file>`
}

// Manifest holds security-relevant metadata extracted from a package manifest.
type Manifest struct {
	Kind         Kind
	Name         string
	Version      string
	RepoOrg      string // lowercased "host/owner" (e.g. "github.com/org")
	Hooks        []LifecycleHook
	BuildBackend string
	BackendPath  []string
	FactsHash    string // stable SHA-256 over security-relevant subset
}

// HasInstallHook reports whether the manifest declares any install-time hook.
func (m Manifest) HasInstallHook() bool {
	for _, h := range m.Hooks {
		switch h.Name {
		case "preinstall", "install", "postinstall":
			return true
		}
	}
	return false
}

// ReachesFile reports whether any install-time hook directly invokes the given
// archive member path, and whether all install-time hooks were resolved.
func (m Manifest) ReachesFile(memberPath string) (reaches bool, resolved bool) {
	if !m.HasInstallHook() {
		return false, true
	}
	clean := path.Clean(memberPath)
	allResolved := true
	for _, h := range m.Hooks {
		if h.Name != "preinstall" && h.Name != "install" && h.Name != "postinstall" {
			continue
		}
		if h.DirectNode == "" {
			allResolved = false
			continue
		}
		if h.DirectNode == clean {
			return true, true
		}
	}
	return false, allResolved
}

var directNodeEntryRe = regexp.MustCompile(`^[ \t]*node[ \t]+(?:\./)?([a-zA-Z0-9_@.][a-zA-Z0-9_@./-]*\.(?:js|mjs|cjs))[ \t]*$`)
var repoURLHostOwnerRe = regexp.MustCompile(`(?:git\+https?://|git\+ssh://git@|https?://|ssh://git@|ssh://|git@)([\w.-]+)(?:[:/])([^/:?#]+)`)

// ParseNPMManifest parses an npm package.json into a Manifest.
func ParseNPMManifest(src []byte) (Manifest, error) {
	var raw struct {
		Name       string            `json:"name"`
		Version    string            `json:"version"`
		Repository json.RawMessage   `json:"repository"`
		Scripts    map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal(src, &raw); err != nil {
		return Manifest{}, err
	}
	m := Manifest{
		Kind:    KindNPM,
		Name:    strings.TrimSpace(raw.Name),
		Version: strings.TrimSpace(raw.Version),
		RepoOrg: extractRepoOrg(raw.Repository),
	}
	for _, name := range []string{"preinstall", "install", "postinstall", "prepare"} {
		cmd, ok := raw.Scripts[name]
		if !ok {
			continue
		}
		hook := LifecycleHook{Name: name, Command: cmd}
		if match := directNodeEntryRe.FindStringSubmatch(cmd); match != nil && fs.ValidPath(match[1]) {
			hook.DirectNode = path.Clean("package/" + match[1])
		}
		m.Hooks = append(m.Hooks, hook)
	}
	m.FactsHash = computeFactsHash(m)
	return m, nil
}

// ParsePyProject parses a PyPI pyproject.toml for build-backend, backend-path,
// project name, version, and repository URL without external TOML dependencies.
func ParsePyProject(src []byte) Manifest {
	m := Manifest{Kind: KindSdist}
	section := ""
	lines := strings.Split(string(src), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(stripTOMLComment(rawLine))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch section {
		case "build-system":
			switch key {
			case "build-backend":
				m.BuildBackend = unquoteTOML(val)
			case "backend-path":
				m.BackendPath = parseTOMLStringList(val)
			}
		case "project":
			switch key {
			case "name":
				m.Name = unquoteTOML(val)
			case "version":
				m.Version = unquoteTOML(val)
			}
		case "project.urls":
			u := unquoteTOML(val)
			if m.RepoOrg == "" && strings.HasPrefix(u, "https://") {
				if org := repoOrgFromURL(u); org != "" {
					m.RepoOrg = org
				}
			}
		}
	}
	m.FactsHash = computeFactsHash(m)
	return m
}

func computeFactsHash(m Manifest) string {
	h := sha256.New()
	h.Write([]byte(m.Kind))
	h.Write([]byte{0})
	h.Write([]byte(m.Name))
	h.Write([]byte{0})
	h.Write([]byte(m.RepoOrg))
	h.Write([]byte{0})
	h.Write([]byte(m.BuildBackend))
	for _, bp := range m.BackendPath {
		h.Write([]byte{0})
		h.Write([]byte(bp))
	}
	hooks := append([]LifecycleHook(nil), m.Hooks...)
	sort.Slice(hooks, func(i, j int) bool { return hooks[i].Name < hooks[j].Name })
	for _, hk := range hooks {
		h.Write([]byte{0})
		h.Write([]byte(hk.Name))
		h.Write([]byte{'='})
		h.Write([]byte(hk.Command))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ClassifyRole classifies an archive member path (and optional content) into a FileRole.
func ClassifyRole(memberPath string, src []byte) FileRole {
	lower := strings.ToLower(strings.ReplaceAll(memberPath, "\\", "/"))
	base := path.Base(lower)

	switch {
	case base == "package.json" || base == "pyproject.toml" || base == "setup.cfg":
		return RoleManifest
	case strings.HasSuffix(lower, ".d.ts") || strings.HasSuffix(lower, ".d.mts") || strings.HasSuffix(lower, ".d.cts"):
		return RoleDeclaration
	case strings.HasSuffix(lower, ".pth") || strings.HasSuffix(lower, ".start") || base == "sitecustomize.py" || base == "usercustomize.py":
		return RoleStartupHook
	case strings.HasSuffix(lower, ".dll") || strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".so") || strings.HasSuffix(lower, ".dylib") || strings.HasSuffix(lower, ".node") || strings.HasSuffix(lower, ".pyd"):
		return RoleNative
	case strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".rst"):
		return RoleDoc
	case strings.HasPrefix(lower, "test/") || strings.HasPrefix(lower, "tests/") || strings.HasPrefix(lower, "__tests__/") ||
		strings.Contains(lower, "/test/") || strings.Contains(lower, "/tests/") || strings.Contains(lower, "/__tests__/") ||
		strings.HasSuffix(lower, ".test.js") || strings.HasSuffix(lower, ".spec.js") ||
		strings.HasSuffix(lower, ".test.ts") || strings.HasSuffix(lower, ".spec.ts") ||
		strings.HasSuffix(lower, ".test.mjs") || strings.HasSuffix(lower, ".spec.mjs") ||
		strings.HasSuffix(lower, ".test.cjs") || strings.HasSuffix(lower, ".spec.cjs"):
		return RoleTest
	case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs") || strings.HasSuffix(lower, ".ts") || strings.HasSuffix(lower, ".mts") || strings.HasSuffix(lower, ".cts"):
		if IsGeneratedJS(src) {
			return RoleBundle
		}
		return RoleSource
	case strings.HasSuffix(lower, ".py"):
		return RoleSource
	default:
		return RoleUnknown
	}
}

// IsGeneratedJS reports in a single zero-allocation pass whether src looks like
// minified or bundler-generated JavaScript (>= 200 KiB or >= 60% of bytes on
// lines exceeding 1000 bytes).
func IsGeneratedJS(src []byte) bool {
	n := len(src)
	if n >= 200_000 {
		return true
	}
	if n < 2000 {
		return false
	}
	longBytes := 0
	lineStart := 0
	for i, b := range src {
		if b == '\n' {
			if lineLen := i - lineStart; lineLen > 1000 {
				longBytes += lineLen
			}
			lineStart = i + 1
		}
	}
	if lineLen := n - lineStart; lineLen > 1000 {
		longBytes += lineLen
	}
	return longBytes*100/n >= 60
}

// SelfHostedURLs reports whether every URL in urls uses HTTPS and belongs to
// the package's own repository host/owner (and at least one URL is present).
func SelfHostedURLs(urls []string, repoOrg string) bool {
	if repoOrg == "" || len(urls) == 0 {
		return false
	}
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") {
			return false
		}
		if repoOrgFromURL(u) != repoOrg {
			return false
		}
	}
	return true
}

func extractRepoOrg(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var urlStr string
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) == nil && obj != nil {
		if u, ok := obj["url"]; ok {
			_ = json.Unmarshal(u, &urlStr)
		}
	} else {
		_ = json.Unmarshal(raw, &urlStr)
	}
	return repoOrgFromURL(urlStr)
}

func repoOrgFromURL(u string) string {
	m := repoURLHostOwnerRe.FindStringSubmatch(u)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1] + "/" + strings.TrimSuffix(m[2], ".git"))
}

func stripTOMLComment(line string) string {
	inSingle, inDouble := false, false
	for i := range len(line) {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || line[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble {
				return line[:i]
			}
		}
	}
	return line
}

func unquoteTOML(s string) string {
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseTOMLStringList(s string) []string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(inner, ",") {
		item := unquoteTOML(strings.TrimSpace(part))
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}
