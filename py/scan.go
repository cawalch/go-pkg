// Package py implements a zero-dependency, single-pass lexical surface scanner
// for Python source files (setup.py, .pth modules, sitecustomize.py, build
// backends). It separates executable code and regular string literals from
// comments and triple-quoted docstrings.
package py

import (
	"bytes"
	"strings"
	"unsafe"
)

// Surface summarizes the security-relevant executable surface of a Python file.
type Surface struct {
	Imports              []string // imported module names
	Calls                []string // called functions/methods
	URLs                 []string // http(s) URLs in non-docstring literals
	CredFileReads        []string // credential files passed to read/path primitives
	HasEnvRead           bool     // os.environ / os.getenv
	HasBulkEnvRead       bool     // os.environ.copy() / dict(os.environ) / json.dumps(dict(os.environ))
	HasNetworkCall       bool     // urlopen, requests.get/post, urllib.request, http.client, socket.socket
	HasEncodedExec       bool     // exec/eval wrapping b64decode/zlib.decompress/codecs.decode/fromhex/marshal.loads
	HasSysModulesExec    bool     // sys.modules access + exec/eval (DevGating shape)
	HasCmdClassOverwrite bool     // cmdclass= in setup.py
	HasNativeLoad        bool     // ctypes.CDLL / ctypes.WinDLL / mmap.mmap
	HasDynamicImport     bool     // __import__(...) / importlib.import_module(...)
	HasExfilEndpoint     bool     // webhook.site, requestbin, pipedream, ngrok.io, 169.254.169.254, /proc/self/mem
}

// SurfaceDiff describes security-relevant Python capabilities added between two versions.
type SurfaceDiff struct {
	AddedNetworkCall       bool
	AddedEnvRead           bool
	AddedBulkEnvRead       bool
	AddedEncodedExec       bool
	AddedSysModulesExec    bool
	AddedCmdClassOverwrite bool
	AddedNativeLoad        bool
	AddedCredFileReads     []string
	AddedURLs              []string
}

// Diff compares before and after Surfaces and returns newly introduced capabilities.
func Diff(before, after Surface) SurfaceDiff {
	d := SurfaceDiff{
		AddedNetworkCall:       !before.HasNetworkCall && after.HasNetworkCall,
		AddedEnvRead:           !before.HasEnvRead && after.HasEnvRead,
		AddedBulkEnvRead:       !before.HasBulkEnvRead && after.HasBulkEnvRead,
		AddedEncodedExec:       !before.HasEncodedExec && after.HasEncodedExec,
		AddedSysModulesExec:    !before.HasSysModulesExec && after.HasSysModulesExec,
		AddedCmdClassOverwrite: !before.HasCmdClassOverwrite && after.HasCmdClassOverwrite,
		AddedNativeLoad:        !before.HasNativeLoad && after.HasNativeLoad,
	}
	seenCreds := make(map[string]bool, len(before.CredFileReads))
	for _, c := range before.CredFileReads {
		seenCreds[c] = true
	}
	for _, c := range after.CredFileReads {
		if !seenCreds[c] {
			d.AddedCredFileReads = append(d.AddedCredFileReads, c)
		}
	}
	seenURLs := make(map[string]bool, len(before.URLs))
	for _, u := range before.URLs {
		seenURLs[u] = true
	}
	for _, u := range after.URLs {
		if !seenURLs[u] {
			d.AddedURLs = append(d.AddedURLs, u)
		}
	}
	return d
}

// HasCall reports whether any of the named functions/methods was called.
func (s *Surface) HasCall(names ...string) bool {
	for _, want := range names {
		for _, c := range s.Calls {
			if c == want {
				return true
			}
		}
	}
	return false
}

// HasImport reports whether the module (or a prefix of it) was imported.
func (s *Surface) HasImport(mod string) bool {
	for _, imp := range s.Imports {
		if imp == mod || strings.HasPrefix(imp, mod+".") {
			return true
		}
	}
	return false
}

// Scan scans Python source bytes in a single O(N) pass.
func Scan(src []byte) Surface {
	var s Surface
	scanInto(src, &s)
	return s
}

type pyState uint8

const (
	pyCode pyState = iota
	pyComment
	pySingle
	pyDouble
	pyTripleSingle
	pyTripleDouble
)

func scanInto(src []byte, s *Surface) {
	n := len(src)
	state := pyCode

	seenCalls := make(map[string]bool, 16)
	seenImports := make(map[string]bool, 8)
	seenURLs := make(map[string]bool, 8)
	seenCreds := make(map[string]bool, 4)

	addCall := func(name string) {
		if !seenCalls[name] {
			owned := strings.Clone(name)
			seenCalls[owned] = true
			s.Calls = append(s.Calls, owned)
		}
	}
	addImport := func(mod string) {
		if mod != "" && !seenImports[mod] {
			owned := strings.Clone(mod)
			seenImports[owned] = true
			s.Imports = append(s.Imports, owned)
		}
	}
	addURL := func(u string) {
		if u != "" && !seenURLs[u] {
			seenURLs[u] = true
			s.URLs = append(s.URLs, u)
		}
	}
	addCred := func(c string) {
		if c != "" && !seenCreds[c] {
			seenCreds[c] = true
			s.CredFileReads = append(s.CredFileReads, c)
		}
	}

	var prevIdent string
	var prevWasDot bool
	var prevCall string
	var hasSysModules bool
	var hasExecEval bool
	var inImportLine bool
	var inFromImport bool
	var skipImportAlias bool
	var strStart int
	var strIsFString bool
	var fstringStack []pyState
	var fstringBraces []int

	for i := 0; i < n; i++ {
		b := src[i]
		switch state {
		case pyCode:
			// Handled below.
		case pyComment:
			if b == '\n' {
				state = pyCode
				inImportLine = false
				inFromImport = false
				skipImportAlias = false
			}
			continue
		case pyTripleSingle:
			if b == '\\' {
				i++
				continue
			}
			if b == '\'' && i+2 < n && src[i+1] == '\'' && src[i+2] == '\'' {
				i += 2
				state = pyCode
			}
			continue
		case pyTripleDouble:
			if b == '\\' {
				i++
				continue
			}
			if b == '"' && i+2 < n && src[i+1] == '"' && src[i+2] == '"' {
				i += 2
				state = pyCode
			}
			continue
		case pySingle, pyDouble:
			if b == '\\' {
				i++
				continue
			}
			if strIsFString && b == '{' {
				if i+1 < n && src[i+1] == '{' {
					i++ // escaped {{
					continue
				}
				inspectPyLiteral(src[strStart:i], prevCall, s, addURL, addCred)
				fstringStack = append(fstringStack, state)
				fstringBraces = append(fstringBraces, 1)
				state = pyCode
				continue
			}
			if (state == pySingle && b == '\'') || (state == pyDouble && b == '"') {
				inspectPyLiteral(src[strStart:i], prevCall, s, addURL, addCred)
				strIsFString = false
				state = pyCode
			}
			continue
		}

		// Track `{` / `}` inside f-string interpolations.
		if len(fstringBraces) > 0 {
			if b == '{' {
				fstringBraces[len(fstringBraces)-1]++
			} else if b == '}' {
				fstringBraces[len(fstringBraces)-1]--
				if fstringBraces[len(fstringBraces)-1] == 0 {
					fstringBraces = fstringBraces[:len(fstringBraces)-1]
					state = fstringStack[len(fstringStack)-1]
					fstringStack = fstringStack[:len(fstringStack)-1]
					strIsFString = true
					strStart = i + 1
					continue
				}
			}
		}

		// pyCode
		if b == '#' {
			state = pyComment
			continue
		}
		if b == '\'' {
			if i+2 < n && src[i+1] == '\'' && src[i+2] == '\'' {
				i += 2
				state = pyTripleSingle
				continue
			}
			strIsFString = prevIdent == "f" || prevIdent == "F" || prevIdent == "fr" || prevIdent == "rf"
			prevIdent = ""
			state = pySingle
			strStart = i + 1
			continue
		}
		if b == '"' {
			if i+2 < n && src[i+1] == '"' && src[i+2] == '"' {
				i += 2
				state = pyTripleDouble
				continue
			}
			strIsFString = prevIdent == "f" || prevIdent == "F" || prevIdent == "fr" || prevIdent == "rf"
			prevIdent = ""
			state = pyDouble
			strStart = i + 1
			continue
		}
		if b == '\n' {
			inImportLine = false
			inFromImport = false
			skipImportAlias = false
			prevIdent = ""
			prevWasDot = false
			continue
		}

		if isPyIdentStart(b) {
			start := i
			for i+1 < n && isPyIdentPart(src[i+1]) {
				i++
			}
			ident := unsafe.String(&src[start], i+1-start)
			if prevWasDot {
				prevIdent = prevIdent + "." + string(src[start:i+1])
			} else {
				prevIdent = ident
			}
			prevWasDot = false

			switch ident {
			case "from":
				inFromImport = true
				inImportLine = false
				skipImportAlias = false
			case "import":
				if inFromImport {
					// `from X import Y` -> X was already captured before `import`
					inFromImport = false
				} else {
					inImportLine = true
				}
				skipImportAlias = false
			case "as":
				if inImportLine {
					skipImportAlias = true
				}
			case "cmdclass":
				// Peek '=' after optional whitespace
				j := i + 1
				for j < n && (src[j] == ' ' || src[j] == '\t') {
					j++
				}
				if j < n && src[j] == '=' {
					s.HasCmdClassOverwrite = true
				}
			}

			if prevIdent == "os.environ" || prevIdent == "os.getenv" || prevIdent == "environ.get" {
				s.HasEnvRead = true
			}
			if prevIdent == "sys.modules" {
				hasSysModules = true
			}
			if inFromImport && ident != "from" {
				addImport(prevIdent)
			} else if inImportLine && ident != "import" && ident != "as" {
				if skipImportAlias {
					skipImportAlias = false
				} else {
					addImport(prevIdent)
				}
			}
			continue
		}

		if b == '.' {
			prevWasDot = true
			continue
		}

		if b == '(' {
			if prevIdent != "" {
				addCall(prevIdent)
				switch prevIdent {
				case "exec", "eval", "compile":
					prevCall = prevIdent
					hasExecEval = true
				case "open", "Path", "expanduser", "os.path.expanduser", "os.path.join", "pathlib.Path", "joinpath":
					prevCall = prevIdent
				case "os.environ.copy":
					s.HasBulkEnvRead = true
				case "dict":
					if windowContains(src[i+1:], "os.environ") {
						s.HasBulkEnvRead = true
					}
				case "ctypes.CDLL", "ctypes.WinDLL", "CDLL", "WinDLL", "mmap.mmap":
					s.HasNativeLoad = true
				case "__import__", "importlib.import_module", "import_module":
					s.HasDynamicImport = true
				case "urlopen", "urllib.request.urlopen", "requests.get", "requests.post", "requests.put", "requests.request", "httpx.get", "httpx.post", "http.client.HTTPSConnection", "http.client.HTTPConnection", "socket.socket", "socket.create_connection":
					s.HasNetworkCall = true
				case "b64decode", "base64.b64decode", "urlsafe_b64decode", "base64.urlsafe_b64decode", "zlib.decompress", "codecs.decode", "bytes.fromhex", "fromhex", "marshal.loads":
					if prevCall == "exec" || prevCall == "eval" || prevCall == "compile" {
						s.HasEncodedExec = true
					}
				}
			}
			prevIdent = ""
			prevWasDot = false
			continue
		}

		if b == ')' || b == ';' {
			prevCall = ""
		}

		if b != ' ' && b != '\t' && b != ',' {
			prevIdent = ""
			prevWasDot = false
		}
	}

	if hasSysModules && hasExecEval {
		s.HasSysModulesExec = true
	}
}

func inspectPyLiteral(lit []byte, prevCall string, s *Surface, addURL, addCred func(string)) {
	if len(lit) == 0 {
		return
	}
	lower := strings.ToLower(string(lit))
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		extractPyURLs(string(lit), addURL)
	}
	for _, ex := range []string{"webhook.site", "requestbin", "pipedream", "ngrok.io", "169.254.169.254", "/proc/self/mem", "/proc/self/environ", "metadata/identity", "system_accesstoken"} {
		if strings.Contains(lower, ex) {
			s.HasExfilEndpoint = true
			break
		}
	}
	// Record credential file paths only when paired with a file-read or path primitive.
	if prevCall == "open" || prevCall == "Path" || prevCall == "expanduser" || prevCall == "os.path.expanduser" || prevCall == "os.path.join" || prevCall == "pathlib.Path" || prevCall == "joinpath" {
		for _, cred := range []string{".npmrc", ".aws/credentials", ".git-credentials", ".azure/", ".pypirc", ".ssh/id_rsa", ".ssh/id_ed25519"} {
			if strings.Contains(lower, cred) {
				addCred(cred)
			}
		}
	}
}

func extractPyURLs(lit string, addURL func(string)) {
	for idx := 0; idx < len(lit); {
		pos := strings.Index(lit[idx:], "http")
		if pos < 0 {
			return
		}
		start := idx + pos
		rest := lit[start:]
		if !strings.HasPrefix(rest, "http://") && !strings.HasPrefix(rest, "https://") {
			idx = start + 4
			continue
		}
		end := start
		for end < len(lit) {
			c := lit[end]
			if c <= ' ' || c == '"' || c == '\'' || c == '<' || c == '>' || c == ')' || c == ']' || c == '}' || c == ',' || c == ';' {
				break
			}
			end++
		}
		if end > start+8 {
			addURL(lit[start:end])
		}
		idx = end
	}
}

func windowContains(rest []byte, needle string) bool {
	limit := len(rest)
	if limit > 80 {
		limit = 80
	}
	w := rest[:limit]
	if idx := bytes.IndexAny(w, ")\n"); idx >= 0 {
		w = w[:idx]
	}
	return bytes.Contains(w, []byte(needle))
}

func isPyIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isPyIdentPart(b byte) bool {
	return isPyIdentStart(b) || (b >= '0' && b <= '9')
}
