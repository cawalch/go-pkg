// Package js implements a zero-dependency, single-pass lexical surface scanner
// for JavaScript and TypeScript source files. It separates executable code
// tokens from comments, regex literals, and non-executable string literals.
package js

import (
	"bytes"
	"strings"
	"unsafe"
)

// Surface summarizes the security-relevant executable surface of a JS/TS file.
type Surface struct {
	Imports              []string // module specifiers from import/require
	Calls                []string // called identifiers/methods (e.g. "fetch", "eval", "execSync", "ua.exec")
	URLs                 []string // http(s) URLs found in string/template literals
	HasBulkEnvRead       bool     // JSON.stringify(process.env), Object.keys(process.env), Object.assign(..., process.env)
	HasSecretEnvRead     bool     // process.env.NPM_TOKEN / AWS_SECRET_ACCESS_KEY / GITHUB_TOKEN / ...
	HasDynamicRequire    bool     // require(nonLiteral) or import(nonLiteral)
	HasEncodedExec       bool     // eval/Function/vm.run*/Module._compile wrapping atob/Buffer.from/String.fromCharCode
	HasObfuscatedStrings bool     // string literal with >= 6 consecutive \xHH or \uHHHH escapes
	HasClipboardAPI      bool     // navigator.clipboard / electron.clipboard / clipboard.readText
	HasPersistence       bool     // file write/exec paired with autostart/LaunchAgents/.vscode/tasks.json/.claude/.github/workflows
	HasCollectorURL      bool     // webhook.site, discord.com/api/webhooks, api.telegram.org, ngrok, pastebin
	HasNetworkCall       bool     // fetch(, axios.post/put/get, http(s).request/get, XMLHttpRequest
}

// SurfaceDiff describes security-relevant capabilities added between two versions.
type SurfaceDiff struct {
	AddedNetworkCall    bool
	AddedBulkEnvRead    bool
	AddedSecretEnvRead  bool
	AddedEncodedExec    bool
	AddedDynamicRequire bool
	AddedPersistence    bool
	AddedCollectorURL   bool
	AddedURLs           []string
}

// Diff compares before and after Surfaces and returns newly introduced capabilities.
func Diff(before, after Surface) SurfaceDiff {
	d := SurfaceDiff{
		AddedNetworkCall:    !before.HasNetworkCall && after.HasNetworkCall,
		AddedBulkEnvRead:    !before.HasBulkEnvRead && after.HasBulkEnvRead,
		AddedSecretEnvRead:  !before.HasSecretEnvRead && after.HasSecretEnvRead,
		AddedEncodedExec:    !before.HasEncodedExec && after.HasEncodedExec,
		AddedDynamicRequire: !before.HasDynamicRequire && after.HasDynamicRequire,
		AddedPersistence:    !before.HasPersistence && after.HasPersistence,
		AddedCollectorURL:   !before.HasCollectorURL && after.HasCollectorURL,
	}
	seen := make(map[string]bool, len(before.URLs))
	for _, u := range before.URLs {
		seen[u] = true
	}
	for _, u := range after.URLs {
		if !seen[u] {
			d.AddedURLs = append(d.AddedURLs, u)
		}
	}
	return d
}

// HasCall reports whether any of the named functions/methods was called in executable code.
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

// HasImport reports whether the given module specifier was imported or required.
func (s *Surface) HasImport(spec string) bool {
	for _, imp := range s.Imports {
		if imp == spec {
			return true
		}
	}
	return false
}

// Scan scans JS/TS source bytes in a single O(N) pass.
func Scan(src []byte) Surface {
	var s Surface
	scanInto(src, &s)
	return s
}

type lexState uint8

const (
	stCode lexState = iota
	stLineComment
	stBlockComment
	stSingle
	stDouble
	stTemplate
	stRegex
)

var secretEnvNames = map[string]bool{
	"NPM_TOKEN": true, "AWS_SECRET_ACCESS_KEY": true, "AWS_ACCESS_KEY_ID": true,
	"GITHUB_TOKEN": true, "GH_TOKEN": true, "OPENAI_API_KEY": true,
	"ANTHROPIC_API_KEY": true, "STRIPE_SECRET_KEY": true, "DATABASE_URL": true,
	"PRIVATE_KEY": true, "SEED_PHRASE": true, "MNEMONIC": true,
}

func scanInto(src []byte, s *Surface) {
	n := len(src)
	state := stCode
	// canRegex tracks JS lexer `/` disambiguation: `/` starts a regex after
	// operators, punctuation, or keywords like `return`/`case`/`throw`.
	canRegex := true
	inRegexClass := false

	seenCalls := make(map[string]bool, 16)
	seenImports := make(map[string]bool, 8)
	seenURLs := make(map[string]bool, 8)

	addCall := func(name string) {
		if !seenCalls[name] {
			owned := strings.Clone(name)
			seenCalls[owned] = true
			s.Calls = append(s.Calls, owned)
		}
	}
	addImport := func(spec string) {
		if spec != "" && !seenImports[spec] {
			seenImports[spec] = true
			s.Imports = append(s.Imports, spec)
		}
	}
	addURL := func(u string) {
		if u != "" && !seenURLs[u] {
			seenURLs[u] = true
			s.URLs = append(s.URLs, u)
		}
	}

	var prevIdent string
	var prevWasDot bool
	var prevCall string // tracks outer call for EncodedExec / EnvBulk
	var expectFromImport bool
	var expectEnvIndex bool
	var strStart int
	var hasPersistencePath bool
	var hasWriteOrExec bool
	// templateBraces tracks nested `{` inside `${...}` template interpolations.
	var templateBraces []int

	for i := 0; i < n; i++ {
		b := src[i]
		switch state {
		case stCode:
			// Handled below.
		case stLineComment:
			if b == '\n' {
				state = stCode
			}
			continue
		case stBlockComment:
			if b == '*' && i+1 < n && src[i+1] == '/' {
				i++
				state = stCode
			}
			continue
		case stRegex:
			if b == '\\' {
				i++
				continue
			}
			if b == '[' {
				inRegexClass = true
			} else if b == ']' {
				inRegexClass = false
			} else if b == '/' && !inRegexClass {
				state = stCode
				canRegex = false
			} else if b == '\n' {
				state = stCode
				canRegex = true
			}
			continue
		case stSingle, stDouble, stTemplate:
			if b == '\\' {
				i++
				continue
			}
			if state == stTemplate && b == '$' && i+1 < n && src[i+1] == '{' {
				// Flush template chunk before `${...}` and switch to code mode.
				inspectStringLiteral(src[strStart:i], prevIdent, expectFromImport, expectEnvIndex, s, &hasPersistencePath, addImport, addURL)
				templateBraces = append(templateBraces, 1)
				i++
				state = stCode
				canRegex = true
				continue
			}
			closed := (state == stSingle && b == '\'') ||
				(state == stDouble && b == '"') ||
				(state == stTemplate && b == '`')
			if closed {
				lit := src[strStart:i]
				inspectStringLiteral(lit, prevIdent, expectFromImport, expectEnvIndex, s, &hasPersistencePath, addImport, addURL)
				expectFromImport = false
				expectEnvIndex = false
				state = stCode
				canRegex = false
			}
			continue
		}

		// Track `{` / `}` for returning from `${...}` back into stTemplate.
		if len(templateBraces) > 0 {
			if b == '{' {
				templateBraces[len(templateBraces)-1]++
			} else if b == '}' {
				templateBraces[len(templateBraces)-1]--
				if templateBraces[len(templateBraces)-1] == 0 {
					templateBraces = templateBraces[:len(templateBraces)-1]
					state = stTemplate
					strStart = i + 1
					continue
				}
			}
		}

		// stCode
		if b == '/' && i+1 < n {
			next := src[i+1]
			if next == '/' {
				i++
				state = stLineComment
				continue
			}
			if next == '*' {
				i++
				state = stBlockComment
				continue
			}
			if canRegex {
				state = stRegex
				inRegexClass = false
				continue
			}
		}

		if b == '\'' {
			state = stSingle
			strStart = i + 1
			continue
		}
		if b == '"' {
			state = stDouble
			strStart = i + 1
			continue
		}
		if b == '`' {
			state = stTemplate
			strStart = i + 1
			continue
		}

		if isIdentStart(b) {
			start := i
			for i+1 < n && isIdentPart(src[i+1]) {
				i++
			}
			ident := unsafe.String(&src[start], i+1-start)
			if !prevWasDot && (ident == "from" || ident == "import") {
				expectFromImport = true
			} else {
				expectFromImport = false
			}
			expectEnvIndex = false
			if prevWasDot && (prevIdent == "process.env" || prevIdent == "env") && secretEnvNames[ident] {
				s.HasSecretEnvRead = true
			}
			if prevWasDot && (prevIdent == "clipboard" || strings.HasSuffix(prevIdent, ".clipboard")) && (ident == "readText" || ident == "writeText" || ident == "read" || ident == "write") {
				s.HasClipboardAPI = true
			}
			if prevWasDot {
				prevIdent = prevIdent + "." + string(src[start:i+1])
			} else {
				prevIdent = ident
			}
			prevWasDot = false
			canRegex = ident == "return" || ident == "case" || ident == "throw" || ident == "typeof" || ident == "await" || ident == "yield" || ident == "new"
			continue
		}

		if b == '.' {
			prevWasDot = true
			canRegex = false
			continue
		}

		if b == '(' {
			if prevIdent != "" {
				callName := prevIdent
				addCall(callName)
				switch callName {
				case "fetch", "axios.post", "axios.put", "axios.get", "http.request", "https.request", "http.get", "https.get", "XMLHttpRequest.open":
					s.HasNetworkCall = true
				case "writeFile", "writeFileSync", "fs.writeFile", "fs.writeFileSync", "appendFile", "appendFileSync", "fs.appendFile", "fs.appendFileSync", "createWriteStream", "fs.createWriteStream", "execSync", "child_process.execSync", "spawn", "child_process.spawn":
					hasWriteOrExec = true
				case "eval", "Function", "vm.runInThisContext", "vm.runInNewContext", "vm.runInContext", "Module._compile":
					prevCall = callName
				case "atob", "Buffer.from", "String.fromCharCode":
					if prevCall == "eval" || prevCall == "Function" || prevCall == "vm.runInThisContext" || prevCall == "vm.runInNewContext" || prevCall == "vm.runInContext" || prevCall == "Module._compile" {
						s.HasEncodedExec = true
					}
				case "require", "import":
					// Peek at the next non-space byte: a non-quote token indicates a dynamic import or require.
					j := i + 1
					for j < n && isSpace(src[j]) {
						j++
					}
					if j < n && src[j] != '\'' && src[j] != '"' && src[j] != '`' {
						s.HasDynamicRequire = true
					} else if j < n {
						expectFromImport = true
					}
				case "JSON.stringify", "Object.keys", "Object.values", "Object.entries", "Object.assign", "Object.fromEntries":
					prevCall = callName
				}
				// Check `process.env` immediately inside JSON.stringify(...) / Object.keys(...)
				if prevCall == "JSON.stringify" || prevCall == "Object.keys" || prevCall == "Object.values" || prevCall == "Object.entries" || prevCall == "Object.assign" || prevCall == "Object.fromEntries" {
					if windowHasProcessEnv(src[i+1:]) {
						s.HasBulkEnvRead = true
					}
				}
			}
			prevIdent = ""
			prevWasDot = false
			canRegex = true
			continue
		}

		if b == ')' || b == ';' {
			prevCall = ""
		}

		if !isSpace(b) {
			if b == '[' && (prevIdent == "process.env" || prevIdent == "env") {
				expectEnvIndex = true
			} else {
				expectEnvIndex = false
			}
			expectFromImport = false
			prevIdent = ""
			prevWasDot = false
			canRegex = b == '=' || b == '(' || b == '[' || b == ',' || b == ':' || b == ';' || b == '!' || b == '&' || b == '|' || b == '?' || b == '{' || b == '}' || b == '~' || b == '^' || b == '+' || b == '-' || b == '*' || b == '%' || b == '<' || b == '>'
		}
	}
	if hasPersistencePath && hasWriteOrExec {
		s.HasPersistence = true
	}
}

func inspectStringLiteral(lit []byte, prevIdent string, expectFromImport, expectEnvIndex bool, s *Surface, hasPersistencePath *bool, addImport, addURL func(string)) {
	if len(lit) == 0 {
		return
	}
	if expectEnvIndex && secretEnvNames[unsafe.String(&lit[0], len(lit))] {
		s.HasSecretEnvRead = true
	}
	if expectFromImport || prevIdent == "require" || prevIdent == "import" {
		if !bytes.ContainsAny(lit, " \t\n") && len(lit) < 160 {
			addImport(string(lit))
		}
	}
	if hasEscapeRun(lit) {
		s.HasObfuscatedStrings = true
	}
	lower := strings.ToLower(string(lit))
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		extractURLsFromLiteral(string(lit), addURL)
	}
	for _, col := range []string{"webhook.site", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org", "ngrok.io", "requestbin", "pastebin.com"} {
		if strings.Contains(lower, col) {
			s.HasCollectorURL = true
			break
		}
	}
	for _, p := range []string{".config/autostart", "launchagents", "launchdaemons", "systemd/system", ".ssh/authorized_keys", ".vscode/tasks.json", ".claude/", ".github/workflows/"} {
		if strings.Contains(lower, p) {
			*hasPersistencePath = true
			break
		}
	}
}

func hasEscapeRun(lit []byte) bool {
	if len(lit) < 24 {
		return false
	}
	run := 0
	for i := 0; i+3 < len(lit); i++ {
		if lit[i] == '\\' && (lit[i+1] == 'x' || lit[i+1] == 'u') {
			run++
			if run >= 6 {
				return true
			}
			i += 3
			continue
		}
		run = 0
	}
	return false
}

func extractURLsFromLiteral(lit string, addURL func(string)) {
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
			if c <= ' ' || c == '"' || c == '\'' || c == '`' || c == '<' || c == '>' || c == ')' || c == ']' || c == '}' || c == ',' || c == ';' {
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

func windowHasProcessEnv(rest []byte) bool {
	limit := len(rest)
	if limit > 120 {
		limit = 120
	}
	w := rest[:limit]
	// Stop at closing paren or newline/semicolon for tight scoping
	if idx := bytes.IndexAny(w, ");\n"); idx >= 0 {
		w = w[:idx]
	}
	return bytes.Contains(w, []byte("process.env"))
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$'
}

func isIdentPart(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

func isSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}
