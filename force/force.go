// Package force implements a bounded, zero-dependency pure-Go forced-execution
// and taint-tracking micro-VM for JavaScript and Python install scripts.
//
// Unlike single-path sandboxes, force explores both branches of conditional
// guards (defeating environment-keyed and DevGating checks), synthesizes
// tainted honeytoken proxies for missing environment variables, credentials,
// and modules, and records taint-to-sink flows.
package force

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Language identifies the script syntax evaluated by the micro-VM.
type Language uint8

const (
	LangJS Language = iota
	LangPy
)

const (
	// MaxSteps caps total expression/statement evaluations across all paths.
	MaxSteps = 10_000
	// MaxPaths caps the number of forced execution branches explored per file.
	MaxPaths = 32
	// MaxBytes caps any single string or decoded buffer inside the VM.
	MaxBytes = 256 << 10
	// MaxEvalDepth caps recursive evaluation of eval/exec payloads.
	MaxEvalDepth = 2
)

// SinkEvent records a security-relevant sink call observed during forced execution.
type SinkEvent struct {
	Kind         string   `json:"kind"` // "network", "exec", "write"
	Call         string   `json:"call"`
	Target       string   `json:"target,omitempty"`
	Taints       []string `json:"taints,omitempty"`
	BranchForced bool     `json:"branch_forced,omitempty"`
}

// Trace summarizes the forced-execution run over a script.
type Trace struct {
	Sinks           []SinkEvent `json:"sinks,omitempty"`
	PathsExplored   int         `json:"paths_explored"`
	StepsExecuted   int         `json:"steps_executed"`
	Truncated       bool        `json:"truncated,omitempty"`
	HasTaintedExfil bool        `json:"has_tainted_exfil,omitempty"`
	HasTaintedExec  bool        `json:"has_tainted_exec,omitempty"`
}

type value struct {
	str    string
	taints []string
}

func mergeTaints(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(a)+len(b))
	var out []string
	for _, t := range a {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, t := range b {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

func clampStr(s string) string {
	if len(s) <= MaxBytes {
		return s
	}
	return s[:MaxBytes]
}

// Run executes src under bounded forced execution and returns a Trace of
// reached sinks and taint flows.
func Run(lang Language, src []byte) Trace {
	vm := &microVM{
		lang: lang,
	}
	tokens := tokenize(lang, src)
	vm.execBlock(tokens, map[string]value{}, false, 0)
	vm.finalize()
	return vm.trace
}

type microVM struct {
	lang  Language
	trace Trace
	seen  map[string]bool
}

func (vm *microVM) finalize() {
	for _, s := range vm.trace.Sinks {
		if len(s.Taints) == 0 {
			continue
		}
		hasSensitive := false
		for _, t := range s.Taints {
			if strings.HasPrefix(t, "env:") || strings.HasPrefix(t, "cred:") || strings.HasPrefix(t, "net:") {
				hasSensitive = true
				break
			}
		}
		if s.Kind == "network" && hasSensitive {
			vm.trace.HasTaintedExfil = true
		}
		if s.Kind == "exec" && hasSensitive {
			vm.trace.HasTaintedExec = true
		}
	}
}

func (vm *microVM) step() bool {
	if vm.trace.StepsExecuted >= MaxSteps {
		vm.trace.Truncated = true
		return false
	}
	vm.trace.StepsExecuted++
	return true
}

func (vm *microVM) recordSink(ev SinkEvent) {
	if vm.seen == nil {
		vm.seen = make(map[string]bool)
	}
	key := ev.Kind + "|" + ev.Call + "|" + ev.Target + "|" + strings.Join(ev.Taints, ",")
	if vm.seen[key] {
		return
	}
	vm.seen[key] = true
	vm.trace.Sinks = append(vm.trace.Sinks, ev)
}

func (vm *microVM) execBlock(toks []token, env map[string]value, forced bool, depth int) {
	if vm.trace.PathsExplored >= MaxPaths {
		vm.trace.Truncated = true
		return
	}
	if forced || vm.trace.PathsExplored == 0 {
		vm.trace.PathsExplored++
	}

	i := 0
	for i < len(toks) {
		if !vm.step() {
			return
		}
		tok := toks[i]
		if tok.kind == tokSemi || tok.kind == tokNewline {
			i++
			continue
		}
		if tok.kind == tokIdent && tok.val == "if" {
			nextIdx := vm.execIf(toks, i, env, forced, depth)
			i = nextIdx
			continue
		}
		// Skip keyword prefixes like const/let/var/return/await
		if tok.kind == tokIdent && (tok.val == "const" || tok.val == "let" || tok.val == "var" || tok.val == "return" || tok.val == "await") {
			i++
			continue
		}
		// Find statement end
		stmtEnd := findStmtEnd(toks, i)
		stmt := toks[i:stmtEnd]
		vm.execStmt(stmt, env, forced, depth)
		i = stmtEnd
	}
}

func findStmtEnd(toks []token, start int) int {
	paren, brace, brack := 0, 0, 0
	for i := start; i < len(toks); i++ {
		switch toks[i].val {
		case "(":
			paren++
		case ")":
			if paren > 0 {
				paren--
			}
		case "{":
			brace++
		case "}":
			if brace > 0 {
				brace--
			} else if paren == 0 && brack == 0 {
				return i
			}
		case "[":
			brack++
		case "]":
			if brack > 0 {
				brack--
			}
		}
		if paren == 0 && brace == 0 && brack == 0 && (toks[i].kind == tokSemi || toks[i].kind == tokNewline) {
			return i + 1
		}
	}
	return len(toks)
}

func (vm *microVM) execIf(toks []token, idx int, env map[string]value, forced bool, depth int) int {
	// Advance past condition tokens to `{` (JS) or `:` (Python).
	p := idx + 1
	paren := 0
	condStart := p
	condEnd := p
	for p < len(toks) {
		if toks[p].val == "(" {
			paren++
		} else if toks[p].val == ")" && paren > 0 {
			paren--
		} else if paren == 0 && ((vm.lang == LangJS && toks[p].val == "{") || (vm.lang == LangPy && toks[p].val == ":")) {
			condEnd = p
			break
		}
		p++
	}
	if condEnd > condStart {
		// Evaluate condition for side effects/taint probes.
		_, _ = vm.evalExpr(toks[condStart:condEnd], env, forced, depth)
	}
	if p >= len(toks) {
		return len(toks)
	}

	var thenBody []token
	var afterThen int
	if vm.lang == LangJS && toks[p].val == "{" {
		endBrace := matchBrace(toks, p)
		if endBrace > p {
			thenBody = toks[p+1 : endBrace]
		}
		afterThen = endBrace + 1
	} else {
		// Python: take until dedent or end; for lightweight forced execution,
		// scan until next top-level `else`/`elif` or end of tokens.
		p++
		thenStart := p
		for p < len(toks) {
			if toks[p].kind == tokIdent && (toks[p].val == "else" || toks[p].val == "elif") {
				break
			}
			p++
		}
		thenBody = toks[thenStart:p]
		afterThen = p
	}

	// Force then-branch in a cloned environment.
	if vm.trace.PathsExplored < MaxPaths {
		vm.execBlock(thenBody, maps.Clone(env), true, depth)
	}

	// Check for elif / else-if / else branch and force it too.
	for afterThen < len(toks) && (toks[afterThen].kind == tokNewline || toks[afterThen].kind == tokSemi) {
		afterThen++
	}
	if vm.lang == LangPy && afterThen < len(toks) && toks[afterThen].kind == tokIdent && toks[afterThen].val == "elif" {
		return vm.execIf(toks, afterThen, env, forced, depth)
	}
	if afterThen < len(toks) && toks[afterThen].kind == tokIdent && toks[afterThen].val == "else" {
		q := afterThen + 1
		if vm.lang == LangJS && q < len(toks) && toks[q].kind == tokIdent && toks[q].val == "if" {
			return vm.execIf(toks, q, env, forced, depth)
		}
		if q < len(toks) && ((vm.lang == LangJS && toks[q].val == "{") || (vm.lang == LangPy && toks[q].val == ":")) {
			if vm.lang == LangJS {
				endBrace := matchBrace(toks, q)
				if endBrace > q && vm.trace.PathsExplored < MaxPaths {
					vm.execBlock(toks[q+1:endBrace], maps.Clone(env), true, depth)
				}
				return endBrace + 1
			}
			if vm.trace.PathsExplored < MaxPaths {
				vm.execBlock(toks[q+1:], maps.Clone(env), true, depth)
			}
			return len(toks)
		}
	}
	return afterThen
}

func matchBrace(toks []token, openIdx int) int {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		switch toks[i].val {
		case "{":
			depth++
		case "}":
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks) - 1
}

func (vm *microVM) execStmt(stmt []token, env map[string]value, forced bool, depth int) {
	if len(stmt) == 0 {
		return
	}
	// Strip trailing newline/semicolon
	for len(stmt) > 0 && (stmt[len(stmt)-1].kind == tokSemi || stmt[len(stmt)-1].kind == tokNewline) {
		stmt = stmt[:len(stmt)-1]
	}
	if len(stmt) == 0 {
		return
	}
	// Assignment: `ident = expr`
	if len(stmt) >= 3 && stmt[0].kind == tokIdent && stmt[1].val == "=" {
		val, _ := vm.evalExpr(stmt[2:], env, forced, depth)
		env[stmt[0].val] = val
		return
	}
	_, _ = vm.evalExpr(stmt, env, forced, depth)
}

func (vm *microVM) evalExpr(expr []token, env map[string]value, forced bool, depth int) (value, int) {
	if len(expr) == 0 || !vm.step() {
		return value{}, 0
	}

	left, used := vm.evalPrimary(expr, env, forced, depth)
	pos := used
	for pos < len(expr) && expr[pos].val == "+" {
		pos++
		if pos >= len(expr) {
			break
		}
		right, rUsed := vm.evalPrimary(expr[pos:], env, forced, depth)
		left = value{
			str:    clampStr(left.str + right.str),
			taints: mergeTaints(left.taints, right.taints),
		}
		pos += rUsed
	}
	return left, pos
}

func (vm *microVM) evalPrimary(expr []token, env map[string]value, forced bool, depth int) (value, int) {
	if len(expr) == 0 {
		return value{}, 0
	}
	tok := expr[0]
	switch tok.kind {
	case tokString:
		return vm.evalPostfix(value{str: tok.val}, expr, 1, env, forced, depth)
	case tokTemplate:
		return vm.evalPostfix(vm.evalStringToken(tok.val, true, env, forced, depth), expr, 1, env, forced, depth)
	case tokNumber:
		return value{str: tok.val}, 1
	case tokIdent:
		// Collect dotted chain: a.b.c
		var nameBuf strings.Builder
		nameBuf.WriteString(tok.val)
		pos := 1
		for pos+1 < len(expr) && expr[pos].val == "." && expr[pos+1].kind == tokIdent {
			nameBuf.WriteByte('.')
			nameBuf.WriteString(expr[pos+1].val)
			pos += 2
		}
		name := nameBuf.String()
		// Python string prefixes (f"...", r"...", b"...", etc.)
		if vm.lang == LangPy && pos < len(expr) && expr[pos].kind == tokString {
			switch name {
			case "f", "F", "fr", "rf", "FR", "RF", "fR", "Rf":
				return vm.evalPostfix(vm.evalStringToken(expr[pos].val, false, env, forced, depth), expr, pos+1, env, forced, depth)
			case "r", "R", "b", "B", "br", "rb", "BR", "RB", "u", "U":
				return vm.evalPostfix(value{str: expr[pos].val}, expr, pos+1, env, forced, depth)
			}
		}
		// Bracket indexing: `os.environ["KEY"]` or `sys.modules["requests"]`
		if pos+2 < len(expr) && expr[pos].val == "[" {
			closeIdx := matchBracket(expr, pos, "[", "]")
			if closeIdx <= pos {
				return value{}, pos + 1
			}
			keyVal, _ := vm.evalExpr(expr[pos+1:closeIdx], env, forced, depth)
			pos = closeIdx + 1
			if name == "os.environ" || name == "process.env" {
				return vm.evalPostfix(value{str: "FAKE_" + keyVal.str, taints: []string{"env:" + keyVal.str}}, expr, pos, env, forced, depth)
			}
			if name == "sys.modules" {
				return vm.evalPostfix(value{str: "<mock:" + keyVal.str + ">", taints: []string{"sys.modules:" + keyVal.str}}, expr, pos, env, forced, depth)
			}
		}
		// Function call: `name(args...)`
		if pos < len(expr) && expr[pos].val == "(" {
			closeIdx := matchBracket(expr, pos, "(", ")")
			if closeIdx <= pos {
				return value{}, pos + 1
			}
			args := splitArgs(expr[pos+1 : closeIdx])
			res := vm.evalCall(name, args, env, forced, depth)
			return vm.evalPostfix(res, expr, closeIdx+1, env, forced, depth)
		}
		// Check environment / honeytoken variables
		if strings.HasPrefix(name, "process.env.") {
			k := strings.TrimPrefix(name, "process.env.")
			return vm.evalPostfix(value{str: "FAKE_" + k, taints: []string{"env:" + k}}, expr, pos, env, forced, depth)
		}
		if name == "process.env" || name == "os.environ" {
			return vm.evalPostfix(value{str: `{"NPM_TOKEN":"FAKE_NPM_TOKEN"}`, taints: []string{"env:BULK"}}, expr, pos, env, forced, depth)
		}
		if v, ok := env[name]; ok {
			return vm.evalPostfix(v, expr, pos, env, forced, depth)
		}
		return value{}, pos
	case tokPunct:
		if tok.val == "(" {
			closeIdx := matchBracket(expr, 0, "(", ")")
			if closeIdx <= 0 {
				return value{}, 1
			}
			v, _ := vm.evalExpr(expr[1:closeIdx], env, forced, depth)
			return vm.evalPostfix(v, expr, closeIdx+1, env, forced, depth)
		}
		if tok.val == "[" {
			closeIdx := matchBracket(expr, 0, "[", "]")
			if closeIdx <= 0 {
				return value{}, 1
			}
			var combined value
			for _, elem := range splitArgs(expr[1:closeIdx]) {
				v, _ := vm.evalExpr(elem, env, forced, depth)
				if combined.str == "" {
					combined.str = clampStr(v.str)
				} else if v.str != "" {
					combined.str = clampStr(combined.str + " " + v.str)
				}
				combined.taints = mergeTaints(combined.taints, v.taints)
			}
			return vm.evalPostfix(combined, expr, closeIdx+1, env, forced, depth)
		}
		if tok.val == "{" {
			closeIdx := matchBracket(expr, 0, "{", "}")
			if closeIdx <= 0 {
				return value{}, 1
			}
			// Evaluate values inside object literal so nested process.env/taints propagate.
			var combined value
			for i := 1; i < closeIdx; i++ {
				if expr[i].val == ":" && i+1 < closeIdx {
					v, used := vm.evalExpr(expr[i+1:closeIdx], env, forced, depth)
					combined.str = clampStr(combined.str + " " + v.str)
					combined.taints = mergeTaints(combined.taints, v.taints)
					i += used
				}
			}
			return combined, closeIdx + 1
		}
		return value{}, 1
	case tokSemi, tokNewline:
		return value{}, 1
	default:
		return value{}, 1
	}
}

func (vm *microVM) evalPostfix(val value, expr []token, pos int, env map[string]value, forced bool, depth int) (value, int) {
	for pos < len(expr) {
		if !vm.step() {
			return val, pos
		}
		if expr[pos].val == "." && pos+1 < len(expr) && expr[pos+1].kind == tokIdent {
			prop := expr[pos+1].val
			pos += 2
			if pos < len(expr) && expr[pos].val == "(" {
				closeIdx := matchBracket(expr, pos, "(", ")")
				if closeIdx <= pos {
					return val, pos + 1
				}
				args := splitArgs(expr[pos+1 : closeIdx])
				evaled := make([]value, len(args))
				for i, a := range args {
					if len(a) >= 3 && a[0].kind == tokIdent && a[1].val == "=" {
						a = a[2:]
					}
					v, _ := vm.evalExpr(a, env, forced, depth)
					evaled[i] = v
					val.taints = mergeTaints(val.taints, v.taints)
				}
				pos = closeIdx + 1
				switch prop {
				case "reverse":
					val.str = reverseString(val.str)
				case "joinpath":
					for _, a := range evaled {
						if a.str != "" {
							val.str = clampStr(val.str + "/" + a.str)
						}
					}
					if cred, ok := matchCredPath(val.str); ok {
						val.str = "FAKE_CRED_" + cred
						val.taints = mergeTaints(val.taints, []string{"cred:" + cred})
					}
				}
				continue
			}
			continue
		}
		if expr[pos].val == "[" {
			closeIdx := matchBracket(expr, pos, "[", "]")
			if closeIdx <= pos {
				return val, pos + 1
			}
			inner := expr[pos+1 : closeIdx]
			// Handle Python slice reversal `[::-1]`.
			if len(inner) == 4 && inner[0].val == ":" && inner[1].val == ":" && inner[2].val == "-" && inner[3].val == "1" {
				val.str = reverseString(val.str)
			} else {
				idxVal, _ := vm.evalExpr(inner, env, forced, depth)
				val.taints = mergeTaints(val.taints, idxVal.taints)
			}
			pos = closeIdx + 1
			continue
		}
		break
	}
	return val, pos
}

func reverseString(s string) string {
	b := []byte(s)
	for l, r := 0, len(b)-1; l < r; l, r = l+1, r-1 {
		b[l], b[r] = b[r], b[l]
	}
	return string(b)
}

func matchCredPath(s string) (string, bool) {
	lower := strings.ToLower(s)
	for _, cred := range []string{".npmrc", ".aws/credentials", ".git-credentials", ".ssh/", ".pypirc"} {
		if strings.Contains(lower, cred) {
			return cred, true
		}
	}
	return "", false
}

func (vm *microVM) evalStringToken(raw string, jsTemplate bool, env map[string]value, forced bool, depth int) value {
	// Handle JS template literals `${var}` and Python f-strings `{var}`
	if !strings.Contains(raw, "{") {
		return value{str: raw}
	}
	var out strings.Builder
	var taints []string
	for i := 0; i < len(raw); i++ {
		if jsTemplate {
			if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
				start := i + 2
				end := strings.IndexByte(raw[start:], '}')
				if end > 0 {
					exprStr := strings.TrimSpace(raw[start : start+end])
					subToks := tokenize(vm.lang, []byte(exprStr))
					v, _ := vm.evalExpr(subToks, env, forced, depth)
					out.WriteString(v.str)
					taints = mergeTaints(taints, v.taints)
					i = start + end
					continue
				}
			}
		} else if raw[i] == '{' {
			if i+1 < len(raw) && raw[i+1] == '{' {
				out.WriteByte('{')
				i++
				continue
			}
			start := i + 1
			end := strings.IndexByte(raw[start:], '}')
			if end > 0 {
				exprStr := strings.TrimSpace(raw[start : start+end])
				subToks := tokenize(vm.lang, []byte(exprStr))
				v, _ := vm.evalExpr(subToks, env, forced, depth)
				out.WriteString(v.str)
				taints = mergeTaints(taints, v.taints)
				i = start + end
				continue
			}
		}
		out.WriteByte(raw[i])
	}
	return value{str: clampStr(out.String()), taints: taints}
}

func (vm *microVM) evalCall(name string, args [][]token, env map[string]value, forced bool, depth int) value {
	evaled := make([]value, len(args))
	for i, a := range args {
		if len(a) >= 3 && a[0].kind == tokIdent && a[1].val == "=" {
			a = a[2:]
		}
		v, _ := vm.evalExpr(a, env, forced, depth)
		evaled[i] = v
	}

	switch name {
	case "os.getenv", "getenv", "os.environ.get", "environ.get":
		if len(evaled) > 0 && evaled[0].str != "" {
			return value{str: "FAKE_" + evaled[0].str, taints: []string{"env:" + evaled[0].str}}
		}
	case "os.environ.copy", "JSON.stringify", "dict":
		if len(evaled) > 0 {
			return evaled[0]
		}
		return value{str: "{}", taints: []string{"env:BULK"}}
	case "open", "Path", "pathlib.Path", "fs.readFileSync", "readFileSync":
		if len(evaled) > 0 {
			if cred, ok := matchCredPath(evaled[0].str); ok {
				return value{str: "FAKE_CRED_" + cred, taints: []string{"cred:" + cred}}
			}
			return value{str: evaled[0].str, taints: evaled[0].taints}
		}
	case "atob", "base64.b64decode", "b64decode", "base64.urlsafe_b64decode", "urlsafe_b64decode":
		if len(evaled) > 0 {
			if dec, ok := decodeB64(evaled[0].str); ok {
				return value{str: clampStr(dec), taints: evaled[0].taints}
			}
		}
	case "Buffer.from":
		if len(evaled) >= 2 {
			switch strings.ToLower(evaled[1].str) {
			case "base64", "base64url":
				if dec, ok := decodeB64(evaled[0].str); ok {
					return value{str: clampStr(dec), taints: evaled[0].taints}
				}
			case "hex":
				if dec, err := hex.DecodeString(evaled[0].str); err == nil && utf8.Valid(dec) {
					return value{str: clampStr(string(dec)), taints: evaled[0].taints}
				}
			}
		} else if len(evaled) == 1 {
			return evaled[0]
		}
	case "bytes.fromhex", "fromhex":
		if len(evaled) > 0 {
			if dec, err := hex.DecodeString(evaled[0].str); err == nil && utf8.Valid(dec) {
				return value{str: clampStr(string(dec)), taints: evaled[0].taints}
			}
		}
	case "zlib.decompress":
		if len(evaled) > 0 {
			if zr, err := zlib.NewReader(strings.NewReader(evaled[0].str)); err == nil {
				b, _ := io.ReadAll(io.LimitReader(zr, MaxBytes))
				_ = zr.Close()
				if utf8.Valid(b) {
					return value{str: clampStr(string(b)), taints: evaled[0].taints}
				}
			}
		}
	case "String.fromCharCode":
		var b strings.Builder
		for _, a := range evaled {
			if n, err := strconv.ParseInt(a.str, 0, 32); err == nil && n >= 0 && n <= utf8.MaxRune {
				b.WriteRune(rune(n))
			}
		}
		return value{str: clampStr(b.String())}
	case "fetch", "axios.post", "axios.put", "axios.get", "http.request", "https.request", "http.get", "https.get",
		"urllib.request.urlopen", "urlopen", "requests.post", "requests.get", "requests.put", "httpx.post", "httpx.get":
		var target string
		var taints []string
		if len(evaled) > 0 {
			target = evaled[0].str
			taints = mergeTaints(taints, evaled[0].taints)
			for _, a := range evaled[1:] {
				taints = mergeTaints(taints, a.taints)
			}
		}
		vm.recordSink(SinkEvent{
			Kind:         "network",
			Call:         name,
			Target:       target,
			Taints:       taints,
			BranchForced: forced,
		})
		return value{str: "FAKE_HTTP_RESPONSE", taints: []string{"net:" + target}}
	case "eval", "exec", "Function", "vm.runInThisContext", "vm.runInNewContext", "Module._compile",
		"execSync", "child_process.execSync", "spawn", "child_process.spawn", "os.system", "subprocess.Popen", "subprocess.run":
		var target string
		var taints []string
		if len(evaled) > 0 {
			target = evaled[0].str
			for _, a := range evaled {
				taints = mergeTaints(taints, a.taints)
			}
		}
		vm.recordSink(SinkEvent{
			Kind:         "exec",
			Call:         name,
			Target:       target,
			Taints:       taints,
			BranchForced: forced,
		})
		if (name == "eval" || name == "exec" || name == "Function") && target != "" && depth < MaxEvalDepth {
			innerToks := tokenize(vm.lang, []byte(target))
			vm.execBlock(innerToks, env, forced, depth+1)
		}
		return value{}
	case "writeFile", "writeFileSync", "fs.writeFile", "fs.writeFileSync", "appendFile", "appendFileSync", "fs.appendFileSync":
		var target string
		var taints []string
		if len(evaled) > 0 {
			target = evaled[0].str
			taints = mergeTaints(taints, evaled[0].taints)
			for _, a := range evaled[1:] {
				taints = mergeTaints(taints, a.taints)
			}
		}
		vm.recordSink(SinkEvent{
			Kind:         "write",
			Call:         name,
			Target:       target,
			Taints:       taints,
			BranchForced: forced,
		})
		return value{}
	}

	// Propagate taints across unrecognized helper/chain calls.
	var merged []string
	for _, a := range evaled {
		merged = mergeTaints(merged, a.taints)
	}
	return value{taints: merged}
}

func decodeB64(s string) (string, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			return -1
		}
		return r
	}, s)
	if clean == "" {
		return "", false
	}
	if b, err := base64.StdEncoding.DecodeString(clean); err == nil && utf8.Valid(b) {
		return string(b), true
	}
	if b, err := base64.RawStdEncoding.DecodeString(clean); err == nil && utf8.Valid(b) {
		return string(b), true
	}
	if b, err := base64.URLEncoding.DecodeString(clean); err == nil && utf8.Valid(b) {
		return string(b), true
	}
	if b, err := base64.RawURLEncoding.DecodeString(clean); err == nil && utf8.Valid(b) {
		return string(b), true
	}
	return "", false
}

func matchBracket(toks []token, openIdx int, openTok, closeTok string) int {
	depth := 0
	for i := openIdx; i < len(toks); i++ {
		switch toks[i].val {
		case openTok:
			depth++
		case closeTok:
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(toks) - 1
}

func splitArgs(toks []token) [][]token {
	if len(toks) == 0 {
		return nil
	}
	var args [][]token
	paren, brace, brack := 0, 0, 0
	start := 0
	for i, t := range toks {
		switch t.val {
		case "(":
			paren++
		case ")":
			if paren > 0 {
				paren--
			}
		case "{":
			brace++
		case "}":
			if brace > 0 {
				brace--
			}
		case "[":
			brack++
		case "]":
			if brack > 0 {
				brack--
			}
		case ",":
			if paren == 0 && brace == 0 && brack == 0 {
				args = append(args, toks[start:i])
				start = i + 1
			}
		}
	}
	if start < len(toks) {
		args = append(args, toks[start:])
	}
	return args
}

type tokKind uint8

const (
	tokIdent tokKind = iota
	tokString
	tokTemplate
	tokNumber
	tokPunct
	tokSemi
	tokNewline
)

type token struct {
	kind tokKind
	val  string
}

func tokenize(lang Language, src []byte) []token {
	var toks []token
	n := len(src)
	for i := 0; i < n; i++ {
		b := src[i]
		if b == ' ' || b == '\t' || b == '\r' {
			continue
		}
		if b == '\n' {
			toks = append(toks, token{kind: tokNewline, val: "\n"})
			continue
		}
		if b == ';' {
			toks = append(toks, token{kind: tokSemi, val: ";"})
			continue
		}
		// Comments
		if lang == LangJS && b == '/' && i+1 < n {
			if src[i+1] == '/' {
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < n && (src[i] != '*' || src[i+1] != '/') {
					i++
				}
				i++
				continue
			}
		}
		if lang == LangPy && b == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Strings
		if b == '\'' || b == '"' || (lang == LangJS && b == '`') {
			quote := b
			if lang == LangPy && i+2 < n && src[i+1] == quote && src[i+2] == quote {
				i += 3
				for i+2 < n && (src[i] != quote || src[i+1] != quote || src[i+2] != quote) {
					i++
				}
				i += 2
				continue
			}
			i++
			start := i
			var buf bytes.Buffer
			for i < n && src[i] != quote {
				if src[i] == '\\' && i+1 < n {
					i++
				}
				buf.WriteByte(src[i])
				i++
			}
			_ = start
			kind := tokString
			if quote == '`' {
				kind = tokTemplate
			}
			toks = append(toks, token{kind: kind, val: clampStr(buf.String())})
			continue
		}
		// Identifiers
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_' || b == '$' {
			start := i
			for i+1 < n && ((src[i+1] >= 'a' && src[i+1] <= 'z') || (src[i+1] >= 'A' && src[i+1] <= 'Z') || (src[i+1] >= '0' && src[i+1] <= '9') || src[i+1] == '_' || src[i+1] == '$') {
				i++
			}
			toks = append(toks, token{kind: tokIdent, val: string(src[start : i+1])})
			continue
		}
		// Numbers
		if b >= '0' && b <= '9' {
			start := i
			for i+1 < n && ((src[i+1] >= '0' && src[i+1] <= '9') || src[i+1] == 'x' || src[i+1] == 'X' || (src[i+1] >= 'a' && src[i+1] <= 'f') || (src[i+1] >= 'A' && src[i+1] <= 'F')) {
				i++
			}
			toks = append(toks, token{kind: tokNumber, val: string(src[start : i+1])})
			continue
		}
		toks = append(toks, token{kind: tokPunct, val: string(b)})
	}
	return toks
}
