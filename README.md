# go-pkg

`go-pkg` is a zero-dependency Go library for parsing software distribution packages (npm tarballs, PyPI wheels, and PyPI source distributions) and scanning JavaScript, TypeScript, and Python files for security-relevant execution surfaces.

Use `go-pkg` to expose structured package metadata and lexical code facts to static scanners (such as [`go-yara`](https://github.com/cawalch/go-yara) alongside [`go-pe`](https://github.com/cawalch/go-pe)) without executing untrusted code, shelling out to external tools, or adding CGO dependencies.

## Features

* **Zero third-party dependencies:** Uses only the Go standard library (enforced by `depguard` in [`.golangci.yml`](.golangci.yml)).
* **Single-pass O(N) scanning:** Scans source files in a single byte pass without regex backtracking or full AST heap allocations.
* **Lexical context separation:** Distinguishes executable code from comments, regular expression literals, and triple-quoted Python docstrings.
* **Cross-version capability diffing:** Compares two versions of a file surface with `Diff` to detect newly introduced network, environment, execution, or persistence capabilities.

## Installation

Install `go-pkg` in your Go module:

```sh
go get github.com/cawalch/go-pkg
```

## Packages

| Package | Purpose | Key entry points |
|---|---|---|
| `github.com/cawalch/go-pkg` | Parses npm `package.json` and PyPI `pyproject.toml` manifests, computes transitive install-time reachability closures (`ReachabilityGraph`), diffs archive versions (`DiffArchives`), and classifies file roles. | `ParseNPMManifest`, `ParsePyProject`, `ReachabilityGraph`, `DiffArchives`, `ClassifyRole`, `IsGeneratedJS` |
| `github.com/cawalch/go-pkg/js` | Scans JavaScript and TypeScript files for imports, calls, URLs, template interpolations, bulk environment reads, encoded execution, and persistence writes. | `js.Scan`, `js.Diff`, `js.Surface` |
| `github.com/cawalch/go-pkg/py` | Scans Python files (`setup.py`, `.pth`, `sitecustomize.py`, build backends) for imports, calls, f-string interpolations, credential reads, `cmdclass` overwrites, and encoded execution. | `py.Scan`, `py.Diff`, `py.Surface` |
| `github.com/cawalch/go-pkg/unpack` | Extracts and safely decodes bounded JS and Python encoded payloads (`atob`, `Buffer.from`, `String.fromCharCode`, `b64decode`, `zlib.decompress`, `codecs.decode`). | `unpack.Extract`, `unpack.Payload` |
| `github.com/cawalch/go-pkg/force` | Executes JS and Python install scripts in a bounded forced-execution micro-VM with counterfactual tainted proxies to surface environment-keyed and DevGating flows. | `force.Run`, `force.Trace`, `force.SinkEvent` |

## Usage

### Parse an npm manifest and check hook reachability

`ParseNPMManifest` extracts `preinstall`, `install`, `postinstall`, and `prepare` scripts and resolves direct `node` entry points so you can verify whether a given file runs at install time:

```go
m, err := pkg.ParseNPMManifest(manifestBytes)
if err != nil {
	return err
}

reaches, resolved := m.ReachesFile("package/scripts/setup.js")
// reaches == true when an install-time hook directly invokes the file.
// resolved == false when a hook uses an indirect shell command.
```

### Scan JavaScript and Python lexical surfaces

`js.Scan` and `py.Scan` ignore comments, regex literals, and docstrings while inspecting executable code and interpolated expressions (`${...}` in JS template literals and `{...}` in Python f-strings):

```go
jsSurf := js.Scan(jsBytes)
if jsSurf.HasCollectorURL && jsSurf.HasNetworkCall && jsSurf.HasBulkEnvRead {
	// Flag potential credential or environment exfiltration.
}

pySurf := py.Scan(pyBytes)
if pySurf.HasCmdClassOverwrite || pySurf.HasSysModulesExec {
	// Flag install-time command overwrites or dynamic module-gated execution.
}
```

### Diff capabilities and unpack obfuscated payloads

Use `DiffArchives` to detect newly added install hooks or execution capabilities across two versions of an archive, and use `ReachabilityGraph` to compute the transitive closure from install or startup hooks (including unpacked payloads from `unpack.Extract`):

```go
delta := pkg.DiffArchives(v1Manifest, v2Manifest, v1Files, v2Files)
if delta.RiskSpike {
	// Flag newly introduced install hooks, encoded execution, or exfiltration.
}

report := pkg.ReachabilityGraph(manifest, files)
if report.HasCollectorURL && report.HasNetworkCall {
	// Flag capabilities reachable from preinstall, install, postinstall, or .pth hooks.
}
```

## Why pair `go-pkg` with YARA

YARA lets you author, review, and ship detections in `.yar` files without modifying or recompiling Go code. `go-pkg` provides the pure-Go parser layer (mirroring how [`go-pe`](https://github.com/cawalch/go-pe) backs `import "pe"` in [`go-yara`](https://github.com/cawalch/go-yara)) so your rules can combine structural package and syntax predicates with YARA's pattern matching.

### Two integration models in `go-yara`

1. **Built-in `js` and `py` modules (recommended for `.yar` authoring):** `go-yara` runs `js.Scan` or `py.Scan` lazily on the scanned buffer when a rule includes `import "js"` or `import "py"`, and exposes parameterized functions (`js.calls("...")`, `js.imports("...")`, `py.imports("...")`, `py.cred_reads("...")`) alongside boolean surface flags. Adding a new detection rule requires only a `.yar` change, with no Go struct updates.
2. **Host-bound `pkg` module (for cross-file manifest facts):** Because `package.json` and `pyproject.toml` live outside individual `.js` or `.py` buffers, the host scanner parses the manifest once per archive and binds `pkg` facts via `compiler.WithModuleData`.

### Write detections in YARA, not Go

With `js`, `py`, and `pkg` exposed to `go-yara`, you can express new campaign detections purely in YARA grammar:

```yara
import "js"
import "pkg"

rule NPM_Install_Lifecycle_Downloader_Exec {
    strings:
        $download = /(fetch\s*\(|axios\.(get|post)|curl\s)/ ascii nocase
    condition:
        // Evaluates only files reached by preinstall/install/postinstall.
        (pkg.install_entry or not defined pkg.install_entry) and (
            (js.imports("child_process") and (js.calls("execSync") or js.calls("spawn")) and $download) or
            js.has_tainted_exec
        )
}

rule NPM_Environment_Secret_Exfil {
    condition:
        // Distinguishes real network calls from validation error strings,
        // and catches forced-branch or unpacked taint flows to remote hosts.
        (js.has_collector_url and js.has_network_call and
        (js.has_secret_env_read or js.has_bulk_env_read)) or
        js.has_tainted_exfil
}

rule NPM_Obfuscated_Module_Loading {
    condition:
        js.has_encoded_exec or
        (js.has_dynamic_require and js.has_obfuscated_strings)
}
```

```yara
import "py"

rule Py_DevGating_Stager {
    condition:
        // Detects sys.modules-gated, encoded, or forced-branch execution in .pth and setup.py files.
        py.has_sys_modules_exec or py.has_encoded_exec or py.has_tainted_exec
}

rule Py_Install_Credential_Theft {
    condition:
        // Ignores docstrings; requires an actual file-read primitive plus network call
        // or a forced-execution taint flow to a network sink.
        (py.cred_reads(".npmrc") and py.has_network_call) or py.has_tainted_exfil
}
```

### Host binding example (`compiler.Module`)

If your scanner binds `go-pkg` directly via `go-yara`'s `compiler.Module` API without modifying `go-yara`, expose the fields you need in `compiler.ModuleSchema` and attach them per file with `compiler.WithModuleData`:

```go
var npmModule = compiler.Module{
	Name: "pkg",
	Schema: &compiler.ModuleSchema{Fields: map[string]compiler.ModuleField{
		"install_entry":   {Kind: compiler.ModuleBoolean},
		"generated":       {Kind: compiler.ModuleBoolean},
		"js_collector":    {Kind: compiler.ModuleBoolean},
		"js_network_call": {Kind: compiler.ModuleBoolean},
		"js_secret_env":   {Kind: compiler.ModuleBoolean},
		"js_bulk_env":     {Kind: compiler.ModuleBoolean},
		"js_encoded_exec": {Kind: compiler.ModuleBoolean},
		"js_persistence":  {Kind: compiler.ModuleBoolean},
		"js_forced_exfil": {Kind: compiler.ModuleBoolean},
		"js_forced_exec":  {Kind: compiler.ModuleBoolean},
	}},
}

func scanFileOptions(manifest pkg.Manifest, memberPath string, src []byte) []compiler.ScannerOption {
	reaches, resolved := manifest.ReachesFile(memberPath)
	generated := pkg.IsGeneratedJS(src)
	surf := js.Scan(src)
	var forcedExfil, forcedExec bool
	if !generated {
		for _, dec := range unpack.Extract(src) {
			sub := js.Scan(dec.Decoded)
			surf.HasCollectorURL = surf.HasCollectorURL || sub.HasCollectorURL
			surf.HasNetworkCall = surf.HasNetworkCall || sub.HasNetworkCall
			surf.HasSecretEnvRead = surf.HasSecretEnvRead || sub.HasSecretEnvRead
			surf.HasBulkEnvRead = surf.HasBulkEnvRead || sub.HasBulkEnvRead
			surf.HasEncodedExec = surf.HasEncodedExec || sub.HasEncodedExec
		}
		tr := force.Run(force.LangJS, src)
		forcedExfil = tr.HasTaintedExfil
		forcedExec = tr.HasTaintedExec
	}

	facts := struct {
		InstallEntry  *bool `yara:"install_entry"`
		Generated     bool  `yara:"generated"`
		JSCollector   bool  `yara:"js_collector"`
		JSNetworkCall bool  `yara:"js_network_call"`
		JSSecretEnv   bool  `yara:"js_secret_env"`
		JSBulkEnv     bool  `yara:"js_bulk_env"`
		JSEncodedExec bool  `yara:"js_encoded_exec"`
		JSPersistence bool  `yara:"js_persistence"`
		JSForcedExfil bool  `yara:"js_forced_exfil"`
		JSForcedExec  bool  `yara:"js_forced_exec"`
	}{
		Generated:     generated,
		JSCollector:   surf.HasCollectorURL,
		JSNetworkCall: surf.HasNetworkCall,
		JSSecretEnv:   surf.HasSecretEnvRead,
		JSBulkEnv:     surf.HasBulkEnvRead,
		JSEncodedExec: surf.HasEncodedExec,
		JSPersistence: surf.HasPersistence,
		JSForcedExfil: forcedExfil,
		JSForcedExec:  forcedExec,
	}
	if resolved {
		facts.InstallEntry = &reaches
	}
	return []compiler.ScannerOption{compiler.WithModuleData(npmModule.Name, facts)}
}
```

### Common supply-chain use cases

| Threat or false-positive pattern | How `go-pkg` handles it |
|---|---|
| Bundled CLI mentions `npm_package_name` without any install hook | `Manifest.ReachesFile` returns `reaches=false, resolved=true`, suppressing lifecycle rules. |
| Validation error string contains `discord.com/api/webhooks` | `js.Scan` sets `HasCollectorURL=true` and `HasNetworkCall=false`, preventing exfiltration alerts. |
| Python `setup.py` docstring mentions `.npmrc` | `py.Scan` skips triple-quoted docstrings and only records `CredFileReads` paired with `open`, `Path`, `expanduser`, or `joinpath`. |
| `preinstall` hook drops a second-stage payload | `ParseNPMManifest` tracks `preinstall`, `install`, and `postinstall` equally. |
| Encrypted `DevGating` `.pth` startup hook | `py.Scan` flags `HasSysModulesExec` and `HasEncodedExec`. |
| Clean `v1.0.0` followed by poisoned `v1.0.1` | `js.Diff` and `py.Diff` surface newly added network, environment, execution, and URL capabilities. |

## Verify locally

Run the formatter check, `go vet`, race-enabled unit tests, linter, and fuzz smoke tests:

```sh
gofmt -l .
go vet ./...
go test -race -cover ./...
golangci-lint run ./...
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for dependency rules, performance constraints, and pull request checks. To report a security issue, see [SECURITY.md](SECURITY.md).
