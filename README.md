# go-pkg

`go-pkg` is a zero-dependency Go library for parsing software distribution packages (npm tarballs, PyPI wheels, and PyPI source distributions) and scanning JavaScript, TypeScript, and Python files for security-relevant execution surfaces.

Use `go-pkg` to expose structured package metadata and lexical code facts to static scanners—such as [`go-yara`](https://github.com/cawalch/go-yara) alongside [`go-pe`](https://github.com/cawalch/go-pe)—without executing untrusted code, shelling out to external tools, or pulling in CGO dependencies.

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
| `github.com/cawalch/go-pkg` | Parses npm `package.json` and PyPI `pyproject.toml` manifests, resolves install-hook targets, classifies archive roles, and hashes security-relevant metadata. | `ParseNPMManifest`, `ParsePyProject`, `Manifest.ReachesFile`, `ClassifyRole`, `IsGeneratedJS`, `SelfHostedURLs` |
| `github.com/cawalch/go-pkg/js` | Scans JavaScript and TypeScript files for imports, calls, URLs, template interpolations, bulk environment reads, encoded execution, and persistence writes. | `js.Scan`, `js.Diff`, `js.Surface` |
| `github.com/cawalch/go-pkg/py` | Scans Python files (`setup.py`, `.pth`, `sitecustomize.py`, build backends) for imports, calls, f-string interpolations, credential reads, `cmdclass` overwrites, and encoded execution. | `py.Scan`, `py.Diff`, `py.Surface` |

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

### Diff capabilities across package versions

Use `Diff` to identify capability spikes between a baseline release and a newer release:

```go
delta := js.Diff(js.Scan(v1Bytes), js.Scan(v2Bytes))
if delta.AddedNetworkCall && delta.AddedEncodedExec {
	// Flag newly introduced remote or encoded execution behavior.
}
```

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
