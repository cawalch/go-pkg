# go-pkg

Zero-dependency, single-pass Go parsers for software distribution packages (npm tarballs, PyPI wheels and sdists) and their executable JavaScript/Python lexical surfaces.

Designed to pair with `github.com/cawalch/go-yara` (alongside `github.com/cawalch/go-pe`) so YARA rules can evaluate structured package manifests, file roles, and comment/docstring-stripped call surfaces without regex-vs-prose collisions or heavy AST/CGO runtimes.

## Packages

- `github.com/cawalch/go-pkg` — `ParseNPMManifest`, `ParsePyProject`, `ReachesFile`, `ClassifyRole`, `IsGeneratedJS`, `SelfHostedURLs`, and deterministic `FactsHash`.
- `github.com/cawalch/go-pkg/js` — single-pass O(N) JS/TS lexical surface scanner (`Imports`, `Calls`, `URLs`, `HasBulkEnvRead`, `HasSecretEnvRead`, `HasDynamicRequire`, `HasEncodedExec`, `HasClipboardAPI`, `HasPersistence`, `HasCollectorURL`, `HasNetworkCall`). Ignores comments and regex literals.
- `github.com/cawalch/go-pkg/py` — single-pass O(N) Python lexical surface scanner (`Imports`, `Calls`, `URLs`, `CredFileReads`, `HasEnvRead`, `HasBulkEnvRead`, `HasNetworkCall`, `HasEncodedExec`, `HasSysModulesExec`, `HasCmdClassOverwrite`, `HasExfilEndpoint`). Ignores comments and triple-quoted docstrings, and pairs credential paths with file-read/path primitives.

## Verification

```sh
go test -bench=. -benchmem ./...
```
