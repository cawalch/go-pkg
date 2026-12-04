# Changelog

All notable changes to `go-pkg` are documented in this file.

## Unreleased

### Added

* `pkg`: `ParseNPMManifest` (`preinstall`, `install`, `postinstall`, `prepare`), `ParsePyProject`, `Manifest.ReachesFile`, `ReachabilityGraph`, `DiffArchives`, `ClassifyRole`, `IsGeneratedJS`, `SelfHostedURLs`, and `FactsHash`.
* `js`: Single-pass O(N) JavaScript and TypeScript lexical surface scanner (`Scan`, `Diff`, template literal `${...}` interpolation, and obfuscated escape detection).
* `py`: Single-pass O(N) Python lexical surface scanner (`Scan`, `Diff`, f-string `{...}` interpolation, docstring-safe credential read pairing, `cmdclass` overwrites, and `sys.modules` + `exec` detection).
* `unpack`: Bounded pure-Go decoder (`Extract`) supporting `atob`, `Buffer.from`, `String.fromCharCode`, `base64.b64decode`, `urlsafe_b64decode`, `bytes.fromhex`, `zlib.decompress`, `codecs.decode`, and reversed base64.
* `force`: Bounded pure-Go forced-execution and taint-tracking micro-VM (`Run`) that explores both branches of conditional guards and synthesizes tainted honeytoken proxies.
* `cmd/gopkg-scan`: Zero-dependency CLI for in-memory archive inspection (`-json`, `-diff`).
* `docs/sota-detonation.md`: Hybrid detonation architecture and staged lab protocol.
