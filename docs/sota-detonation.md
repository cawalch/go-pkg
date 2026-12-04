# Hybrid SOTA Detonation Pipeline (Lab Protocol)

This document describes the developer-friendly hybrid detonation architecture that pairs `go-pkg` (in-process static analysis and bounded unpacking) with an isolated Firecracker microVM detonator and `go-pcap` / `go-pe` / `go-yara` for ambiguous packages.

## Architecture

1. **Stage 1: In-process triage (`go-pkg` + `go-yara`):**
   * Run `ParseNPMManifest` / `ParsePyProject`, `ReachabilityGraph`, `unpack.Extract`, and `DiffArchives` in memory.
   * Reject clear false positives (docstrings, validation strings, bundled CLIs without install hooks) and immediately queue high-confidence static hits.
   * Escalate only the remaining ambiguous packages (for example, legitimate-looking install downloaders or heavily obfuscated stagers) to Stage 2.

2. **Stage 2: Snapshot microVM detonation (Firecracker):**
   * Restore a pre-warmed Linux microVM memory snapshot (< 50 ms) with realistic developer bait:
     * Honeytoken files (`~/.npmrc`, `~/.aws/credentials`, `~/.git-credentials`).
     * Pre-loaded Python packages (`requests`, `numpy`, `boto3`) so environment-keyed payloads such as DevGating unlock.
   * Run `npm install --ignore-scripts=false` or `pip install --no-deps` under a 5-second timeout with no outbound internet access (sinkholed DNS/HTTP responder).

3. **Stage 3: Unified artifact scoring (`go-pcap` + `go-pe` + `go-yara`):**
   * Capture all egress traffic from the microVM tap interface with [`go-pcap`](https://github.com/cawalch/go-pcap) (DNS queries, TLS SNI, JA4+, HTTP POST bodies).
   * Inspect any dropped native binaries with [`go-pe`](https://github.com/cawalch/go-pe) and `debug/elf`.
   * Score both static (`go-pkg`) and dynamic (`go-pcap`) facts in [`go-yara`](https://github.com/cawalch/go-yara).

## Local DX workflow

Inspect any tarball, wheel, or version delta locally without running untrusted code:

```sh
go run ./cmd/gopkg-scan -json path/to/package-1.0.0.tgz
go run ./cmd/gopkg-scan -diff path/to/v1.tgz path/to/v2.tgz
```

## Staged lab trials

Run three controlled trials before enabling microVM detonation in production:

1. **Trial 1 (Environment-keyed stagers):** Verify that pre-installed `requests` and honeytoken `~/.npmrc` unlock DevGating-style payloads and trigger honeytoken egress alerts.
2. **Trial 2 (Egress capture):** Replay `clampony` and `Shai-Hulud` reconstructions and confirm `go-pcap` captures the Pastebin/webhook DNS and HTTP POST evidence.
3. **Trial 3 (Benign installer benchmark):** Run `esbuild`, `sharp`, and `cypress` through the snapshot microVM and verify p95 detonation latency (< 2 s) and zero false-positive credential exfiltration alerts.
