# Contributing

## Design Rules

- **Zero third-party dependencies:** `go.mod` must remain standard-library only (enforced by `depguard` in `.golangci.yml`).
- **Bounded work:** parsers and scanners must run in O(N) time with bounded memory on untrusted inputs.
- **Verification:** run `gofmt -l .`, `go vet ./...`, `go test -race ./...`, and `golangci-lint run ./...` before submitting.
