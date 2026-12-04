# Contributing to go-pkg

Follow these guidelines when you contribute changes to `go-pkg`:

* **Keep dependencies at zero:** `go.mod` must use only the Go standard library. The `depguard` rule in [`.golangci.yml`](.golangci.yml) enforces this constraint.
* **Keep work bounded:** Parsers and scanners must run in O(N) time with bounded memory on untrusted inputs.
* **Verify before submitting:** Run the following checks and confirm they pass with zero warnings:

```sh
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run ./...
```
