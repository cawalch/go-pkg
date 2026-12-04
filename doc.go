// Package pkg provides zero-dependency, single-pass parsers for software
// distribution packages (npm tarballs, PyPI wheels and sdists) and their
// executable JavaScript/Python lexical surfaces.
//
// Design goals:
//   - Zero third-party dependencies (standard library only).
//   - Single-pass O(N) lexical scanning without regex backtracking or full AST
//     allocation, suitable for memory-constrained static scanners.
//   - Clean separation between executable code and comments, docstrings, and
//     regex literals.
package pkg
