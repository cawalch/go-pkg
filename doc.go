// Package pkg provides zero-dependency, single-pass parsers for software
// distribution packages (npm tarballs, PyPI wheels, and PyPI source
// distributions) and their JavaScript, TypeScript, and Python execution
// surfaces.
//
// Design guarantees:
//   - Zero third-party dependencies (Go standard library only).
//   - Single-pass O(N) lexical scanning without regex backtracking or full AST
//     allocations, suitable for memory-constrained static scanners.
//   - Clean separation between executable code and comments, docstrings, and
//     regular expression literals.
package pkg
