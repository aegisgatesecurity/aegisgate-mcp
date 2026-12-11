module github.com/aegisgatesecurity/aegisgate-mcp

go 1.27.5

// Zero external module dependencies (no `require` directives).
// All third-party code is vendored into internal/ — see NOTICE for details.
// Runs air-gapped without network connectivity.
// Pure Go (CGO_ENABLED=0): deterministic detection only — neural ML
// detection withdrawn 2026-11-23; vendored ONNX Runtime and cgo
// bindings removed 2026-12-07 (see docs/ML-WITHDRAWN.md).
