<!-- SPDX-License-Identifier: Apache-2.0 -->
# ML Detection Withdrawn (2026-11-23)

**All neural ML detection in aegisgate-mcp is WITHDRAWN and hard-disabled.**

The CharCNN-BiLSTM model (sha256 `948b6500…`) previously shipped in `models/` was trained on a corpus whose attack-side labels failed audit (~71% flip rate). All detection-rate claims derived from it are void. The model file has been removed from the repository.

**Excision (2026-12-07):** the entire ML code path has now been removed as
well — `internal/ml/`, the vendored ONNX Runtime shared libraries (`lib/`),
and the `internal/onnxruntime_go/` cgo bindings are deleted. The
`--ml*` flags and `MCP_ML_*` variables no longer exist. A future retrained
model would reintroduce this code fresh, under new review. The one live
default-on component that lived in `internal/ml/` — the pure-Go regex
EvasionDetector (L2.5) — was relocated to `internal/evasion/detector.go`
and remains active.

**Unaffected:** deterministic MCP tool-call screening, policy checks, and all non-neural functionality.

**Reinstatement:** only after corpus re-audit, scoped rebuild, retrain, and re-baselined metrics. See the platform `docs/ML-WITHDRAWN.md` and internal report `corpus-certification-2026-11-23`.
