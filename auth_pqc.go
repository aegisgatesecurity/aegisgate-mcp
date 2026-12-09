// SPDX-License-Identifier: Apache-2.0
// PQC Phase 5 — MCP request-auth ML-DSA dual-verify + dual-sign
// (design doc .workingdirectory/pqc-signature-rotation-design.md,
// §3 surface 3: "MCP request auth — hardest externally because the
// customer's MCP client holds the signing key. Ship verify-both in
// the platform and MCP server first; publish new SDK signing with
// ML-DSA-65; keep ECDSA accepted until 2027-06-30").
//
// Follows the PROVEN platform shape (pkg/evidence/pqc.go ea6942fc,
// pkg/license/pqc.go f55cabc): verify-first, fail-closed envelope
// verification, issuance-date-keyed classical sunset, and a
// dual-sign transition format. The envelope library itself is
// vendored at internal/pqcsign (this repo's established mechanism
// for code that cannot cross the module boundary).
//
// Wire format (JSONRPCRequest, AegisGate extensions):
//
//   - keyId + signature (legacy, v1): ECDSA P-256 ASN.1 DER over the
//     canonical request bytes, hex-encoded. Emitted by every SDK
//     released before Phase 5. KEPT VERIFYING through the dual-verify
//     window (SDKs in the field; MCP classical sunset 2027-06-30,
//     aligned with the G2 date) and rejected at the wall-clock
//     cutoff. The legacy field carries no issuance timestamp, so
//     its cutoff is verification-date-keyed (honest deviation from
//     the issuance-date-keyed G2 rule — impossible for this format;
//     the envelope path below does not have this limitation).
//
//   - pqcEnvelope (new, v2): a pqcsign versioned dual-signature
//     envelope over the SAME canonical request bytes, carrying the
//     ECDSA-P256 leg (for transition verifiers) and the ML-DSA-65
//     leg (post-quantum). Downlevel servers without the field
//     ignore it and verify the legacy leg — field SDKs never break.
//
// Verification is strict: when a pqcEnvelope is present, the
// envelope must verify against the anchored verifier keyset (every
// leg, fail-closed on unknown keys/alg mismatches — inherited from
// pqcsign.Verify) AND the legacy ECDSA leg must be present and
// verify. Stripping the envelope yields a valid legacy request —
// the same accepted limitation as the license surface (not a trust
// downgrade: the stripped request is still the genuinely-signed
// payload; the ML-DSA leg exists to keep request auth
// forgeable-resistant AFTER CRQC).

package mcpsecurity

import (
	"crypto/ecdsa"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/pqcsign"
)

// classicalCutoffISO is the MCP request-auth classical sunset,
// aligned with the platform G2 date (pkg/license and pkg/evidence
// classicalIssuanceCutoffISO, and the design doc §3 note 3 declared
// date 2027-06-30). It governs both paths:
//
//   - legacy keyId/signature requests: accepted only while the
//     wall clock is at or before the cutoff (the legacy format has
//     no issuance date to key on — see file header);
//   - classical-only pqcEnvelopes: accepted only when ISSUED at or
//     before the cutoff (issuance-date-keyed, per G2).
const classicalCutoffISO = "2027-06-30T23:59:59Z"

// ClassicalCutoff returns the MCP request-auth classical sunset
// (the switchover-anchored G2 date).
func ClassicalCutoff() time.Time {
	t, err := time.Parse(time.RFC3339, classicalCutoffISO)
	if err != nil {
		// A malformed compile-time constant is a programming error;
		// the zero value is fail-closed (accepts no classical-only
		// auth), so returning it here is safe.
		return time.Time{}
	}
	return t
}

// DefaultSunsetPolicy returns the envelope-side sunset policy
// (issuance-date-keyed classical acceptance until ClassicalCutoff).
func DefaultSunsetPolicy() *pqcsign.SunsetPolicy {
	return &pqcsign.SunsetPolicy{ClassicalCutoff: ClassicalCutoff()}
}

// SetKeySet anchors the verifier-side PQC keyset (envelope keys:
// ECDSA-P256 leg + ML-DSA-65 leg entries). This extends the
// existing key flow — the legacy trustedKeys map (AddTrustedKey)
// keeps serving the keyId/signature field; the keyset serves the
// pqcEnvelope path. There is no new key store: both live in
// SignatureVerifier, in memory, exactly as before.
//
// Fail-closed: once any envelope-bearing request is expected, a nil
// keyset is a configuration error (VerifyRequest rejects envelope
// requests when no keyset is configured).
func (v *SignatureVerifier) SetKeySet(ks *pqcsign.KeySet) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.keyset = ks
}

// SetSunsetPolicy overrides the envelope sunset policy. The default
// is DefaultSunsetPolicy; the zero-value policy accepts no
// classical-only envelopes (fail-closed).
func (v *SignatureVerifier) SetSunsetPolicy(pol *pqcsign.SunsetPolicy) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.sunset = pol
}

// SetClock injects the wall clock used for the legacy-path cutoff
// and expiry checks (tests pin it; production uses time.Now).
func (v *SignatureVerifier) SetClock(now func() time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if now == nil {
		now = time.Now
	}
	v.now = now
}

// verifyEnvelope verifies the pqcEnvelope on req against the
// anchored keyset and sunset policy. Fail-closed on every leg.
//
// Legacy-leg binding (strict dual during the window): a request
// whose envelope verified CLASSICALLY-ONLY (no ML-DSA leg) must
// also carry a valid legacy ECDSA field leg — a stripped-down
// classical envelope without it is rejected (missing-leg negative).
// A PQ-verified envelope is accepted on its own (the post-sunset
// shape) but if the legacy leg IS present it must also verify —
// both signatures bind the same canonical bytes, so a mismatch is
// tampering.
func (v *SignatureVerifier) verifyEnvelope(req *JSONRPCRequest, connAddr net.Addr) error {
	v.mu.RLock()
	ks := v.keyset
	pol := v.sunset
	nowFn := v.now
	v.mu.RUnlock()

	if ks == nil {
		return fmt.Errorf("pqcEnvelope present but no verifier keyset is configured (fail-closed)")
	}
	if pol == nil {
		// Default: the G2 dual-verify window policy (classical-only
		// envelopes accepted only when issued at or before the
		// 2027-06-30 cutoff). Operators tighten by setting an
		// explicit zero-value SunsetPolicy (accepts nothing
		// classical) once telemetry shows near-zero classical use.
		pol = DefaultSunsetPolicy()
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	env, err := pqcsign.UnmarshalJSONEnvelope(req.PQCEnvelope)
	if err != nil {
		return fmt.Errorf("pqc envelope invalid: %w", err)
	}

	payload, err := canonicalRequestForSigning(req)
	if err != nil {
		return fmt.Errorf("canonicalize request for PQC envelope: %w", err)
	}

	res, err := pqcsign.Verify(env, payload, ks, pol, nowFn())
	if err != nil {
		return fmt.Errorf("pqc envelope verification failed: %w", err)
	}

	// Legacy-leg binding.
	if len(req.KeyID) > 0 || len(req.Signature) > 0 {
		// Dual-signed transition format: both legs must verify.
		if req.KeyID == "" || req.Signature == "" {
			return fmt.Errorf("incomplete legacy leg: keyId and signature must both be present")
		}
		if err := v.verifyLegacyECDSA(req, connAddr); err != nil {
			return fmt.Errorf("pqc envelope verified but legacy leg failed: %w", err)
		}
	} else if !res.PQVerified {
		// Classical-only envelope with no legacy field: not a
		// format any signer produces — a stripped/missing-leg
		// artifact. Fail closed.
		return fmt.Errorf("classical-only pqc envelope without legacy leg — rejected (missing-leg)")
	}

	slog.Info("pqc envelope verified",
		"keyIds", fmt.Sprintf("%v", res.ValidKeyIDs),
		"pqVerified", res.PQVerified,
		"classicalVerified", res.ClassicalVerified,
		"method", req.Method)
	return nil
}

// SignRequestDual signs a JSONRPCRequest with BOTH the legacy
// ECDSA P-256 field format (keyId + signature, so every deployed
// server keeps verifying — the "new-verify-dual / old-verify-old"
// leg of the four-leg CI matrix) and the PQC dual-signature
// envelope (ECDSA-P256 leg + ML-DSA-65 leg over the same canonical
// bytes, so Phase-5 servers verify fail-closed on both legs).
//
// This is the SDK-side signing helper for the migration: new SDKs
// emit dual-signed requests; downlevel servers ignore pqcEnvelope
// and verify the legacy leg; Phase-5 servers require both.
//
// legacyKeyID/privKey feed the legacy field (must match a trusted
// key added with AddTrustedKey). envKeys are the pqcsign signing
// keys placed in the envelope — typically the same ECDSA key
// (registered as a pqcsign ECDSA-P256 SignKey) plus an ML-DSA-65
// key generated via pqcsign.GenerateSignKey or reconstructed from
// a recorded ceremony seed with pqcsign.NewSeededSignKey (public
// halves must be anchored in the verifier keyset via SetKeySet).
func SignRequestDual(req *JSONRPCRequest, legacyKeyID string, privKey *ecdsa.PrivateKey, envKeys ...pqcsign.SignKey) error {
	if len(req.PQCEnvelope) != 0 {
		return fmt.Errorf("request already carries a pqcEnvelope")
	}
	// Leg 1: the legacy field format, byte-for-byte what SignRequest
	// produces and what every deployed server verifies.
	if err := SignRequest(req, legacyKeyID, privKey); err != nil {
		return fmt.Errorf("dual-sign legacy leg: %w", err)
	}
	if len(envKeys) == 0 {
		return fmt.Errorf("dual-sign requires at least one envelope signing key")
	}

	// Leg 2: the envelope over the SAME canonical bytes the legacy
	// leg covers (canonicalRequestForSigning zeroes keyId,
	// signature AND pqcEnvelope, so both legs bind one payload).
	payload, err := canonicalRequestForSigning(req)
	if err != nil {
		return fmt.Errorf("dual-sign canonicalize: %w", err)
	}
	now := time.Now().UTC()
	env, err := pqcsign.Sign(payload, now, nil, envKeys...)
	if err != nil {
		return fmt.Errorf("dual-sign envelope: %w", err)
	}
	wire, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		return fmt.Errorf("dual-sign marshal envelope: %w", err)
	}
	req.PQCEnvelope = wire
	return nil
}

// EnvelopeSignKeyFromECDSA wraps an existing ECDSA P-256 private
// key as a pqcsign envelope signing key, deriving a stable keyId
// from the public key material (pqcsign.SuggestKeyID). This lets an
// operator reuse the SAME key pair for both legs of a dual-signed
// request — extending the existing key flow, not adding a new one.
func EnvelopeSignKeyFromECDSA(keyID string, privKey *ecdsa.PrivateKey) (pqcsign.SignKey, error) {
	if privKey == nil {
		return pqcsign.SignKey{}, fmt.Errorf("nil ECDSA private key")
	}
	return pqcsign.NewSignKey(pqcsign.AlgECDSAP256, keyID, privKey)
}

// SuggestPQCKeyID derives the pqcsign envelope keyId for a public
// key (see pqcsign.SuggestKeyID).
func SuggestPQCKeyID(alg pqcsign.Algorithm, pub []byte) string {
	return pqcsign.SuggestKeyID(alg, pub)
}

// EnvelopeCanonicalBytes exposes the canonical signed-bytes form of
// a request (used by SDK-side docs/tests to reproduce exactly what
// is covered by the envelope and the legacy leg).
func EnvelopeCanonicalBytes(req *JSONRPCRequest) ([]byte, error) {
	return canonicalRequestForSigning(req)
}

// UnmarshalRequestEnvelope parses the pqcEnvelope of a request
// (SDK-side verification helper: a client that wants to verify a
// peer's envelope before forwarding can use it together with
// pqcsign.Verify — the SDK-side verification path test exercises it).
func UnmarshalRequestEnvelope(req *JSONRPCRequest) (*pqcsign.Envelope, error) {
	if len(req.PQCEnvelope) == 0 {
		return nil, fmt.Errorf("request carries no pqcEnvelope")
	}
	return pqcsign.UnmarshalJSONEnvelope(req.PQCEnvelope)
}

// MarshalRequestEnvelope is json.Marshal on the envelope kept for
// API symmetry with the platform surface helpers.
func MarshalRequestEnvelope(e *pqcsign.Envelope) ([]byte, error) {
	return pqcsign.MarshalJSONEnvelope(e)
}
