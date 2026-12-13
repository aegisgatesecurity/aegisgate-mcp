// SPDX-License-Identifier: Apache-2.0
// PQC Phase 5 tests — MCP request-auth ML-DSA dual-verify + signing
// (design doc §3 surface 3; four-leg CI matrix plus migration
// semantics). Legs covered:
//
//   1. old-verify-old      — classical-only (legacy field) requests
//      keep verifying through the dual-verify window (SDKs in the
//      field) and are rejected at the 2027-06-30 wall-clock cutoff;
//   2. new-verify-new      — dual-signed requests verify (envelope
//      + legacy leg, both fail-closed);
//   3. new-verify-dual     — the legacy leg of a dual-signed request
//      verifies on a DOWNLEVEL (pre-Phase-5) verifier that ignores
//      the pqcEnvelope field;
//   4. reject classical-only-new — classical-only ENVELOPES issued
//      after the G2 cutoff are rejected (issuance-date-keyed).

package mcpsecurity

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/aegisgatesecurity/aegisgate-mcp/internal/pqcsign"
)

// newPQCTestRig builds a verifier wired with one legacy ECDSA
// trusted key and a PQC keyset anchoring the SAME ECDSA key plus a
// fresh ML-DSA-65 key, returning everything needed to sign requests.
func newPQCTestRig(t *testing.T) (
	v *SignatureVerifier,
	legacyKeyID string,
	legacyKey *ecdsa.PrivateKey,
	envECDSAKey pqcsign.SignKey,
	mldsaKey pqcsign.SignKey,
) {
	t.Helper()

	legacyKey = generateTestKey(t)
	legacyKeyID = "sdk-legacy-key"

	v = NewSignatureVerifier()
	v.AddTrustedKey(legacyKeyID, publicKeyToSEC1(&legacyKey.PublicKey))

	// Same key pair reused for the envelope ECDSA leg (extends the
	// existing key flow; no new key store/ceremony).
	envECDSAKey, err := EnvelopeSignKeyFromECDSA("sdk-ecdsa-leg", legacyKey)
	if err != nil {
		t.Fatalf("envelope ECDSA sign key: %v", err)
	}
	mldsaKey, err = pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "sdk-mldsa-65")
	if err != nil {
		t.Fatalf("generate ML-DSA-65: %v", err)
	}

	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(envECDSAKey); err != nil {
		t.Fatalf("keyset add ECDSA leg: %v", err)
	}
	if err := ks.AddSignKey(mldsaKey); err != nil {
		t.Fatalf("keyset add ML-DSA leg: %v", err)
	}
	v.SetKeySet(ks)
	return v, legacyKeyID, legacyKey, envECDSAKey, mldsaKey
}

// pinClock freezes the verifier clock at t0.
func pinClock(t *testing.T, v *SignatureVerifier) {
	t.Helper()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	v.SetClock(func() time.Time { return t0 })
}

// newSignedRequest returns a request with a fresh unique params
// payload so every signature is over distinct bytes.
func newSignedRequest(t *testing.T, n int) *JSONRPCRequest {
	t.Helper()
	return &JSONRPCRequest{
		JSONRPC: JSONRPCVersion,
		Method:  "tools/call",
		Params:  json.RawMessage(fmt.Sprintf(`{"n":%d,"note":"pqc phase 5"}`, n)),
		ID:      fmt.Sprintf("req-%d", n),
	}
}

// --- Leg 2: dual-signed verifies (envelope + legacy, both legs) ---

func TestDualSignedRequestVerifies(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 1)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	if len(req.PQCEnvelope) == 0 {
		t.Fatal("dual-signed request carries no pqcEnvelope")
	}
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("dual-signed request failed verification: %v", err)
	}
}

// --- Leg 3: new-verify-dual — downlevel server accepts the legacy leg ---

func TestDualSignedLegacyLegDownlevelVerifies(t *testing.T) {
	_, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)

	req := newSignedRequest(t, 2)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}

	// Downlevel verifier: a PRE-Phase-5 SignatureVerifier — its struct
	// has no pqcEnvelope field, so it sees only the legacy leg. We
	// model that by stripping the envelope and verifying classically
	// with an era-appropriate (pre-cutoff) clock.
	downlevel := NewSignatureVerifier()
	downlevel.AddTrustedKey(keyID, publicKeyToSEC1(&legacyKey.PublicKey))
	pinClock(t, downlevel)
	stripped := *req
	stripped.PQCEnvelope = nil
	if err := downlevel.VerifyRequest(&stripped, dummyAddr(t)); err != nil {
		t.Fatalf("downlevel (pre-Phase-5) verifier rejected the legacy leg of a dual-signed request: %v", err)
	}
}

// --- Leg 1: classical-only verifies during the window, rejected after ---

func TestClassicalOnlyVerifiesDuringWindow(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	pinClock(t, v) // 2026-12-09: inside the dual-verify window

	req := newSignedRequest(t, 3)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("classical-only request failed inside the window: %v", err)
	}
}

func TestClassicalOnlyRejectedAfterCutoff(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	// Wall clock past the 2027-06-30 sunset.
	v.SetClock(func() time.Time { return ClassicalCutoff().Add(time.Hour) })

	req := newSignedRequest(t, 4)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	err := v.VerifyRequest(req, dummyAddr(t))
	if err == nil {
		t.Fatal("classical-only request accepted after the cutoff")
	}
}

func TestClassicalOnlyAtExactCutoffBoundaryStillVerifies(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	// The cutoff is inclusive: a request verified AT the cutoff
	// date (23:59:59Z) still verifies.
	v.SetClock(func() time.Time { return ClassicalCutoff() })

	req := newSignedRequest(t, 5)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("classical-only request at the inclusive cutoff boundary failed: %v", err)
	}
}

// --- Leg 4: classical-only ENVELOPES keyed on issuance date ---

func TestClassicalOnlyEnvelopeIssuedBeforeCutoffVerifies(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, _ := newPQCTestRig(t)
	pinClock(t, v)

	// Hand-build a classical-only envelope (no ML-DSA leg) issued
	// inside the window, attached to a legacy-signed request.
	req := newSignedRequest(t, 6)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	env, err := pqcsign.Sign(payload, time.Now().UTC(), nil, ecdsaKey)
	if err != nil {
		t.Fatalf("sign classical-only envelope: %v", err)
	}
	wire, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	req.PQCEnvelope = wire

	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("classical-only envelope issued before the cutoff failed: %v", err)
	}
}

func TestClassicalOnlyEnvelopeIssuedAfterCutoffRejected(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, _ := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 7)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	afterCutoff := ClassicalCutoff().Add(24 * time.Hour)
	env, err := pqcsign.Sign(payload, afterCutoff, nil, ecdsaKey)
	if err != nil {
		t.Fatalf("sign classical-only envelope: %v", err)
	}
	wire, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	req.PQCEnvelope = wire

	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("classical-only envelope issued after the G2 cutoff was accepted")
	}
}

// --- Tamper negatives ---

func TestTamperedRequestRejected(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 8)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	// Tamper with the payload AFTER signing.
	req.Params = json.RawMessage(`{"n":8,"note":"tampered"}`)
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("tampered dual-signed request verified")
	}
}

func TestTamperedLegacyLegRejected(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 9)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	// Replace the legacy leg with a signature from a DIFFERENT key
	// (envelope still valid): the strict dual rule must reject.
	otherKey := generateTestKey(t)
	v.AddTrustedKey(keyID, publicKeyToSEC1(&otherKey.PublicKey))
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("request with valid envelope but bad legacy leg verified")
	}
}

// --- Strict missing-leg negatives ---

func TestEnvelopeWithoutKeysetFailsClosed(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)
	req := newSignedRequest(t, 10)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	v.SetKeySet(nil)
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("envelope verified with no keyset configured (fail-open)")
	}
}

func TestEnvelopeMalformedFailsClosed(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 11)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	req.PQCEnvelope = json.RawMessage(`{"v":99}`)
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("malformed envelope accepted")
	}
}

func TestEnvelopeUnknownKeyIDFailsClosed(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 12)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	// Remove the anchored ML-DSA key from the keyset: unknown key
	// must be a rejection, never a skip.
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(ecdsaKey); err != nil {
		t.Fatalf("keyset: %v", err)
	}
	v.SetKeySet(ks)
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("envelope with unknown keyId accepted")
	}
}

func TestEnvelopeStrippedPQLegFailsWithoutLegacyLeg(t *testing.T) {
	v, _, _, ecdsaKey, _ := newPQCTestRig(t)
	pinClock(t, v)

	// Classical-only envelope with NO legacy field leg: a missing-leg
	// artifact no signer produces — must fail closed.
	req := newSignedRequest(t, 13)
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	env, err := pqcsign.Sign(payload, time.Now().UTC(), nil, ecdsaKey)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	wire, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req.PQCEnvelope = wire
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("classical-only envelope without legacy leg accepted")
	}
}

func TestEnvelopeEmptySignatureListFailsClosed(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 14)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	// structurally valid envelope with an empty signature list.
	req.PQCEnvelope = json.RawMessage(`{"v":2,"payloadHash":"` +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		`","iat":"2026-12-09T12:00:00Z","sigs":[]}`)
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("envelope with empty signature list accepted")
	}
}

func TestEnvelopeIncompleteLegacyLegRejected(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 15)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	req.Signature = "" // strip half of the legacy leg
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("envelope with incomplete legacy leg (signature stripped) accepted")
	}
}

// --- SDK-side verification path ---

func TestSDKSideEnvelopeVerificationPath(t *testing.T) {
	_, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)

	req := newSignedRequest(t, 16)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}

	// SDK-side helper: parse the envelope off the wire and verify it
	// against the public keyset before forwarding (the SDK-side
	// verification path).
	env, err := UnmarshalRequestEnvelope(req)
	if err != nil {
		t.Fatalf("UnmarshalRequestEnvelope: %v", err)
	}
	if env.Version != pqcsign.EnvelopeVersion {
		t.Fatalf("envelope version = %d, want %d", env.Version, pqcsign.EnvelopeVersion)
	}
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	// Public keyset built from the sign keys' public halves.
	pubKS := pqcsign.NewKeySet()
	if err := pubKS.AddSignKey(ecdsaKey); err != nil {
		t.Fatalf("pub keyset: %v", err)
	}
	if err := pubKS.AddSignKey(mldsaKey); err != nil {
		t.Fatalf("pub keyset: %v", err)
	}
	res, err := pqcsign.Verify(env, payload, pubKS, DefaultSunsetPolicy(), time.Now())
	if err != nil {
		t.Fatalf("SDK-side pqcsign.Verify: %v", err)
	}
	if !res.PQVerified {
		t.Fatal("SDK-side verification did not confirm the ML-DSA leg")
	}
}

// --- Wire-format round trip (migration semantics) ---

func TestDualSignedRequestRoundTripsThroughJSON(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 17)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}

	// A dual-signed request must survive a full JSON wire round trip
	// (real transports marshal/unmarshal requests).
	wire, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	var got JSONRPCRequest
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatalf("unmarshal request: %v", err)
	}
	if err := v.VerifyRequest(&got, dummyAddr(t)); err != nil {
		t.Fatalf("dual-signed request failed verification after JSON round trip: %v", err)
	}
}

func TestSeededCeremonyKeyReconstruction(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, _ := newPQCTestRig(t)
	pinClock(t, v)

	// The pqcsign.RunCeremony pattern: reconstruct the SAME ML-DSA
	// key from a recorded seed (customer-side MCP client operators
	// hold the signing key; only the PUBLIC half is distributed).
	seed, err := pqcsign.NewCeremonySeed()
	if err != nil {
		t.Fatalf("NewCeremonySeed: %v", err)
	}
	k1, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed, "ceremony-key")
	if err != nil {
		t.Fatalf("NewSeededSignKey: %v", err)
	}
	seed2, err := pqcsign.CeremonySeedFromHex(seed.Hex)
	if err != nil {
		t.Fatalf("CeremonySeedFromHex: %v", err)
	}
	k2, err := pqcsign.NewSeededSignKey(pqcsign.AlgMLDSA65, seed2, "ceremony-key")
	if err != nil {
		t.Fatalf("NewSeededSignKey (reconstructed): %v", err)
	}
	pub1, err := k1.PublicKeyBytes()
	if err != nil {
		t.Fatalf("public bytes 1: %v", err)
	}
	pub2, err := k2.PublicKeyBytes()
	if err != nil {
		t.Fatalf("public bytes 2: %v", err)
	}
	if string(pub1) != string(pub2) {
		t.Fatal("ceremony seed did not reconstruct the same key")
	}

	// A request signed with the ceremony key verifies once the
	// ceremony PUBLIC half is anchored in the verifier keyset.
	ks := pqcsign.NewKeySet()
	if err := ks.AddSignKey(ecdsaKey); err != nil {
		t.Fatalf("keyset: %v", err)
	}
	if err := ks.AddSignKey(k1); err != nil {
		t.Fatalf("keyset: %v", err)
	}
	v.SetKeySet(ks)
	req := newSignedRequest(t, 18)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, k1); err != nil {
		t.Fatalf("SignRequestDual with ceremony key: %v", err)
	}
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("ceremony-keyed dual-signed request failed: %v", err)
	}
}

func TestSuggestPQCKeyIDStable(t *testing.T) {
	_, _, _, _, mldsaKey := newPQCTestRig(t)
	pub, err := mldsaKey.PublicKeyBytes()
	if err != nil {
		t.Fatalf("public bytes: %v", err)
	}
	a := SuggestPQCKeyID(pqcsign.AlgMLDSA65, pub)
	b := SuggestPQCKeyID(pqcsign.AlgMLDSA65, pub)
	if a == "" || a != b {
		t.Fatalf("SuggestPQCKeyID not stable: %q vs %q", a, b)
	}
}

func TestSignRequestDoubleSignRejected(t *testing.T) {
	_, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	req := newSignedRequest(t, 19)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err == nil {
		t.Fatal("re-dual-signing an already-envelope-bearing request accepted")
	}
}

func TestSignRequestDualNoEnvelopeKeysRejected(t *testing.T) {
	_, keyID, legacyKey, _, _ := newPQCTestRig(t)
	req := newSignedRequest(t, 20)
	if err := SignRequestDual(req, keyID, legacyKey); err == nil {
		t.Fatal("SignRequestDual without envelope keys accepted")
	}
}

func dummyAddr(t *testing.T) net.Addr {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", "127.0.0.1:9999")
	if err != nil {
		t.Fatalf("dummy addr: %v", err)
	}
	return addr
}

// --- 98-climb Cluster B gap tests (2026-12-11) -------------------------
//
// These close the remaining auth_pqc.go coverage legs: the
// SetSunsetPolicy/SetClock(nil) injectors, the verifyEnvelope
// nil-clock default, the canonicalize-failure wrap (via an
// unmarshalable ID field), and the SignRequestDual error wraps.
// Three defensive legs stay unreachable by construction and are
// documented in forge2-results.md (ClassicalCutoff parse-error on
// a compile-time constant; SignRequestDual canonicalize-error —
// identical request state to the SignRequest call that just
// succeeded; pqcsign.MarshalJSONEnvelope-error on an always-valid
// envelope struct).

// buildClassicalOnlyEnvelopeRequest hand-builds a classical-only
// envelope (ECDSA leg only, issued at issuedAt) over the canonical
// bytes of a legacy-signed request. Used by the sunset-policy tests.
func buildClassicalOnlyEnvelopeRequest(t *testing.T, keyID string, legacyKey *ecdsa.PrivateKey, ecdsaKey pqcsign.SignKey, issuedAt time.Time) *JSONRPCRequest {
	t.Helper()
	req := newSignedRequest(t, 21)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	env, err := pqcsign.Sign(payload, issuedAt, nil, ecdsaKey)
	if err != nil {
		t.Fatalf("sign classical-only envelope: %v", err)
	}
	wire, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	req.PQCEnvelope = wire
	return req
}

func TestSetSunsetPolicyZeroValueRejectsClassicalOnlyEnvelope(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, _ := newPQCTestRig(t)
	pinClock(t, v)

	// A classical-only envelope issued inside the window verifies
	// under the default (G2 window) policy...
	req := buildClassicalOnlyEnvelopeRequest(t, keyID, legacyKey, ecdsaKey, time.Now().UTC())
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("classical-only envelope rejected under the default policy: %v", err)
	}

	// ...but the zero-value policy (accepts NO classical-only
	// envelopes — fail-closed) installed via SetSunsetPolicy must
	// reject the very same request.
	v.SetSunsetPolicy(&pqcsign.SunsetPolicy{})
	if err := v.VerifyRequest(req, dummyAddr(t)); err == nil {
		t.Fatal("zero-value sunset policy accepted a classical-only envelope (fail-open)")
	}

	// Restoring the default policy re-admits it (the setter is a
	// real override, not one-way).
	v.SetSunsetPolicy(DefaultSunsetPolicy())
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("restored default sunset policy rejected the envelope: %v", err)
	}
}

func TestSetClockNilResetsToWallClock(t *testing.T) {
	v, keyID, legacyKey, _, _ := newPQCTestRig(t)
	// Pin past the cutoff first, then clear: SetClock(nil) must
	// restore the real wall clock without panicking.
	v.SetClock(func() time.Time { return ClassicalCutoff().Add(time.Hour) })
	v.SetClock(nil)

	req := newSignedRequest(t, 22)
	if err := SignRequest(req, keyID, legacyKey); err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	err := v.VerifyRequest(req, dummyAddr(t))
	if time.Now().Before(ClassicalCutoff()) {
		// Inside the dual-verify window: the wall-clock path must
		// accept the genuine legacy signature.
		if err != nil {
			t.Fatalf("legacy request rejected after SetClock(nil) while inside the window: %v", err)
		}
	} else if err == nil {
		// Past the sunset: the wall-clock path must reject.
		t.Fatal("legacy request accepted after SetClock(nil) past the classical cutoff")
	}
}

func TestVerifyEnvelopeNilClockFieldDefaultsToWallClock(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	// Deliberately NO SetClock: v.now is nil and verifyEnvelope
	// must default the injection to time.Now (nil-clock leg).
	req := newSignedRequest(t, 23)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	if err := v.VerifyRequest(req, dummyAddr(t)); err != nil {
		t.Fatalf("dual-signed request failed verification with nil clock field: %v", err)
	}
}

func TestVerifyEnvelopeCanonicalizeFailureWrapped(t *testing.T) {
	v, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)
	pinClock(t, v)

	req := newSignedRequest(t, 24)
	if err := SignRequestDual(req, keyID, legacyKey, ecdsaKey, mldsaKey); err != nil {
		t.Fatalf("SignRequestDual: %v", err)
	}
	// An unmarshalable ID field makes canonicalRequestForSigning
	// fail inside verifyEnvelope; the failure must surface wrapped,
	// fail-closed (never a pass).
	req.ID = make(chan int)
	err := v.VerifyRequest(req, dummyAddr(t))
	if err == nil {
		t.Fatal("envelope-bearing request with unmarshalable ID field verified")
	}
	if !strings.Contains(err.Error(), "canonicalize request for PQC envelope") {
		t.Fatalf("want canonicalize wrap, got: %v", err)
	}
}

func TestSignRequestDualLegacyLegFailureWrapped(t *testing.T) {
	_, keyID, legacyKey, ecdsaKey, mldsaKey := newPQCTestRig(t)

	// Empty legacy keyID: SignRequest rejects; SignRequestDual must
	// wrap it as a "dual-sign legacy leg" failure and leave the
	// request unsigned.
	req := newSignedRequest(t, 25)
	err := SignRequestDual(req, "", legacyKey, ecdsaKey, mldsaKey)
	if err == nil || !strings.Contains(err.Error(), "dual-sign legacy leg") {
		t.Fatalf("empty keyID: want dual-sign legacy leg wrap, got %v", err)
	}
	if len(req.Signature) != 0 || len(req.PQCEnvelope) != 0 {
		t.Fatal("failed dual-sign left signature fields on the request")
	}

	// nil private key: same wrap.
	req2 := newSignedRequest(t, 26)
	err = SignRequestDual(req2, keyID, nil, ecdsaKey, mldsaKey)
	if err == nil || !strings.Contains(err.Error(), "dual-sign legacy leg") {
		t.Fatalf("nil privKey: want dual-sign legacy leg wrap, got %v", err)
	}
	if len(req2.Signature) != 0 || len(req2.PQCEnvelope) != 0 {
		t.Fatal("failed dual-sign left signature fields on the request")
	}
}

func TestSignRequestDualEnvelopeSignFailureWrapped(t *testing.T) {
	_, keyID, legacyKey, _, _ := newPQCTestRig(t)

	req := newSignedRequest(t, 27)
	// A zero-value SignKey carries no private key: pqcsign.Sign must
	// fail and SignRequestDual must wrap it as "dual-sign envelope",
	// leaving no envelope on the request.
	err := SignRequestDual(req, keyID, legacyKey, pqcsign.SignKey{})
	if err == nil || !strings.Contains(err.Error(), "dual-sign envelope") {
		t.Fatalf("zero-value sign key: want dual-sign envelope wrap, got %v", err)
	}
	if len(req.PQCEnvelope) != 0 {
		t.Fatal("failed envelope signing left a partial envelope on the request")
	}
}

func TestEnvelopeSignKeyFromECDSANilKeyRejected(t *testing.T) {
	key, err := EnvelopeSignKeyFromECDSA("nil-key", nil)
	if err == nil || !strings.Contains(err.Error(), "nil ECDSA private key") {
		t.Fatalf("want nil ECDSA private key error, got %v (key=%+v)", err, key)
	}
	if key.KeyID != "" {
		t.Fatalf("failed wrap returned a SignKey with KeyID %q", key.KeyID)
	}
}

func TestUnmarshalRequestEnvelopeMissingEnvelopeRejected(t *testing.T) {
	req := newSignedRequest(t, 28)
	env, err := UnmarshalRequestEnvelope(req)
	if env != nil {
		t.Fatalf("envelope = %+v, want nil for an envelope-less request", env)
	}
	if err == nil || !strings.Contains(err.Error(), "request carries no pqcEnvelope") {
		t.Fatalf("want missing-envelope error, got %v", err)
	}
}

func TestMarshalRequestEnvelopeRoundTrip(t *testing.T) {
	_, _, _, ecdsaKey, mldsaKey := newPQCTestRig(t)

	req := newSignedRequest(t, 29)
	payload, err := EnvelopeCanonicalBytes(req)
	if err != nil {
		t.Fatalf("canonical bytes: %v", err)
	}
	env, err := pqcsign.Sign(payload, time.Now().UTC(), nil, ecdsaKey, mldsaKey)
	if err != nil {
		t.Fatalf("sign envelope: %v", err)
	}

	wire, err := MarshalRequestEnvelope(env)
	if err != nil {
		t.Fatalf("MarshalRequestEnvelope: %v", err)
	}
	// Byte-identical to the package-level marshaler (API symmetry).
	direct, err := pqcsign.MarshalJSONEnvelope(env)
	if err != nil {
		t.Fatalf("pqcsign.MarshalJSONEnvelope: %v", err)
	}
	if !bytes.Equal(wire, direct) {
		t.Fatalf("MarshalRequestEnvelope output differs from pqcsign.MarshalJSONEnvelope:\n%q\n%q", wire, direct)
	}

	// Round trip through the package parser: every field survives.
	back, err := pqcsign.UnmarshalJSONEnvelope(wire)
	if err != nil {
		t.Fatalf("unmarshal marshaled envelope: %v", err)
	}
	if back.Version != pqcsign.EnvelopeVersion {
		t.Fatalf("version = %d, want %d", back.Version, pqcsign.EnvelopeVersion)
	}
	if back.PayloadHash != env.PayloadHash {
		t.Fatalf("payloadHash mismatch after round trip")
	}
	if !back.IssuedAt.Equal(env.IssuedAt) {
		t.Fatalf("issuedAt mismatch after round trip: %v vs %v", back.IssuedAt, env.IssuedAt)
	}
	if len(back.Signatures) != len(env.Signatures) {
		t.Fatalf("signature count = %d, want %d", len(back.Signatures), len(env.Signatures))
	}
	for i := range env.Signatures {
		if back.Signatures[i].KeyID != env.Signatures[i].KeyID ||
			back.Signatures[i].Alg != env.Signatures[i].Alg ||
			!bytes.Equal(back.Signatures[i].Value, env.Signatures[i].Value) {
			t.Fatalf("signature %d mismatch after round trip", i)
		}
	}
}
