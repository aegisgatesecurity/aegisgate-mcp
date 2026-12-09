# MCP Request-Signature PQC Migration (Phase 5, surface 3)

**Status:** implemented (dual-verify live; dual-sign SDK helper shipped) · **Design doc:** `.workingdirectory/pqc-signature-rotation-design.md` §3 surface 3
**Classical sunset:** **2027-06-30** (aligned with the platform G2 date)

## What is changing

MCP request authentication signs every request with the client's key.
Until Phase 5 that signature was classical ECDSA P-256 only. A quantum
adversary who can derive the client's private key from its public key
can forge requests. Phase 5 adds **ML-DSA-65** (FIPS 204, Go 1.27
`crypto/mldsa`) as a second, post-quantum signature leg.

Two request formats now exist:

| Format | Fields | Who verifies it |
|---|---|---|
| **v1 legacy** (all SDKs today) | `keyId` + `signature` (ECDSA P-256, ASN.1 DER, hex) | Every server version, before the sunset |
| **v2 dual-signed** (new SDKs) | `keyId` + `signature` **plus** `pqcEnvelope` — a versioned envelope carrying an ECDSA-P256 leg and an ML-DSA-65 leg over the same canonical bytes | Phase-5+ servers verify BOTH legs (fail-closed); downlevel servers ignore `pqcEnvelope` and verify the legacy leg |

`pqcEnvelope` is a `pqcsign` envelope: `{"v":2,"payloadHash":…,"iat":…,"sigs":[{"alg":"ECDSA-P256",…},{"alg":"ML-DSA-65",…}]}`.
Downlevel servers without the field simply don't see it, so a dual-signed
request never breaks an old server.

## The dual-verify window (verify-first)

1. **Now (2026-12):** servers verify both formats. Classical-only
   requests log a deprecation warning and keep working. Dual-signed
   requests verify both legs strictly — an envelope with an unknown
   key, a bad leg, or a stripped ML-DSA leg is rejected, never skipped.
2. **Until 2027-06-30:** classical-only requests remain accepted
   (envelope leg: classical-only envelopes accepted only when
   *issued* at or before the cutoff — issuance-date-keyed, G2).
3. **After 2027-06-30:** classical-only `keyId`/`signature` requests are
   **rejected**. The legacy field carries no issuance timestamp, so its
   cutoff is wall-clock keyed (the envelope path is issuance-keyed).
   Requests must then carry a PQ leg (dual-signed, or envelope-only
   once the legacy field is retired in a later format bump).

## SDK upgrade guidance (client operators hold the signing key)

1. Generate an ML-DSA-65 key for your MCP client (a *secret* that stays
   client-side — no server ceremony needed; only the **public** half is
   distributed to the server operator):
   - Random: `pqcsign.GenerateSignKey(pqcsign.AlgMLDSA65, "")`
   - Seed-recorded (recommended, two-person recording of the hex seed):
     `pqcsign.RunCeremony(pqcsign.AlgMLDSA65, "", true, seed)` /
     `pqcsign.NewSeededSignKey` — the seed reconstructs the identical key.
2. Send the **public** key (+ keyId) to the server operator, who anchors
   it in the verifier keyset (`SignatureVerifier.SetKeySet`).
3. Switch signing from `SignRequest` to `SignRequestDual` (same ECDSA
   key + the ML-DSA-65 key as envelope keys). Keep your existing ECDSA
   key and `keyId` — the legacy leg reuses it.
4. Home-rolled (non-SDK) ECDSA signers keep working until the sunset
   but **break at 2027-06-30**; migrate before then. Verify logs carry
   deprecation warnings for every classical-only request during the
   window.

## Sunset and end state

- **2027-06-30 (23:59:59Z):** classical-only request auth retired.
- After telemetry shows ~zero classical-only traffic, the legacy
  `keyId`/`signature` field is dropped entirely (envelope-only format
  bump) — dual-sign is the transition format, not the end state.
- ML-DSA-65 (NIST Level 3) matches our prior P-256 security posture;
  CNSA 2.0/NSS customers can config-select ML-DSA-87 (`AlgMLDSA87`).

## Verification matrix (CI-enforced)

| Leg | Test |
|---|---|
| old-verify-old | classical-only verifies inside the window |
| new-verify-new | dual-signed verifies (both legs, fail-closed) |
| new-verify-dual | legacy leg of a dual-signed request verifies on a downlevel verifier |
| reject classical-only-new | classical-only *envelope* issued after the cutoff rejected; classical-only *field* rejected after the cutoff |

Tamper, unknown-key, malformed-envelope, and missing-leg negatives are
enforced in `auth_pqc_test.go`.
