# WGLC Issue #3: Underspecified `Cosignature.signature` Wire Encodings and FIPS 204 `ctx`

## Draft-09 Cause

`draft-ietf-plants-merkle-tree-certs-09` defines `CosignedSubtree` (Section 5.3.1), signature algorithm requirements (Section 5.3.3), `MTCCertificationAuthority.sigAlg` via RFC 5912 `AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}}` (Section 5.5), and `MTCProof` containing `Cosignature { opaque cosigner_id<1..2^8-1>; opaque signature<0..2^16-1>; }` (Section 6.2). Section 5.3.3 requires fully specified algorithm parameters, yet `-09` leaves the wire encodings and context parameters of `Cosignature.signature` unspecified:

1. **FIPS 204 ML-DSA `ctx` vs. PKIX profiles:** RFC 9881 specifies pure ML-DSA (`ctx = ""`, raw signature bytes in ASN.1 `BIT STRING`) strictly for PKIX X.509 certificates and CRLs (ML-DSA for CMS is RFC 9882). `-09` neither cites RFC 9881 nor maps PKIX `SIGNATURE-ALGORITHM` OIDs onto TLS-framed `Cosignature.signature`, and external cosigners (witnesses and mirrors) have no `MTCCertificationAuthority.sigAlg` at all. Section 12.8 mentions context strings only for future key uses, leaving `ctx = ""` and pure-mode ML-DSA versus `HashML-DSA` unspecified for `CosignedSubtree`.
2. **ECDSA wire encoding:** `-09` omits normative ECDSA wire encoding (ECDSA appears only in a Section 12.6 malleability analogy). PKIX (`ecdsa-with-SHA256`, RFC 3279 / RFC 5758) encodes variable-length ASN.1 DER `Ecdsa-Sig-Value`, whereas JWS (RFC 7515), COSE (RFC 9053), DNSSEC (RFC 6605), and WebCrypto encode fixed-width IEEE P1363 `r || s` (64 bytes for P-256).
3. **Ed25519 mode:** `-09` cites RFC 8032 informatively and omits RFC 8410 (which restricts PKIX `id-Ed25519` to pure `Ed25519`), leaving pure `Ed25519` versus `Ed25519ph` / `Ed25519ctx` unspecified in Section 5.3.3 even though all three emit 64-byte signatures.
4. **Domain separation under `ctx = ""` and GREASE framing:** Fixing `ctx = ""` and pure ML-DSA preserves Sections 5.4 and 12.8 separation from RFC 9881 CRL/OCSP signing because FIPS 204 Algorithm 2 prepends `0x00 || 0x00 || "subtree/v1\n\x00"`, which cannot collide with DER `SEQUENCE` (`0x00 || 0x00 || 0x30`), and any future non-empty `ctx` separates at the length octet. Separately, Section 6.2 intentionally uses `opaque signature<0..2^16-1>` so GREASE or unrecognized `cosigner_id` entries can carry arbitrary placeholders (including 0-byte signatures), while recognized profiles enforce exact signature encodings.

## Failure Mechanics Step by Step

1. **Sender and verifier pick incompatible `ctx` or encodings:** One implementation signs `CosignedSubtree` with pure ML-DSA-44 (`ctx = ""`), relying on `"subtree/v1\n\x00"` for domain separation, while another passes `ctx = "mtc-subtree/v1"` under FIPS 204. Similarly, an ECDSA cosigner emits IEEE P1363 `r || s` while the verifier expects ASN.1 DER `Ecdsa-Sig-Value`, or an Ed25519 cosigner emits `Ed25519ph` while the verifier expects pure `Ed25519`.
2. **All variants pass wire framing:** Both 2,420-byte ML-DSA-44 signatures, both 64-byte pure Ed25519 / `Ed25519ph` signatures, and ASN.1 DER or 64-byte P1363 ECDSA P-256 signatures parse cleanly as `opaque signature<0..2^16-1>`.
3. **Silent interoperability failure at verification:**
   - A verifier passing `ctx = "mtc-subtree/v1"` rejects a valid `ctx = ""` ML-DSA-44 cosignature over the exact same `CosignedSubtree` bytes.
   - An ASN.1 DER `Ecdsa-Sig-Value` verifier rejects a mathematically valid 64-byte IEEE P1363 `r || s` signature over the exact same SHA-256 digest of `CosignedSubtree`.
   - A pure `Ed25519` verifier rejects a valid 64-byte RFC 8032 `Ed25519ph` signature over the exact same `CosignedSubtree` bytes.
4. **GREASE preservation versus recognized profile validation:** Narrowing `opaque signature<0..2^16-1>` on the wire would break GREASE or unrecognized `cosigner_id` placeholders; instead, `MTCProof` parsing must keep `<0..2^16-1>` intact while recognized Section 5.3.3 profiles reject 0-byte or mismatched encodings.

## What the Code Proves

`main.go` builds a Section 5.3.1 `CosignedSubtree` message and round-trips signatures through a Section 6.2 `MTCProof` wire encoder and decoder using Go 1.27 standard library cryptography only (`crypto/mldsa`, `crypto/ecdsa`, `crypto/ed25519`, `crypto/sha256`, `crypto/sha512`):

1. **ML-DSA-44 (Negative 1 / Positive 1):** A real 2,420-byte FIPS 204 ML-DSA-44 signature over `CosignedSubtree` passes with `ctx = ""` and fails verification when `ctx = "mtc-subtree/v1"`.
2. **ECDSA P-256 (Negative 2 / Positive 2):** ASN.1 DER `Ecdsa-Sig-Value` passes `ecdsa.VerifyASN1`, whereas a mathematically valid 64-byte IEEE P1363 `r || s` signature (confirmed via `ecdsa.Verify`) fails ASN.1 DER verification.
3. **Ed25519 (Negative 3 / Positive 3):** Pure 64-byte Ed25519 passes `ed25519.Verify`, whereas a valid 64-byte RFC 8032 `Ed25519ph` signature (confirmed via `ed25519.VerifyWithOptions` with `crypto.SHA512`) fails pure Ed25519 verification.
4. **GREASE Wire Compatibility (Negative 4 / Positive 4):** `MTCProof` wire decoding preserves an unrecognized GREASE `cosigner_id` carrying a 0-byte `opaque signature<0..2^16-1>` alongside a valid cosignature, while all recognized Section 5.3.3 algorithm profiles reject 0-byte signatures.

## Run

```bash
cd problems/03-sig-profiles-wire-encoding-ctx && go run .
```

## Fix PR

- Spec PR branch (`ietf-plants-wg/merkle-tree-certs` fork): [`pr-03-sig-profiles-fips204-ctx`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-03-sig-profiles-fips204-ctx)
