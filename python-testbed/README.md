# MTC (`draft-ietf-plants-merkle-tree-certs-09`) Local Testbed

Self-contained Python 3.12 (standard library only) reference implementation and local simulation suite for `draft-ietf-plants-merkle-tree-certs-09`. All operations run locally in-process using genuine RFC 8032 Ed25519 signatures and real RFC 5280 DER X.509 certificates.

## Layout

- `ed25519_pure.py`: Zero-dependency RFC 8032 Ed25519 keygen, signing, and canonical verification.
- `der_x509.py`: RFC 5280 DER X.509 `Certificate`, `TBSCertificate`, `TBSCertificateLogEntry`, Ed25519 SPKI, Trust Anchor ID Distinguished Names (`1.3.6.1.5.5.7.25.3`), and unsigned MTC CA certificates (`1.3.6.1.5.5.7.1.38`).
- `mtc09.py`: Core `draft-09` algorithms (Section 4 subtrees, inclusion/consistency proofs, `find_subtrees`), wire codecs (`MTCLogEntry`, `MTCProof`, `CosignedSubtree`), Section 7.2 standard and literal single-pass verifiers, and local simulated actors (`LocalCA`, `LocalPushWitness`, `LocalPullMirror`, `LocalMonitor`, `LocalRelyingParty`).
- `test_vectors.py`: Official RFC 8032, `draft-09` Appendix C.1/C.2, external large-proof JSON, and OpenSSL DER verification suite.
- `poc_01_update_service_forgery.py` .. `poc_16_underspecified_adversarial_suite.py`: Standalone local protocol and differential PoCs (16 modules).
- `run_all_pocs.py`: Master runner executing `test_vectors.py` followed by all 16 PoCs.

## Usage

Run everything:

```bash
python3 run_all_pocs.py
```

Run official test vectors only:

```bash
python3 test_vectors.py
```

Run an individual PoC:

```bash
python3 poc_08_consistency_n0_bug.py
```

## Verified Official Test Vectors

- **RFC 8032 Section 7.1**: 3/3 Ed25519 test vectors (keygen, deterministic sign, verify, tamper rejection).
- **Appendix C.1.1**: 712 valid subtrees (`n <= 130`), exact SHA-256 `b82806ad...552e3e81`.
- **Appendix C.1.2**: 12,807 inclusion proofs + truncation/extension rejection, exact SHA-256 `ac2a8f98...55d8163f`.
- **Appendix C.1.3**: 42,893 consistency proofs + truncation/extension/bit-flip rejection, exact SHA-256 `10fa99b3...9c5a0a74`.
- **Appendix C.1.4**: Covering subtree pairs (`n <= 130`), exact SHA-256 `7fd9c8b9...c8fc8bb0`.
- **Appendix C.2**: C.2.1 (12/12 validity), C.2.4 (15/15 large covering), plus 24/24 `large_inclusion_proofs.json` and 21/21 `large_consistency_proofs.json`.
- **X.509 DER & Single-Pass Equivalence**: Single-pass Section 7.2 `entry_hash` matches two-pass reconstruction and logged leaf hash; OpenSSL parses both generated leaf and unsigned CA DER certificates.
