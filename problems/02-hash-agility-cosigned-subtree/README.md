# Issue #2: Hash Agility & Witness Confusion in `CosignedSubtree`

Covers `draft-ietf-plants-merkle-tree-certs-09` Sections 5, 5.2.1, 5.3.1, 5.3.3, 6.2, 12.1, and 12.8.

## Specification Dependencies

1. **Unlabeled `CosignedSubtree` (Sec 5, 5.3.1) and consistency-only witnesses (Sec 5.3.3):** `CosignedSubtree` signs the 12-byte label `"subtree/v1\n\0"` (`uint8 label[12]`) followed by `cosigner_name`, `timestamp`, `log_origin`, `start`, `end`, and `subtree_hash`, with no hash or tree-construction identifier. Consistency-only witnesses verify interior nodes (`0x01 || L || R`) using their configured hash and never fetch or hash raw leaf entry bytes. (Mirroring cosigners that authenticate and hash raw leaf bytes, whether pulled or pushed, are unaffected.)
2. **Empty inclusion proof for `[k, k+1)` (Sec 4.1, 4.3.2):** Under Sec 4.1, every 1-leaf interval `[k, k+1)` is a valid subtree, and its `subtree_hash` equals the leaf hash `L_k` itself, yielding a zero-length `inclusion_proof` (`[]`). A relying party verifying a `[k, k+1)` standalone certificate hashes zero interior nodes (`0x01 || L || R`).
3. **Deterministic `serialNumber` omitted from `TBSCertificateLogEntry` (RFC 5280 Sec 4.1.2.2, CA/B Forum BRs Sec 7.1, draft-09 Sec 5.2.1, 6.2, 12.1):** RFC 5280 Sec 4.1.2.2 places `serialNumber` (a unique positive integer up to 20 octets) at the front of `TBSCertificate`, and CA/Browser Forum Baseline Requirements Sec 7.1 mandate at least 64 bits of CSPRNG output there, randomizing a Merkle-Damgard hash's chaining state before subscriber-influenced fields enter. In draft-09, X.509 `serialNumber` is derived deterministically as `(log_number << 48) | index` (Sec 6.2; Sec 5.5 defines `mtcMinSerial`/`mtcMaxSerial`) and is omitted from `TBSCertificateLogEntry` (Sec 5.2.1). Although `issuer` is fixed, `validity` is CA-chosen, and `subjectPublicKeyInfo` is hashed into `subjectPublicKeyInfoHash` (removing raw RSA-modulus collision space), omitting CA-chosen leading entropy leaves no unpredictable prefix before subscriber-influenced bytes in `subject` or `extensions` when `validity` is predictable and a hash weakens against chosen-prefix collisions.

## Attack Walkthrough

### Negative 1: Cross-Hash `[k, k+1)` Witness Confusion

Preconditions: a malicious or compromised CA (which still signs `[k, k+1)`), two hash profiles with equal digest lengths (`HASH_SIZE(H1) == HASH_SIZE(H2)`, here 32 bytes), a consistency-only witness, and unrotated `caID` and witness keys across a hash migration or relying-party/witness `HASH` profile skew (since root-store Trust Anchor ID configuration normally pins one `HASH` per `caID`).

1. A SHA-256 consistency-only witness syncs to tree size 4 on the malicious CA's SHA-256 log.
2. At index `k = 4`, the CA computes a 32-byte leaf hash `L_4 = BLAKE2s-256(0x00 || evil_entry)` (and at `k = 5`, `L_5 = SHA3-256(0x00 || evil_entry)`), then splices `L_4` and `L_5` directly into its SHA-256 interior Merkle tree.
3. The CA pushes valid SHA-256 consistency proofs (`4 -> 5`, `5 -> 6`) to the SHA-256 witness and requests cosignatures for `[4, 5)` and `[5, 6)`. Because the witness only evaluates SHA-256 interior nodes and never hashes leaf bytes, it signs `"subtree/v1\n\0"` for both `[k, k+1)` ranges.
4. The CA embeds `start = k, end = k + 1, inclusion_proof = []` into X.509 standalone certificates. A BLAKE2s-256 relying party (`k = 4`) and a SHA3-256 relying party (`k = 5`) each evaluate zero interior hashes, compute `H_RP(0x00 || evil_entry) == L_k`, verify the SHA-256 witness's Ed25519 signature over `"subtree/v1\n\0"`, and accept the certificate.

### Negative 2: Offline Chosen-Prefix Collision and the Trailing-Nonce Trap

1. Using two equal-length DER `LeafCertTemplate` prefixes (`benign.attacker.example` and `bank-victim.example`, 207 bytes each) aligned to a 16-byte block boundary, a subscriber searches offline against a 24-bit Merkle-Damgard hash (`md24_hash`) and finds colliding 16-byte blocks `(s1, s2)` before contacting the CA.
2. With no CA-chosen random field in `TBSCertificateLogEntry`, `md24_hash(0x00 || benign_entry) == md24_hash(0x00 || victim_entry)`. The CA logs `benign_entry` and issues `MTCProof`; the subscriber swaps that proof onto `victim_entry`, and a relying party verifies and accepts `bank-victim.example` end-to-end.
3. Appending a 16-byte CSPRNG `ca_nonce` after `tbs_cert_entry_data` (either as raw suffix bytes or as a fixed-size trailing X.509 extension whose outer DER lengths are known beforehand) fails to stop Merkle-Damgard collisions because the internal chaining state already collided before the suffix.

## What the Code Proves

- **Negative 1:** `LocalPushWitness` (SHA-256) cosigns `[4, 5)` and `[5, 6)` over `"subtree/v1\n\0"` with `inclusion_proof = []`, and both a BLAKE2s-256 `LocalRelyingParty` and a SHA3-256 `LocalRelyingParty` accept the resulting certificates (while a SHA-256 relying party rejects them). By contrast, a 2-leaf subtree `[4, 6)` forces a 1-hash inclusion proof and is rejected by the alternate-hash relying party because interior node hashing mismatches.
- **Negative 2:** Offline 24-bit Merkle-Damgard chosen-prefix collision succeeds between two valid DER `TBSCertificateLogEntry` structures without CA entropy, passes full `LocalRelyingParty.verify_certificate` verification on the swapped victim certificate, and survives both a trailing raw `ca_nonce` and a fixed-size trailing X.509 extension.
- **Positive (Unambiguous `uint16 tree_construction` + Companion Binary `TrustAnchorID<1..32>`):** Adding an explicit `uint16 tree_construction` registry field to `CosignedSubtree` (starting with `0x0001` = SHA-256 / RFC 9162 v1) blocks `[k, k+1)` cross-hash signature reuse even under identical witness key, `caID`, `log_id`, and `"subtree/v1\n\0"` label, with **0 bytes** added to `MTCProof` on the TLS wire (a distinct 12-byte label is also tested as a comparison baseline). As a companion cleanup while updating `CosignedSubtree`, `prove_binary_tai_and_oid_component_limits` shows that even at `<=32` binary bytes, a valid single-arc 224-bit `RELATIVE-OID` triggers Section 5.3.1's implementation-defined OID-component bounds on `uint64`-capped verifiers, whereas canonical binary `TrustAnchorID<1..32>` bytes verify identically everywhere without OID-to-ASCII conversion.
- **Positive (Leading Nonce Extension):** Placing the 16-byte CA nonce inside a leading `MTCLogEntryExtension` places entropy right after `0x00` and before `ENTRY_TYPE_TBS_CERT || tbs_cert_entry_data`. This randomizes the Merkle-Damgard chaining state entering subscriber-influenced bytes, causes `LocalRelyingParty.verify_certificate` to reject the swapped victim certificate, and preserves RFC 9162 interior hashing and Section 7.2 single-pass verification (`compute_entry_hash_single_pass`) as an optional migration trade-off at `4 + nonce_len` (20 bytes) per `MTCProof` on the wire.

## Run

From the repository root:

```bash
python3 problems/02-hash-agility-cosigned-subtree/poc.py
```

Or from this directory:

```bash
python3 poc.py
```

## Public PR Reference

[pr-02-hash-agility-subtree-label](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-02-hash-agility-subtree-label)
