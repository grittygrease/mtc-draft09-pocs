# Problem 08: Parser, Verifier & Landmark Cache Fixes

Standalone tests for companion PR items #2 through #9 covering entry framing, `RELATIVE-OID` canonicalization, verification step ordering, serial bounds, and trusted-subtree cache hygiene.

## Spec Status vs. Existing Implementation Bugs

| Issue | Draft-09 Status | Affected Upstream Codebases |
| :--- | :--- | :--- |
| Oversized `MTCLogEntry > 65,535` B | **Already violates `-09`** (Sec 5.2.1 vs Sec 7.2) | Boulder `trees/entry` (`unmarshalMTCLE`), WG Demo, BoringSSL `pki/` |
| Unordered/duplicate `MTCProof.extensions` | **Already violates `-09`** (Sec 5.2.1) | Boulder `trees/proof` (`UnmarshalMTCProof`) |
| Non-minimal `0x80` `RELATIVE-OID` `cosigner_id` | **Already violates `-09` / TAI-08 Sec 4** (`<=32` B cap tightened) | Boulder `trees/proof`, WG Demo, BoringSSL `pki/` (Step 2/12) |
| DER TLV `0x0d len ...` `cosigner_id` footgun | **Tightens `-09`** (explicitly exclude ASN.1 tag & length) | Encoder footgun (`13.<len>...` is a valid unrecognized OID) |
| Step 2 `signatures` deferred past Step 11 | **Already violates `-09`** (Sec 6.2, Sec 7.2 Step 2) | BoringSSL `pki/verify_certificate_chain.cc` |
| `len(inclusion_proof) % HASH_SIZE != 0` | **Tightens `-09`** (BoringSSL Step 10 & Boulder already reject) | `boringssl` `pr-02` moves check earlier to Step 2 |
| 4 KB-extension `null_entry` | **Tightens `-09`** (Sec 5.2.1 leaves `extensions` unconstrained) | Boulder `trees/entry` (`unmarshalMTCLE`) |
| Single-pass Step 3 missing 2-byte `extensions` prefix | **Tightens `-09`** (literal Sec 7.2 wording drops length prefix) | Single-pass verifiers |
| Outer `Certificate.signatureAlgorithm` & Step 12 bad sig | **Tightens `-09`** (Sec 7.2 Steps 1 and 12) | Verifiers checking only `TBSCertificate.signature` or failing on one bad cosig |
| `minSerial > maxSerial`, `uint64(mtcMaxSerial+1)`, Sec 5.1/8.2.1 | **Tightens `-09`** (Sec 5.1, 5.5, 7.1, 8.2.1) | Fixed-width `uint64` serial validators |
| Stale cached landmark on cosigner removal / expiry | **Tightens `-09`** (Sec 7.4 lacks flush & expiry drop rules) | Relying-party landmark caches |

---

## Differentials and Fixes

### 1. Oversized `MTCLogEntry > 65,535` Bytes and Unordered/Duplicate Extensions (Sec 5.2.1 vs Sec 7.2)
- **Cause:** `MTCProof.extensions<0..2^16-1>` holds up to 65,535 bytes on its own, so adding the 2-byte length prefix, 2-byte `MTCLogEntryType`, and `TBSCertificateLogEntry` pushes the reconstructed `MTCLogEntry` past Sec 5.2.1's 65,535-byte ceiling. Single-pass Sec 7.2 hashes without counting entry bytes or checking Sec 5.2.1 ascending unique extension order.
- **Failure:** A Private Use extension `0xF000` (65,450 B payload) keeps `MTCProof.extensions` under 65,535 B while inflating `MTCLogEntry` to 65,640 B. Unordered/duplicate extensions `(0xF002, 0xF001, 0xF001)` also pass `MTCProof` framing. Consistency-only witnesses and literal Sec 7.2 verifiers accept both certs, while strict 64 KiB-framed monitors reject them.
- **Proof:** `check_oversize_entry_and_extensions` shows literal Sec 7.2 accepts both malformed certs while `LocalMonitor` rejects both; `strict_section_521=True` rejects both and accepts sorted unique extensions `(0xF001, 0xF002)`.

### 2. Non-Empty `null_entry` Extensions (Sec 5.2.1, 5.4)
- **Cause:** `MTCLogEntry` encodes `extensions<0..2^16-1>` before `type`, and Sec 5.2.1 constrains only `null_entry`'s value to `Empty`.
- **Failure:** A 4,104-byte `null_entry` carrying a 4,096-byte `0xF000` extension decodes without error in `-09` and Boulder `unmarshalMTCLE`, instead of canonical 4-byte `00 00 00 00`.
- **Proof:** `check_null_entry_extensions` decodes the 4,104-byte `null_entry` under `-09`, then proves a strict decoder rejects it while accepting `00 00 00 00`.

### 3. `cosigner_id` Canonicalization, 32-Byte Cap, and `0x0d` DER TLV Footgun (Sec 5.3.1, 6.2, 7.1, 7.2)
- **Cause:** X.690 Sec 8.19.2/8.20 forbids leading `0x80` base-128 padding in `RELATIVE-OID` contents octets and omits the `0x0D` tag and length. Sec 6.2 sorts `cosigner_id<1..255>` by raw `(len, bytes)`, while Sec 5.3.1 encodes `CosignedSubtree.cosigner_name<1..255>` in ASCII (`"oid/1.3.6.1.4.1." + arcs`).
- **Failure:**
  1. **2-of-2 bypass with 1 witness:** `0x80 || canon_w1` sorts strictly after `canon_w1` in `(len, bytes)` order. A verifier that uses a lenient base-128 parser and relies on Sec 6.2 uniqueness instead of deduplicating verified cosigners by canonical ID counts `W1` twice.
  2. **255-byte overflow:** Beginning at `>= 61` binary `0x7F` arcs (`16 + 4*61 - 1 = 259 > 255`, 271 B at 64 B), a binary TAI valid under `TrustAnchorID<1..255>` overflows `CosignedSubtree.cosigner_name<1..255>`. Enforcing TAI-08 Sec 4's 32-byte binary cap bounds `cosigner_name` to `<= 143` B (`log_origin <= 151` B).
  3. **`0x0d` DER TLV silent ignore:** Prepending `0x0d || len` produces valid canonical contents octets for a different OID (`13.<len>...`), so parsers treat it as an unrecognized cosigner silently ignored under Step 12. This is an encoder footgun clarified in spec prose, not a parser bug.
  4. **Derived `TrustAnchorID` 32-byte headroom (Sec 5.1 / 5.2 / 8.2.1):** Because log (`{caID 0 N}`), landmark (`{caID 1 N L}`), and landmark-group (`{caID 2 N L}`) Trust Anchor IDs append OID components to `caID`, a valid 30-byte `caID` still overflows `draft-ietf-tls-trust-anchor-ids-08` Section 4's 32-byte limit when deriving log (`34 B`) or landmark/group (`37 B`) IDs.
- **Proof:** `check_cosigner_id_canonicalization` demonstrates the 2-of-2 bypass, shows strict DER validation rejects both `0x80` padding and 64-byte TAIs, proves derived `TrustAnchorID` 32-byte overflow for a 30-byte `caID` vs. headroom-bounded 20-byte `caID`, and verifies `0x0d` TLV silent rejection vs. contents-octets acceptance.

### 4. Single-Pass Sec 7.2 Step 3 Missing 2-Byte `extensions` Length Prefix (Sec 7.2)
- **Cause:** TLS presentation syntax (RFC 9846 Sec 3) serializes `MTCLogEntry.extensions<0..2^16-1>` with a 2-byte big-endian length prefix, which literal Step 3 wording (*"Write the `extensions` field..."*) risks stripping.
- **Failure:** Hashing `extensions_raw[2:]` drops `0x0000` (or the vector length) from the leaf hash and breaks valid certificates on both empty and non-empty extensions.
- **Proof:** `check_single_pass_step3_prefix` verifies the mismatch without the 2-byte prefix and exact hash equality with it.

### 5. Step 2 vs Step 11 Deferred `signatures`, `inclusion_proof % 32`, Outer `signatureAlgorithm`, Step 12, and Serial/OID Bounds (Sec 5.1, 5.5, 6.2, 6.4.4, 7.1, 7.2, 8.2.1, 12.6)
- **Cause and Failure:**
  1. **Deferred Step 2:** Landmark certs may carry GREASE signatures (Sec 6.4.4). Skipping `MTCProof.signatures` parsing past Step 11 lets BoringSSL accept malformed landmark proofs. Because landmark certs normally carry empty `signatures`, moving syntax/order validation before Step 11 should use zero-alloc cursor validation rather than heap-allocating a signature vector on the fast path.
  2. **`inclusion_proof % 32 != 0`:** `inclusion_proof` is typed `opaque<0..2^16-1>` because `HASH_SIZE` comes from CA config. A naive `inc_len // 32` chunker drops the trailing junk byte of a 33-byte proof and evaluates the root, whereas strict `% HASH_SIZE == 0` rejects it (BoringSSL already checks this in Step 10 `NextProofHash`; `pr-02` moves it to Step 2).
  3. **Outer `Certificate.signatureAlgorithm`:** Sitting outside `TBSCertificate` (RFC 5280 Sec 4.1.1.2), `Certificate.signatureAlgorithm` is not hashed into `TBSCertificateLogEntry`; checking only `TBSCertificate.signature` in Step 1 misses outer algorithm tampering.
  4. **Step 12 invalid recognized cosigner:** Because `MTCProof` is unsigned and malleable (Sec 12.6), failing Step 12 on one invalid recognized cosignature lets a MITM DoS valid certs carrying a valid quorum.
  5. **Serial and OID bounds:** `uint64(mtcMaxSerial + 1)` wraps `2^64 - 1` to `0`, falsely revoking valid serials under `serial >= wrapped_u64` unless `serial > maxSerial` is used; `poc.py` tests the clarified revoke-all rule for `minSerial > maxSerial` across all three serial regions (`<= maxSerial`, `(maxSerial, minSerial)`, `>= minSerial`). Index `2^48 - 1` in `mtcMaxSerial` is unprovable (`index < end <= 2^48 - 1`), and Sec 8.2.1's `M` from `0..L` (`caID.2.{0-}.{0-}`) conflicts with Sec 5.1 (`N, L >= 1`).
- **Proof:** `check_step2_vs_step11_and_verifier_tightening` demonstrates each negative differential and positive fix.

### 6. Stale Cached Landmarks on Cosigner Removal and Expiry (Sec 6.4.1, 7.4)
- **Cause:** Sec 7.4 caches validated `(log_number, start, end, hash)` tuples with no cosigner provenance or landmark expiry, and Step 11 short-circuits before checking cosigners. Sec 6.4.1 requires `landmark_expiry >= cert.notAfter` for every entry in a landmark.
- **Failure:**
  1. **Forked split-view survival:** When compromised cosigner `W_rogue` is removed, standalone certs signed by `W_rogue` fail Step 12 immediately, yet Step 11 still accepts a forked split-view landmark `[0, 2)` backed only by `{CA, W_rogue}` until the cache is flushed or re-validated against surviving cosigners (`W_honest`'s canonical `[0, 4)` tree).
  2. **Expired landmark retention:** Under a misbehaving or buggy CA violating Sec 6.4.1 (`landmark_expiry < now < cert.notAfter`), retaining expired landmarks lets expired landmark certs pass Step 11 and causes unbounded cache state growth.
- **Proof:** `check_cached_subtree_flush_and_expiry` tests a genuine split-view fork between `W_rogue` and `W_honest`, showing stale acceptance before flush/expiry drop and rejection afterward while keeping `W_honest`.

---

## Run

From the repository root (or inside the problem directory via `python3 poc.py`):

```bash
python3 problems/08-parser-verifier-canonicalization-and-cache/poc.py
```

## Public Fork PR Compare URLs

- Spec & WG Demo (`merkle-tree-certs`): [`pr-05-parser-verifier-tightening`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-05-parser-verifier-tightening)
- Boulder (`trees/proof`): [`pr-02-validate-mtcproof-extensions-and-cosigner-oid`](https://github.com/grittygrease/boulder/compare/main...pr-02-validate-mtcproof-extensions-and-cosigner-oid)
- Boulder (`trees/entry`): [`pr-03-enforce-entry-size-cap-and-null-entry-exts`](https://github.com/grittygrease/boulder/compare/main...pr-03-enforce-entry-size-cap-and-null-entry-exts)
- BoringSSL (`pki/verify_certificate_chain.cc`): [`pr-02-enforce-mtc-entry-cap-and-step2-sigs`](https://github.com/grittygrease/boringssl/compare/main...pr-02-enforce-mtc-entry-cap-and-step2-sigs)
