# `draft-ietf-plants-merkle-tree-certs-09` Positive & Negative Test Suite Report

Offline local verification covering every finding and nit in `wglc_reply.md`, executed across:
1. **Self-contained Python `draft-09` testbed** (`python3 python-testbed/run_all_pocs.py`): real RFC 8032 Ed25519 signatures, real DER X.509 certificates, simulated Demo MTC CA, push witnesses, pull/push mirrors, update service, fresh/stale relying parties, Chrome CQRP `STATE_FROZEN` verifier, and monitors.
2. **Real open-source Go MTC implementations** (`cd go-real-ca-pocs && go run .`): unmodified upstream packages from **Let's Encrypt Boulder** (`trees/subtree`, `trees/proof`, `trees/entry`, `trees/cosigned`), **FiloSottile Torchwood** (`subtree.go`), the **Official IETF WG Demo CA & Verifier** (`ietf-plants-wg/merkle-tree-certs/demo`, `VersionPlants07` / `-09`), and real NIST **FIPS 204 ML-DSA-44** (`github.com/cloudflare/circl/sign/mldsa/mldsa44`).
3. **7-server live localhost HTTP lab** (`cd live-lab && go run .`): live HTTP CA, Torchwood witness, Boulder service, delegated update service, push mirror, witness B, and monitor pinned to upstream `filippo.io/torchwood@7ab3d24` and `github.com/letsencrypt/boulder@b64f0bc` with Go 1.27 `crypto/mldsa`.

---

## 1. Core Cryptographic & Spec Test Vectors (Python)

| Suite | Result | Details |
| :--- | :--- | :--- |
| RFC 8032 Ed25519 | PASS | 3/3 official vectors (sign, verify, tamper rejection) |
| Appendix C.1 (Accumulated) | PASS | C.1.1 (712), C.1.2 (12,807), C.1.3 (42,893), C.1.4 exact SHA-256 matches |
| Appendix C.2 (Large Subtrees) | PASS | C.2.1 (12/12), C.2.4 (15/15), C.2.2 (24/24), C.2.3 (21/21) |
| DER X.509 & Single-Pass 7.2 | PASS | Single-pass == two-pass == logged leaf hash; OpenSSL DER parse OK |

---

## 2. Python Positive & Negative Suite (16/16 PASS)

| Module | WGLC Mapping | Negative Case (Proves Gap / Differential) | Positive Case (Baseline / Fix Verified) |
| :--- | :--- | :--- | :--- |
| `poc_01_update_service_forgery.py` | #10 (Sec 7.4, 12.4) | Delegated update service injects single-leaf `(log=1, [4242,4243))` (0 sigs, honest log size 0); victim RP accepts `bank.example` with 0 non-repudiable sigs | Local client-side Sec 7.4 consistency verification rejects forged subtree |
| `poc_02_minserial_timebomb.py` | #11 (Sec 7.5, 10.3) | 5-yr cert at `0x0001000000000001` pruned below `minSerial=0x0001000000000005`; late monitor misses it; stale RP (`32473.2`) accepts | Fresh RP (`32473.2.2.1.1`) rejects; bounding `notAfter` below prune horizon closes gap |
| `poc_03_timestamp0_cosigner_cliff.py` | #1 (Sec 5.3.1, 6.2) | Retired `W_old` signs new cert with `timestamp=0` during grace period (accepted); dropping `W_old` breaks live honest cert | Binding subtree cosignatures to a timestamp/epoch allows clean cutoff |
| `poc_04_disjoint_quorum_splitview.py` | #12 (Sec 10.2, 12.2) | 2-of-4 RP accepts conflicting forks (`{W1,W2}` vs `{W3,W4}`); CA-polling monitor misses `victim.example` | Quorum intersection (`3-of-4`) + witness checkpoint gossip blocks split-view |
| `poc_05_stolen_ca_key_witness_vs_mirror.py` | #12 (Sec 7.3, 12.2.2) | Stolen CA key pushes `4 -> 5` to wedge Log 1 at witness and silently activates spare Log 2 `[0,1)` | Pull-based Mirror rejects both (canonical hash mismatch & unconfigured Log 2) |
| `poc_06_cross_hash_witness_confusion.py` | #2 (Sec 5.3.1, 5.5) | Leaf `k=4` uses `SHA3-256` inside SHA-256 tree; SHA-256 witness cosigns `[4,5)`; SHA3-256 RP accepts with 0-hash proof | SHA-256 RP rejects; binding hash algorithm / separate label prevents confusion |
| `poc_07_entry_size_and_ext_differential.py` | #5 (Sec 5.2.1, 7.2) | `65,643` B entry (`>65,535`) & unordered/dup exts `(0xF002,0xF001,0xF001)` accepted by literal single-pass RP, rejected by strict monitor (`0` observed) | Hardened RP (`strict_section_521=True`) rejects both |
| `poc_08_consistency_n0_bug.py` | #4 (Sec 4.4.3 Step 2) | `verify_consistency(0, 0, 0, [], HASH(""), 0xde*32)` returns `True`, wedging witness on subsequent `0 -> 1` push | Checking `root_hash == HASH("")` when `n == 0` blocks bogus root and lets `0 -> 1` succeed |
| `poc_09_null_entry_haystack.py` | Sec 5.2.1, 5.4 | `2^46`-leaf `null_entry` tree hides cert at `0x2a7f19c34d81` in `46` hashes (`0.036 ms`), witness accepts `1,472` B proof, RP accepts | Mirror-backed durability / density bounds detect unserved null-entry flooding |
| `poc_10_unsigned_landmark_slot_exhaustion.py` | Sec 6.4.2, 7.4 | `169` bogus 1-entry subtrees pass real Sec 4.4.3 consistency proofs and evict real landmark `500` | Untampered/authenticated landmark feed accepts honest landmark cert `500` |
| `poc_11_chrome_frozen_notbefore_bypass.py` | #1, #12 (CQRP / push-mirror) | Chrome `STATE_FROZEN` `notBefore` check bypassed by backdating `notBefore < T_freeze`; push-mirror failover Log 2 hijacked silently | Real cosignature timestamp blocks backdating; full-range mirror monitor detects Log 2 |
| `poc_12_protocol_encoding_and_canonicalization.py` | #5, #6, Nits 1 & 3 | (12A) Single-pass Step 3 without 2-byte `extensions` length prefix breaks valid certs; (12B) Step-11 deferred `signatures` parser accepts misordered landmark sigs; (12C) non-minimal `0x80` `RELATIVE-OID` bypasses 2-of-2 quorum with 1 witness, and 64 B TAI expands to `271` B (`>255` B); (12D) bad recognized `W3` sig triggers strict-vs-ignore differential, outer `signatureAlgorithm` mismatch passes literal Step 1; (12E) `null_entry` accepts 4 KB exts, `uint64(mtcMaxSerial+1)` wraps to `0`, and `index = 2^48-1` is unprovable | (12A) 2-byte prefix matches leaf hash; (12B) strict Step 2 rejects; (12C) canonical DER rejects `0x80`, 32 B TAI fits (`143` B <= `255` B); (12D) clean cert passes both, full alg check rejects mismatch; (12E) canonical `null_entry` = 4 B, `serial > maxSerial` & `index <= 2^48-2` work cleanly |
| `poc_13_subordinate_ca_and_dos_bounds.py` | #8 (Sec 6.2, 7.2, 12.9) | (13A) Logged `cA=TRUE` intermediate signs off-log `secret-victim.example` accepted by generic RFC 5280 verifier (`0` monitor hits); (13B) 64 bogus recognized cosignatures trigger 64 wasted checks in uncapped verifier | (13A) Rejecting `cA=TRUE` under MTC CA blocks off-log leaf while accepting honest `cA=FALSE` MTC; (13B) CA-first + failed-check cap cuts attack work from 64 to 1 (valid cert takes 2 checks) |
| `poc_14_cached_subtree_flush_and_ctx_encoding.py` | #1, #3, #7 (Sec 5.3.1, 5.3.3, 7.4) | (14A) Removing `W_rogue` rejects standalone `[0,1)` but cached landmark `[0,2)` stays accepted via Step 11; (14B) FIPS 204 `ctx=""` vs `"mtc-subtree/v1"` fails interop, and `CosignedSubtree` rejects `timestamp > 0` on `[2,4)` | (14A) Flushing & re-validating rejects `W_rogue` landmark and retains `W_honest` landmark; (14B) matching `ctx` passes and distinct domain labels allow timestamped subtrees |
| `poc_15_spki_collision_and_pq_multitarget.py` | #9, #13 (Sec 4, 12.1, 12.3, 12.6, 12.8) | (15A) 32-bit toy-hash collision between equal-length DER RSA-2048 SPKIs (`e=65537` vs `e=3`, identical `rsaEncryption`+`NULL`) swaps key with identical `MTCProof`; (15B) unkeyed 20-bit multi-target search across `T=512` targets forges signatureless cert in `2,226` evals (vs `1,048,576` single-target) | (15A) Real SHA-256 rejects swapped SPKI; (15B) XMSS/LMS-style per-node addressing blocks cross-target transfer; (15C) confirms `"subtree/v1\n\0"` non-DER (`118 > 117`), `SPKI` starts with `0x30`, tagless `tbs_cert_entry_data` decodes unambiguously |
| `poc_16_underspecified_adversarial_suite.py` | U1–U11 (all underspecified rules) | (U1) 365-day cert survives 10 days past honest mirror rotation + compromised mirror backdates even hypothetical wire timestamp; (U2) BLAKE2s-256 RP accepts SHA-256 witness over generic `"subtree/v1\n\0"`; (U3) Ed25519 vs Ed25519ph mismatch + 0-byte sig parses; (U4) withheld Witness B checkpoint blinds monitor; (U5) Log 42000 hidden from `1..10` monitor under `mtcMaxSerial`; (U6) 0-sig landmark cert unprovable alone after CA fork; (U7) DER TLV `0x0d` `cosigner_id` silently ignored; (U8) Sec 5.1 `N,L>=1` vs Sec 8.2.1 `0` range mismatch; (U9) `minSerial > maxSerial` revoke-all vs parse error; (U10) expired landmark still accepted by Sec 7.4 cache; (U11) 33-byte `inclusion_proof` raw u16 framing | Every underspecified case paired with exact clarified/hardened check (`subtree-blake2s/v1\n\0` blocks cross-hash, independent witness publication catches fork, archived CA checkpoint proves issuance, contents octets verify, dropping expired landmarks rejects, mod-32 parser rejects 33 B) |

---

## 3. Real Open-Source Go MTC Demo CA & Library Suite (26/26 PASS)

Executed via `cd go-real-ca-pocs && go run .`:

| Target | Case | Result | Observed Output |
| :--- | :--- | :--- | :--- |
| **Let's Encrypt Boulder** (`trees/subtree`) | POS: `VerifyConsistency(0,1,1)` | PASS | `good=true`, `tampered=false` |
| **Let's Encrypt Boulder** (`trees/subtree`) | NEG [WGLC #4]: `VerifyConsistency(0,0,0)` with `0xde*32` | PASS | `accepted=true` (reproduces Sec 4.4.3 Step 2 bug) |
| **Let's Encrypt Boulder** (`trees/proof`) | POS: `UnmarshalMTCProof` canonical + misordered sigs | PASS | Round-trips 2 sigs; rejects `0x02` before `0x01` (`cosigner IDs not ordered`) |
| **Let's Encrypt Boulder** (`trees/proof`) | NEG [WGLC #5]: `UnmarshalMTCProof` unordered+dup exts | PASS | `err=<nil>`, `extBytes=15` (accepts `0xF002, 0xF001, 0xF001`) |
| **Let's Encrypt Boulder** (`trees/entry`) | POS: `UnmarshalMTCLE` canonical `null_entry` & non-empty body | PASS | Accepts `00 00 00 00`; rejects trailing body (`null_entry with non-empty value`) |
| **Let's Encrypt Boulder** (`trees/entry`) | NEG [WGLC Nit 1]: `UnmarshalMTCLE` 4 KB-ext `null_entry` | PASS | `err=<nil>`, `totalBytes=4104` |
| **Let's Encrypt Boulder** (`trees/entry`) | NEG [WGLC #5]: `UnmarshalMTCLE` `66,000` B (`>65,535`) entry | PASS | `err=<nil>`, `totalBytes=66000` |
| **Let's Encrypt Boulder** (`trees/cosigned`) | POS/NEG [WGLC #1]: `Subtree.Marshal` on `[4,8)` | PASS | `ts=0` succeeds; `ts>0` errors (`timestamp ... requires start 0, got 4`) |
| **FiloSottile Torchwood** (`subtree.go`) | POS: `CheckSubtree(n=1)` | PASS | Valid passes (`<nil>`); bogus root rejected (`invalid transparency proof`) |
| **FiloSottile Torchwood** (`subtree.go`) | NEG [WGLC #4]: `CheckSubtree(n=0)` with `0xde*32` | PASS | `err=<nil>` (`ACCEPTED=true`) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | POS: Generated valid standalone & landmark-relative certs | PASS | Both pass `VerifyMTCProof` (`trustedSubtree=true`) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #5]: `65,626` B (`>65,535`) `MTCLogEntry` | PASS | `VerifyMTCProof` returns `err=<nil>` (accepted) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #5]: Non-minimal `0x80` `RELATIVE-OID` `cosigner_id` | PASS | `parseMTCProof` returns `err=<nil>`, `parsedSigs=3` |
| **Official IETF WG Demo CA** (`VersionPlants07`) | POS/NEG [WGLC #5]: `64` B vs `32` B `TrustAnchorID` in `cosignedMessage` | PASS | `64` B fails (`pending child length 271 exceeds 1-byte length prefix`); `32` B succeeds |
| **Official IETF WG Demo CA** (`VersionPlants07`) | POS/DIFF [WGLC #5]: Misordered `signatures` on landmark cert | PASS | WG Demo rejects in Step 2 (contrast: BoringSSL skips `signatures` in Step 11) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #6]: Corrupted recognized `W2` sig alongside valid `{CA, W1}` | PASS | `VerifyMTCProof` returns `err=<nil>`, `nonFatalVerifyErrors=1` |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #8]: Subordinate CA (`BasicConstraints cA=TRUE`) | PASS | `IsCA=true`, `VerifyMTCProof` returns `err=<nil>` |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #1]: `cosignedMessage` with `timestamp > 0` on `[4,8)` | PASS | Rejected (`only a checkpoint cosignature, with start zero, has a timestamp`) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [WGLC #7]: Cached landmark `[0,3)` after cosigner policy change | PASS | Standalone `[0,1)` rejected; cached landmark `[0,3)` still accepted via Step 11 |
| **Real FIPS 204 ML-DSA-44** (`circl/mldsa44`) | POS/NEG [WGLC #3]: `ctx=""` vs `ctx="mtc-subtree/v1"` over WG Demo `CosignedSubtree` | PASS | `verify(ctx="")=true`, `verify(ctx="mtc-subtree/v1")=false` (`2,420`-byte signature) |
| **Official IETF WG Demo CA** (`crypto/ecdsa`) | POS/NEG [U3]: ECDSA P-256 ASN.1 DER (`71` B) vs valid IEEE P1363 `r \|\| s` (`64` B) | PASS | DER passes (`<nil>`); mathematically valid P1363 `r \|\| s` fails (`cosigner policy not satisfied`) |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [U7]: `cosigner_id` wrapped in DER `RELATIVE-OID` TLV (`0x0d len ...`) | PASS | `ParseMTCProof` accepts (`sigs=2`); `VerifyMTCProof` silently ignores valid `W1` sig |
| **Official IETF WG Demo CA** (`VersionPlants07`) | NEG [U9]: `minSerial > maxSerial` (`500 > 100`) in `MTCCertificationAuthority` | PASS | `Policy.AddCA` accepts (`<nil>`); `VerifyMTCProof` revokes all (`range [0, 281474976711155]`) |
| **Let's Encrypt Boulder** (`trees/proof`) | POS [U11]: 33-byte `inclusion_proof` (`33 % 32 != 0`) | PASS | `UnmarshalMTCProof` rejects (`malformed hash`), unlike `-09` omitting explicit mod-`HASH_SIZE` |
| **Boulder & Official WG Demo CA** | NEG [U3]: 0-byte `Cosignature.signature` under `<0..2^16-1>` | PASS | Both Boulder and WG Demo accept `sigLen=0` inside `MTCProof` |
