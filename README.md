# Merkle Tree Certificates (`draft-ietf-plants-merkle-tree-certs-09`): Review, PoCs & Live Lab

Offline cryptographic, wire-encoding, and interoperability review of `draft-ietf-plants-merkle-tree-certs-09`, accompanied by runnable testbeds, a 7-server localhost HTTP lab against upstream codebases, and 12 one-commit PR branches across four public forks.

All testing is strictly local and offline (no external CAs or services are contacted).

## Repository Layout

- [`problems/`](problems/): **8 standalone problem modules (`01` through `08`)**, one per WGLC design issue, Security Considerations gap, and companion PR group. Each directory has its own technical `README.md` (with RFC/`draft-09` root causes and step-by-step walkthroughs) and a standalone runnable PoC (`poc.py` or `go run .`) testing both negative (attack/failure) and positive (remediated) paths.
- [`live-lab/`](live-lab/main.go): Go 1.27 harness that stands up 7 localhost HTTP services (`127.0.0.1` ephemeral ports) wrapping unmodified upstream `filippo.io/torchwood@7ab3d24` and `github.com/letsencrypt/boulder@b64f0bc` with real FIPS 204 ML-DSA-44 (`crypto/mldsa`), ECDSA P-256, and Ed25519 keys, running 8 live UNPATCHED vs. PATCHED exploit checks.
- [`python-testbed/`](python-testbed/run_all_pocs.py): Zero-dependency Python 3.12 implementation of `draft-09`, verifying official RFC 8032 Ed25519 and Appendix C.1/C.2 test vectors plus 16 positive/negative PoC suites (`poc_01` through `poc_16`).
- [`go-real-ca-pocs/`](go-real-ca-pocs/main.go): 26-check Go suite exercising unmodified upstream packages from Let's Encrypt Boulder, FiloSottile Torchwood, the Official IETF WG Demo CA (`VersionPlants07` / `-09`), real FIPS 204 ML-DSA-44, and ECDSA P-256.
- [`docs/wglc_reply.md`](docs/wglc_reply.md): WGLC mailing-list review draft for `plants@ietf.org` and companion GitHub PR summary.
- [`docs/pr_branches_and_exploits.md`](docs/pr_branches_and_exploits.md): Full 12-branch manifest, filing-order split, and live HTTP exploit traces.
- [`docs/poc_report.md`](docs/poc_report.md): Consolidated test vector and PoC summary table.
- [`docs/mtc_diagrams.md`](docs/mtc_diagrams.md): Covering-subtree, delivery trust-boundary, and wire-anatomy diagrams (Mermaid + ASCII).

## Dedicated Per-Problem Modules (`problems/01`..`08`)

| # | Problem & Dedicated Module | Core Mechanism Tested | Standalone Run Command |
| :--- | :--- | :--- | :--- |
| 01 | [`01-cosigner-retirement-timestamp0`](problems/01-cosigner-retirement-timestamp0/README.md) | `timestamp = 0` subtree sigs do not age; `notBefore` backdating, shared-cosigner retirement, compromised-key equivocation, and Sec 7.4 cache flush | `cd problems/01-cosigner-retirement-timestamp0 && python3 poc.py` |
| 02 | [`02-hash-agility-cosigned-subtree`](problems/02-hash-agility-cosigned-subtree/README.md) | Unlabeled `"subtree/v1\n\0"` `[k, k+1)` cross-hash witness confusion, `uint16 tree_construction` + binary `TrustAnchorID<1..32>` fix, and omitted random `serialNumber` | `cd problems/02-hash-agility-cosigned-subtree && python3 poc.py` |
| 03 | [`03-sig-profiles-wire-encoding-ctx`](problems/03-sig-profiles-wire-encoding-ctx/README.md) | Unspecified FIPS 204 `ctx`, ECDSA DER vs. P1363, Ed25519 pure vs. `Ed25519ph`, and GREASE `<0..2^16-1>` | `cd problems/03-sig-profiles-wire-encoding-ctx && go run .` |
| 04 | [`04-witness-vs-mirror-and-failover-logs`](problems/04-witness-vs-mirror-and-failover-logs/README.md) | Consistency-only witnesses vs. mirroring cosigners (pulled or pushed), withheld checkpoints, `2^46` haystacks (including binary-search pruning limits), and failover logs up to `maxSerial >> 48` | `cd problems/04-witness-vs-mirror-and-failover-logs && python3 poc.py` |
| 05 | [`05-update-service-tcb-and-nonrepudiation`](problems/05-update-service-tcb-and-nonrepudiation/README.md) | Delegated trusted-subtree distribution TCB, unsigned landmark feed splitting + CA-signed landmark statements, and 0-signature cert accountability | `cd problems/05-update-service-tcb-and-nonrepudiation && python3 poc.py` |
| 06 | [`06-minserial-pruning-and-rsa-linting`](problems/06-minserial-pruning-and-rsa-linting/README.md) | `minSerial` pruning vs. stale RPs / newly-started monitors, and `rsaEncryption` `NULL` params hiding modulus/exponent | `cd problems/06-minserial-pruning-and-rsa-linting && python3 poc.py` |
| 07 | [`07-consistency-n0-empty-tree-bug`](problems/07-consistency-n0-empty-tree-bug/README.md) | Sec 4.4.3 Step 2 accepts any `root_hash` when `n == 0` (executed against unmodified upstream Torchwood & Boulder) | `cd problems/07-consistency-n0-empty-tree-bug && go run .` |
| 08 | [`08-parser-verifier-canonicalization-and-cache`](problems/08-parser-verifier-canonicalization-and-cache/README.md) | 65,535 B entry cap, `null_entry` `0x0000` tightening, `RELATIVE-OID` `cosigner_id`, derived `TrustAnchorID` 32 B headroom, Step 2/11 ordering, single-pass prefix, serial bounds, and Sec 7.4 expiry/cache checks | `cd problems/08-parser-verifier-canonicalization-and-cache && python3 poc.py` |

## Quickstart

```bash
# 0. Run all 8 standalone per-problem modules (Python 3.12 + Go 1.27, 8/8 PASS)
for d in problems/01-* problems/02-* problems/04-* problems/05-* problems/06-* problems/08-*; do (cd "$d" && python3 poc.py); done
for d in problems/03-* problems/07-*; do (cd "$d" && go run .); done

# 1. Run the 7-server localhost HTTP exploit & patch lab (Go 1.27, 8/8 PASS)
cd live-lab && go run .

# 2. Run the Python draft-09 vectors & 16-PoC suite (Python 3.12, 16/16 PASS)
python3 python-testbed/run_all_pocs.py

# 3. Run the 26-check Go real-CA & library differential suite (Go 1.26+, 26/26 PASS)
cd go-real-ca-pocs && go run .
```

## Public One-Commit PR Branches (Staged on Forks, No PRs Opened)

### `ietf-plants-wg/merkle-tree-certs` (`grittygrease/merkle-tree-certs`)
1. [`pr-01-fix-consistency-n0`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-01-fix-consistency-n0): Fix Sec 4.4.3 Step 2 (`root_hash == HASH()` when `n == 0`), App C.1.3 item 6, and add `VerifySubtreeConsistencyProof` + tests in `demo/`.
2. [`pr-02-hash-agility-subtree-label`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-02-hash-agility-subtree-label): Bind `"subtree/v1\n\0"` strictly to SHA-256 in Sec 5.3.1/5.5 and add cross-hash label separation test.
3. [`pr-03-sig-profiles-fips204-ctx`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-03-sig-profiles-fips204-ctx): Normatively specify `Cosignature.signature` wire encodings and FIPS 204 `ctx` in Sec 5.3.3 (pure ML-DSA `ctx=""`, ECDSA DER, pure Ed25519) + demo tests.
4. [`pr-04-cosigner-retirement-and-seccons`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-04-cosigner-retirement-and-seccons): Ban `TBSCertificate.notBefore` cosigner cutoffs in Sec 7.5, specify retirement paths, and tighten Sec 10.3 & Sec 12 Security Considerations.
5. [`pr-05-parser-verifier-tightening`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-05-parser-verifier-tightening): Tighten Sec 5.2.1 (`null_entry`), Sec 6.2/7.2 (65,535 B cap, extensions, `inclusion_proof % HASH_SIZE`, canonical 1-32 B `RELATIVE-OID` `cosigner_id`, Step 2 before Step 11, single-pass 2-byte extensions prefix), Sec 7.4 (flush cached subtrees & drop expired landmarks), and Sec 5.5/7.1/8.2.1 + `demo/` fixes and tests.
6. [`pr-06-e2e-wire-test-vector-and-diagrams`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-06-e2e-wire-test-vector-and-diagrams): Add deterministic SHA-256/Ed25519 end-to-end wire vector in Appendix C (verified in `demo/vectors_test.go`) and tighten Figures 1 & 2.

### `letsencrypt/boulder` (`grittygrease/boulder`)
1. [`pr-01-fix-consistency-n0`](https://github.com/grittygrease/boulder/compare/main...pr-01-fix-consistency-n0): Fix `VerifyConsistency` in `trees/subtree` for `n == 0` (depends on spec `pr-01`).
2. [`pr-02-validate-mtcproof-extensions-and-cosigner-oid`](https://github.com/grittygrease/boulder/compare/main...pr-02-validate-mtcproof-extensions-and-cosigner-oid): Validate `MTCProof.extensions` TLV/order and canonical 1-32 B `RELATIVE-OID` `cosigner_id` in `trees/proof` (fixes existing `-09` violation + `proof_test.go` u16/u24 vectors).
3. [`pr-03-enforce-entry-size-cap-and-null-entry-exts`](https://github.com/grittygrease/boulder/compare/main...pr-03-enforce-entry-size-cap-and-null-entry-exts): Enforce 65,535-byte `MTCLogEntry` cap (existing `-09` requirement) and empty `null_entry` extensions (spec `pr-05`) in `trees/entry`.

### `FiloSottile/torchwood` (`grittygrease/torchwood`)
1. [`pr-01-fix-checksubtree-n0`](https://github.com/grittygrease/torchwood/compare/main...pr-01-fix-checksubtree-n0): Reject forged `th != emptyHash` when `t == 0` in `CheckSubtree` + regression test (depends on spec `pr-01`).

### `google/boringssl` (`grittygrease/boringssl`)
1. [`pr-01-fix-consistency-n0`](https://github.com/grittygrease/boringssl/compare/main...pr-01-fix-consistency-n0): Reject forged `root_hash` when `n == 0` in `pki/merkle_tree.cc` + unit test (depends on spec `pr-01`).
2. [`pr-02-enforce-mtc-entry-cap-and-step2-sigs`](https://github.com/grittygrease/boringssl/compare/main...pr-02-enforce-mtc-entry-cap-and-step2-sigs): Enforce 65,535-byte `MTCLogEntry` cap, `inclusion_proof % 32 == 0`, and Step 2 `MTCProof.signatures` validation before Step 11 in `pki/verify_certificate_chain.cc` (fixes existing `-09` violations).
