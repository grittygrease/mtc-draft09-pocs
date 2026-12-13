# WGLC Security Considerations #3: Update-Service Trust & Non-Repudiation

## Draft-09 Cause (Sections 6.4, 7.2, 7.4, 12, and 12.4)

`draft-ietf-plants-merkle-tree-certs-09` uses a two-channel design so relying parties can validate signatureless landmark-relative certificates against cached trusted subtrees updated on a landmark cadence (`ceil(7d / 1h) + 1 = 169` active landmarks, up to 338 subtrees, in Section 6.4.2). Two intentional design trade-offs and one unauthenticated-feed edge case require explicit trust-boundary and archival documentation:

1. **Automated hourly trusted-subtree distribution pipeline vs. rare root-store updates (Section 7.2 Step 11, Section 7.4 para 7, Section 12):** Under Section 7.2 Step 11, a cache hit against a trusted subtree bypasses Step 12 cosignature verification entirely. Section 7.4 para 7 allows relying parties to delegate cosigner-policy and consistency verification to an application update service, placing that service inside both the authenticity (Section 12.1) and transparency (Section 12.2) trust boundaries. Section 7.4 equates delegated subtree delivery with shipping root stores or validation software, yet trusted-subtree distribution runs on an automated hourly cadence ingesting untrusted CA and cosigner feeds rather than infrequent, release-gated, publicly auditable root-store updates. Reusing a root-store signing key exposes it to continuous online signing, while a separate online update-service key still permits silent forgery across every MTC CA with zero log entries.
2. **Unsigned landmark metadata over an unauthenticated feed (Section 6.4.2, Section 6.4.3, Section 7.4):** Section 6.4.3 leaves landmark publishing transport to relying-party policy. When a feed is unauthenticated, Section 7.4 verifies each subtree's Section 4.4.3 consistency proof against a cosigned reference checkpoint while landmark sequence numbers and subtree range bounds remain unsigned. Because Section 7.4 instructs relying parties exceeding the active-landmark bound (`169` for a 7-day window at 1-hour cadence) to discard the newest active landmarks, a tampered feed can split entries into 1-entry subtrees that all pass consistency proofs and evict real landmarks (an availability failure under Section 6.4.1; fake high landmark numbers can also disrupt Section 8.2.1 negotiation until TAI recovery; this feed-splitting availability issue is not currently raised in `wglc_reply.md`). Authenticating landmark-sequence metadata `(log_id, landmark_number, tree_size, expiry, subtrees)` via authenticated update transport or a domain-separated signature (never reusing `CosignedSubtree`, which omits `landmark_number` and `expiry` and is already published at sub-landmark cadence with `timestamp=0` under Section 6.3 Step 3) prevents this attack.
3. **Transferable CA-issuance evidence for 0-signature landmark certificates (Section 6.4.4, Section 7.4, Section 12.4):** Section 6.4.4 omits all cosignatures from landmark-relative certificates, and Section 7.4 does not require CAs to sign landmark subtrees directly, only consistent checkpoints. Anyone can assemble a 0-signature landmark certificate offline, so unlike a directly signed X.509 certificate or an MTC standalone certificate (Section 6.3), the wire certificate binds nothing to the CA key on its own. Section 12.4 assumes the CA's latest signed checkpoint plus an RFC 9162 inclusion proof suffices for accountability, but a forked checkpoint omits the subtree, and pruning expired entries and interior hash tiles below `minSerial` (Sections 7.5 and 10.3, retaining only completed left peaks such as `H[0, 4)` to advance to `size = 8` while deleting `H[2, 4)`) removes the sibling hashes needed to link an older landmark subtree to the latest root. Moreover, a delegated relying party (Section 7.4 para 7) never receives `cp_containing`, so without update-service archiving it cannot distinguish a CA fork from an update-service forgery.

## Attack and Failure Mechanics Step by Step

1. **Delegated update-service subtree injection:**
   - The honest CA log for `log_number = 1` is empty (`size = 0`).
   - A compromised update service constructs `(log=1, [4242, 4243))` over an attacker leaf certificate for `bank.example` and pushes that `TrustedSubtree` to the delegated relying party.
   - The attacker serves the leaf certificate with `MTCProof(start=4242, end=4243, inclusion_proof=[], signatures=[])`. Step 11 matches the cached subtree and skips Step 12, so the delegated relying party accepts `bank.example` with zero CA or witness signatures.
   - Local Section 7.4 verification against the honest CA and witness checkpoint rejects `[4242, 4243)` immediately (`end > ref_size`).
2. **Unsigned landmark feed slot exhaustion:**
   - The honest CA logs 1,000 entries, cosigns a checkpoint (`size = 1000`), and allocates an honest landmark covering `[0, 1000)` (`[0, 512)`, `[512, 1000)`), issuing a 0-signature landmark certificate for entry 500.
   - Over an unauthenticated feed, tampering prepends 169 valid-consistency 1-entry subtrees `[0, 1)..[168, 169)` ahead of the remaining range `[169, 1000)` covering entry 500.
   - All 169 bogus 1-entry subtrees pass Section 4.4.3 consistency proofs against the cosigned checkpoint. A relying party with the Section 6.4.2 169-landmark cap fills all 169 active slots, discards the honest landmark covering entry 500, and rejects the legitimate certificate.
   - Enforcing a domain-separated CA landmark-sequence signature (`"landmark-seq/v1\n\x00"`) inside the relying party blocks both standalone `CosignedSubtree(timestamp=0)` replays and unsigned split feeds while accepting the genuine landmark for entry 500.
3. **Non-repudiation loss and recovery:**
   - The CA logs 4 entries, signs containing checkpoint `[0, 4)`, and issues a 0-signature landmark certificate for entry 1 relative to `[0, 2)`.
   - After the CA either publishes a conflicting forked checkpoint or advances `minSerial` to index 4 and prunes interior tiles below `minSerial` (retaining `H[0, 4)` and `[4, 8)` while deleting `H[2, 4)`), an auditor holding only `cert` (`0` signatures) and the retained latest checkpoint cannot verify CA issuance.
   - Archiving the CA-signed containing checkpoint (`size = 4`) together with the Section 4.4.3 consistency proof from `[0, 2)` to `[0, 4)` lets any auditor verify leaf inclusion, subtree consistency, and the CA's Ed25519 signature.

## What the Code Proves

`poc.py` executes three deterministic negative/positive pairs using `python-testbed` (`LocalCA` keeps full in-memory nodes, so Mode B models tile deletion below `minSerial` with an explicit pruned tile store retaining only `H[0, 4)` and `H[4, 8)` while deleting `H[2, 4)`):

1. **Case 1 (Delegated Update-Service TCB):**
   - *Negative 1:* Delegated RP accepts `bank.example` at `(log=1, [4242, 4243))` with `0` signatures while honest CA log size is `0`.
   - *Positive 1:* Local Section 7.4 consistency verification against the CA+witness checkpoint rejects `(4242, 4243)` and the local RP rejects `bank.example`.
2. **Case 2 (Unsigned Landmark Feed Slot Exhaustion):**
   - *Negative 2:* 169 bogus 1-entry subtrees all pass Section 4.4.3 consistency proofs against the size-1000 checkpoint, exhaust the Section 6.4.2 169-landmark cap, and cause the victim RP to reject honest landmark cert 500.
   - *Positive 2:* `rp_honest` enforces `ingest_authenticated_landmark_feed` with `"landmark-seq/v1\n\x00"`, rejecting both a standalone `CosignedSubtree(timestamp=0)` signature replay and the split feed, while accepting the signed `[0, 1000)` landmark and cert 500.
3. **Case 3 (0-Signature Landmark Non-Repudiation):**
   - *Negative 3:* Third-party auditor fails to prove CA issuance of a 0-signature landmark cert after either CA forking or pruning `H[2, 4)` below `minSerial` when only the latest checkpoint is retained.
   - *Positive 3:* Archiving the CA-signed containing checkpoint plus Section 4.4.3 consistency proof restores non-repudiation across both fork and prune scenarios.

## Run

```bash
python3 problems/05-update-service-tcb-and-nonrepudiation/poc.py
```

## Fix PRs

- Spec PR branch (`ietf-plants-wg/merkle-tree-certs` fork, Security Considerations & Sec 7.5/10.3/12): [`pr-04-cosigner-retirement-and-seccons`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-04-cosigner-retirement-and-seccons)
- Spec PR branch (`ietf-plants-wg/merkle-tree-certs` fork, Figures 1 & 2 delegated update-service trust boundary & e2e vector): [`pr-06-e2e-wire-test-vector-and-diagrams`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-06-e2e-wire-test-vector-and-diagrams)
