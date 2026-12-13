# Final WGLC Submission: `draft-ietf-plants-merkle-tree-certs-09`

## 1. Mailing-List Email (`plants@ietf.org`)

```text
Subject: Re: [Plants] WG Last Call: draft-ietf-plants-merkle-tree-certs-09 (Ends 2027-01-18)

Hi all,

Thanks to the authors for getting -09 to WGLC, and sorry for not reading the draft in detail before now. I support the overall design, though I do not think -09 is ready until the four blocking issues below are resolved.

I have also included four non-blocking Security Considerations topics below that merit WG discussion, and will file the remaining narrower editorial and parser items directly on GitHub.

Blocking design, wire-format, and policy issues:

1. CA freezes and cosigner retirement under timestamp = 0

Standalone MTCProof cosignatures require timestamp = 0 (Sections 6.2 and 7.2), which keeps subtree signatures time-independent and cacheable. A wire timestamp would not stop a compromised key from backdating, and it would cause false failures on honest late catch-up signing or re-signing. Because of timestamp = 0, however, Section 7.5's prospective distrust guidance still leaves real operational traps open.

CA freeze (notBefore): Unlike classic CT logs that stamp SCT clock time, MTC witnesses and mirrors do not interpret X.509 validity fields (Section 12.5). Enforcing a freeze at T_freeze via TBSCertificate.validity.notBefore < T_freeze trusts the frozen CA's clock. After T_freeze, the CA logs a new certificate with a backdated notBefore, an honest mirror legitimately cosigns the subtree, and clients accept it.

Shared cosigner retirement: Per-CA maxSerial cannot retire a shared cosigner without freezing every healthy CA using it. Waiting 7 days after shutting down the cosigner also fails unless the relying party knows an upper bound on remaining certificate validity, since 365-day or future-dated 7-day certificates logged before shutdown survive past day 7. Dropping the cosigner early breaks live 7-day certificates.

Section 7.5 (which already compares index-based distrust to [SCTNotAfter]) should explicitly disallow relying solely on TBSCertificate.validity.notBefore to establish pre-distrust issuance, and cover three cases without forcing one procedure on every PKI:

  - Frozen CA: Anchor the freeze to an independently authenticated historical log prefix, not just its length, and set per-CA maxSerial on the active log. If the CA has failed over from earlier logs, bound every earlier accepted log with revoked serial ranges for its tail. Earlier-log serials sit below the active log's base, and Section 5.2's prohibition on appending to older logs binds only an honest CA.

  - Planned shared-cosigner retirement: Wait for expiry only if the relying party can establish a trustworthy upper bound on remaining certificate validity, paired with a per-cosigner notAfter cap so replacement cosigners can still serve longer-lived certificates. Alternatively, transition historical subtrees to replacement cosigners, or cap each retiring cosigner per log at a maximum index (end <= cutoff_end) and reject its signatures on any unlisted or failover log. Index cutoffs may require servers holding live certificates to fetch replacement proofs.

  - Compromised cosigner key: Index cutoffs do not protect against a stolen cosigner key. Working with a malicious CA, the attacker can sign a brand-new forked certificate at any index below cutoff_end (for example, as a 1-leaf subtree [cutoff_end - 1, cutoff_end), which needs no interior hashes to verify). Recovering from key compromise requires immediately removing the key for new verifications, relying on redundant cosigners, and clearing affected cached subtrees.

Across all three cases, Section 7.4 should require flushing or re-validating affected cached trusted subtrees whenever cosigners are removed or CA policies tighten.

2. Tree-construction agility and CosignedSubtree

CosignedSubtree omits any hash or tree-construction identifier, even though Section 5.3.1 states "this signature format" supports tree hashes other than SHA-256 and Section 5.5 allows future extensions for other hashes or tree constructions. Possible motivations include SHA-384 for CNSA 2.0 alignment, SHA3-256 for SHA-2 migration, and SM3 for national PKI profiles.

The cross-hash attack below requires either caID reuse across equal-length hash OIDs or witness/client disagreement on which hash a caID uses. Commissioning a fresh caID changes log_origin and isolates two CAs in normal operation, and Sections 5 and 7.1 associate one hash per CA.

However, the draft does not explicitly forbid reusing a caID under a new CA extension OID. Section 5.3.3 requires a new cosigner ID only for signature key or parameter changes, not tree hash, and out-of-band witnesses can diverge on the same caID.

Single-leaf [k, k+1) attack (Witness W on 32-byte SHA-256, Browser B on 32-byte SHA3-256):
  1. A malicious CA computes X = SHA3-256(0x00 || entry) for an MTCLogEntry, puts X at slot k in its SHA-256 tree, and asks W to cosign [k, k+1).
  2. If W is consistency-only, it hashes only above X with SHA-256 to check consistency, then signs subtree_hash = X under "subtree/v1\n\0" with no hash ID.
  3. Browser B hashes only below X with SHA3-256. Because [k, k+1) is a valid 1-leaf subtree with an empty inclusion proof, B does zero interior hashing and accepts W's signature.

To close this cryptographically before publication, CosignedSubtree needs unambiguous binding to the tree construction rather than relying on implicit CA configuration. Adding an explicit uint16 tree_construction field backed by an IANA registry (starting with SHA-256 and this document's tree and log-entry construction) gives that binding cleanly. Because CosignedSubtree is reconstructed locally, it adds zero bytes to MTCProof. It also covers future hash and entry-encoding changes under a BCP 201 (RFC 7696) registry instead of ad-hoc labels, reducing the need for future signed-format revisions.

As a companion cleanup while updating CosignedSubtree, tighten Section 6.2 from opaque TrustAnchorID<1..2^8-1> to <1..32> (matching Section 7.1 and draft-ietf-tls-trust-anchor-ids-08 Section 4). Using those canonical binary bytes for cosigner_name and log_origin instead of ASCII "oid/1.3.6.1.4.1.<dotted-decimal>" removes OID-to-ASCII conversion from every TLS verifier. It also avoids Section 5.3.1's implementation-defined OID-component bounds when formatting OIDs as ASCII.

3. Self-contained cosignature profile and FIPS 204 ctx

Leaving concrete wire encodings and algorithm parameters to informative references means -09 guarantees no common interoperable profile on its own. Section 5.3.3 assumes relying parties are provisioned out of band with full signature parameters. Yet Cosignature.signature is an opaque byte vector (<0..2^16-1>), and external cosigners carry no sigAlg field.

For example, FIPS 204 parameterizes ML-DSA with an algorithm context string ctx (0-255 bytes, defaulting to empty) and defines pure ML-DSA and HashML-DSA with identical signature lengths. That ctx string is an ML-DSA algorithm parameter rather than an MTC field. RFC 9881 fixes pure ML-DSA with ctx = "" only for PKIX certificates and CRLs, not CosignedSubtree.

Other signature schemes have the same gap. ECDSA can be encoded as ASN.1 DER or raw fixed-width r || s. RFC 8032 similarly defines pure Ed25519 alongside prehashed Ed25519ph with identical 64-byte outputs.

Section 5.3.3 should list the five parameters every cosignature profile must fix:
  - signature scheme and parameter set
  - prehashing mode
  - context string (when supported by the signature scheme)
  - wire byte encoding
  - signed-message format

Because "subtree/v1\n\0" does not start with 0x30 (Section 12.8), it already separates CosignedSubtree from DER SEQUENCE payloads even with empty ctx. The draft should specify at least one complete interoperable profile: pure ML-DSA-44 with empty ctx and raw signature bytes. Under RFC 7696 Section 2.2, it should either state whether support for verifying that profile is mandatory to implement or point to the containing specification that sets interoperability requirements. Keep opaque signature<0..2^16-1> intact on the wire for GREASE, and leave ECDSA and Ed25519 to separate profiles.

4. Mirroring cosigners vs. consistency-only witnesses

Section 12.2 claims transparency comparable to Certificate Transparency (RFC 9162). Yet Section 7.3 sets consistency-checking cosigners as the baseline ("At minimum, these cosigners SHOULD enforce a consistent view of the log"), notes this is insufficient for durable logging, and leaves mirroring cosigners as a MAY.

Specific cosigner roles are left unprescribed (Section 6.3). A consistency-only witness checks only interior Merkle hashes pushed by the CA without seeing raw entries. A mirroring cosigner still does not parse X.509 fields (Section 12.5), but it receives every entry (whether pulled or pushed), hashes HASH(0x00 || entry) itself, and serves the log durably. That provides independent entry availability.

Because a consistency-only witness never verifies or retains raw entries, two core availability and auditability gaps remain:
  - Withheld entries: As Sections 7.5 and 12.2 acknowledge, a CA can get a witness signature over a 32-byte leaf hash and refuse to serve the entry. Monitors see an opaque missing slot for reactive revocation, but the targeted domain never learns it was attacked, missing the draft's subject-visibility goal.
  - 2^46-leaf haystacks: A malicious CA can bury one rogue cert in 2^46 repeated 32-byte leaf hashes (null_entry no-ops or dummy certs), proving that tree to a witness in 46 hashes (about 1.5 KB). That jump exposes CA misbehavior, but sequential monitors cannot download 70 trillion entries (about 281 TB even at 4 bytes per entry) to identify the domain. Even smart monitors trying to prune identical subtrees via binary search fail if the CA withholds interior tiles or varies padding.

A mirroring cosigner constrains haystacks by refusing any tree whose entries it cannot receive and hash, making log bloat costly for the CA and bounded by mirror capacity. Banning or capping null_entry alone does not stop this against a witness, because witnesses never verify leaf preimages.

For deployments seeking CT-comparable transparency, every sufficient cosigner quorum should ensure independent entry availability under the deployment's assumed cosigner fault model (through mirrors or an equivalent mechanism). That applies to both standalone verification (Section 7.2) and trusted subtrees (Section 7.4).

Witness-only deployments still fit lightweight or private PKIs, ideally with per-update tree-size growth bounds. They provide a weaker transparency guarantee, which Section 12.2 should distinguish explicitly.

Non-blocking Security Considerations topics for WG discussion:

  - Accountability and unsigned landmark metadata:
    Section 6.4.4 requires no authenticating cosignatures on landmark-relative certificates (aside from optional GREASE), and Section 7.4 checks only subtree consistency without signing landmark subtrees, numbers, or expiries. Given the certificate data and authenticated inclusion proof, anyone can reconstruct a valid landmark-relative certificate offline without the CA's key.

    Accountability under Section 12.4 therefore relies on holding a CA-signed containing checkpoint plus an inclusion proof, while noting (with Section 10.1.1) that only the latest checkpoint may be retained. That fails if the CA abandons a fork or prunes nodes below minSerial. A delegated client need not receive a CA-signed checkpoint at all.

    Unsigned landmark feeds also let a tampered distributor split valid entries into 1-entry subtrees that pass consistency proofs yet fill the active-landmark cap, evicting real landmarks. Security Considerations should add evidence-retention guidance for delegated and landmark-relative verification. Defining a small domain-separated CA-signed landmark-sequence statement in Section 6.4.3 (0 bytes in MTCProof) would also authenticate landmark feeds and give clients direct CA-signed subtree evidence, though retention of issuance evidence still matters.

  - Update-service trust boundary (Sections 7.2 Step 11 and 7.4):
    A cached trusted-subtree match skips Step 12 cosignature checks completely. Relying parties may delegate those checks to an update service, which the draft compares to shipping root stores or validation software.

    Trusted-subtree distribution differs from release-gated root-store pushes even in browsers that already run automated high-frequency pipelines in their TCB. Because it usually runs a continuous pipeline ingesting untrusted CA and cosigner feeds, compromise enables forgery across every MTC CA within the service's delegated authority with zero stolen keys and zero log entries.

    Security Considerations should document this distinct boundary (update authentication, rollback protection, policy changes, cache invalidation, and provenance) and recommend client-side verification where feasible.

  - Independent checkpoint publication for split-view detection (Sections 5.3.2 and 12.2):
    Monitors catch split views by comparing cosigner full-tree checkpoints and checking append-only consistency across them. Section 5.3.2 makes generating timestamped checkpoints (timestamp != 0) MAY and does not require cosigners to expose commitments outside the CA.

    If a witness returns signatures only to the CA, a malicious CA can embed that witness's timestamp = 0 subtree signature in a dark-fork certificate while suppressing the checkpoint. Security Considerations should state that split-view detection requires cosigner commitments observable independently of the CA.

  - Pruning retention vs. CT temporal sharding (Sections 7.5 and 10.3):
    Section 10.3 compares pruning below minSerial to CT temporal sharding. In CT deployments using temporal sharding, each shard enforces a hard notAfter ceiling and retires only after all certificates expire, so unupdated clients reject them by clock.

    In -09, Section 7.5 describes skipping "long-expired and revoked" entries, yet also allows disregarding revoked entries "even if they are not known to be expired". Likewise, Section 10.3 frames pruning around old, expired entries, but its SHOULD minimum only requires retaining entries until up-to-date clients revoke them.

    If an unexpired entry below minSerial is pruned, older clients holding a stale minSerial may continue accepting it until notAfter (RFC 5280 Section 6.1.3(a)(2)), barring other revocation checks, while newly-started monitors cannot fetch it. The SHOULD retention rule should match that "long-expired and revoked" framing: retain entries (at the CA, a mirror, or a trusted archive) until both minSerial advances and every pruned entry passes notAfter.

I will track the remaining non-blocking items directly as GitHub issues (and a companion PR where helpful) on ietf-plants-wg/merkle-tree-certs rather than crowding this thread:
  - Narrow Security Considerations notes (failover-log monitoring up to maxSerial >> 48, RSA NULL-parameter key linting, and omitted serialNumber entropy).
  - Correctness, grammar, and parser fixes (the Section 4.4.3 empty-tree check, proposed empty null_entry extensions, derived 21-byte CA ID headroom, explicit Section 7.2 parser checks, expired-landmark eviction, and serial/landmark-zero bounds).
  - Two editorial follow-ups (an Appendix C end-to-end wire test vector and tightening Figures 1 and 2 around the delegated update-service boundary).

Happy to split the blocking and discussion items above into separate GitHub issues too if that helps tracking. Once the four blocking issues above are settled, I support advancing the draft.

Best,
Nick

=== [FOR REVIEWERS ONLY: REMOVE BEFORE SENDING -- Planned GitHub Issues & Companion PR Text] ===

Issue A: Failover logs up to maxSerial >> 48 (Sections 6.2 and 12.2.2)

Section 6.2 packs the 16-bit log_number (1..65535) into the top 16 bits of 64-bit serialNumber, so maxSerial >> 48 is the highest failover log a client accepts. Section 12.2.2 already notes far-future logs and recommends bounding log numbers via maxSerial or cosigners.

Without explicit failover activation controls, a rogue CA or key thief can open a hidden high-numbered log (for example, Log 42,000) unseen by monitors watching Log 1. Section 12.2.2 should add the monitor-side corollary: for any accepted range up to maxSerial >> 48 without failover activation controls, monitors must either discover active logs from cosigner feeds or cover every allowed log number.

Issue B: RSA key-size and exponent linting (Section 12.3)

Section 12.3 notes that hashing subjectPublicKeyInfo complicates weak-key studies. It should add a sentence explaining why RSA is hit harder than conventional named elliptic curve keys.

Under RFC 3279 Section 2.3.1, rsaEncryption sets NULL parameters, so modulus size and public exponent live inside the hashed subjectPublicKey bits. RFC 5480 id-ecPublicKey keeps namedCurve visible in subjectPublicKeyAlgorithm.

Issue C: Omitted serialNumber entropy (Sections 5.2.1, 6.2, and 12.1)

MTC derives serialNumber deterministically as (log_number << 48) | index and omits it from TBSCertificateLogEntry. Unlike conventional Web PKI certificates, serial numbers carry no CA-chosen randomness.

Section 12.1 should note that MTC therefore does not automatically inherit Web PKI arguments relying on CA-chosen random serialNumber prefixes (CA/Browser Forum BRs 7.1, RFC 5280 Section 4.1.2.2) against chosen-prefix collisions.

Issue D / Companion PR 1: Correctness and mechanical parser/verifier fixes

  - Empty-tree consistency check (Section 4.4.3 Step 2):
    Under RFC 9162 Section 2.1.1, an empty tree has unique hash MTH({}) = HASH(). Yet Step 1 forces start == end == 0 when n == 0, and Step 2 accepts any root_hash if proof == [] and node_hash == HASH().

    While no certificate can point into an n = 0 tree, Boulder (trees/subtree/subtree.go, VerifyConsistency), Torchwood (CheckSubtree), and BoringSSL (pki/merkle_tree.cc) all follow the -09 wording. Step 2 should require root_hash == HASH() when n == 0, alongside extending Appendix C.1.3 item 6 for n = 0 bogus roots and fixing Appendix B.5's off-by-one step references.

  - Mechanical parser and verifier fixes (Section 7.2):
    Make explicit the 65,535-byte reconstructed MTCLogEntry cap and sorted unique MTCProof extensions. In Step 2, check len(inclusion_proof) % HASH_SIZE == 0 and canonical DER RELATIVE-OID contents octets for cosigner_id.

    Check outer Certificate.signatureAlgorithm in Step 1, and document the 2-byte extensions length prefix in single-pass Step 3. In Step 12, clarify that one invalid recognized cosignature does not fail verification when other valid signatures satisfy policy.

  - Derived identifier budgets, serial bounds, and landmark hygiene:
    Section 5.1 derives log, landmark, and landmark-group Trust Anchor IDs by appending OID components to caID. Appending a 1-byte discriminator, a log number up to 65535 (3 bytes), and a landmark number bounded by log size (7 bytes) takes up to 11 bytes. That leaves a 21-byte CA ID budget for the full single-log ranges, though deployments using smaller bounds need less headroom.

    In Section 7.4, explicitly require evicting expired landmarks from cached trusted subtrees. In Section 8.2.1, align landmark groups (currently M from 0 to L) with Section 5.1 (N >= 1, L >= 1), a minor specification inconsistency since landmark 0 is never active.

    In Sections 5.5 and 7.1, clarify that minSerial > maxSerial revokes all serials. Also note that [maxSerial+1, 2^64) is empty when maxSerial == mtcMaxSerial (2^64 - 1), so fixed-width verifiers should test serial > maxSerial rather than computing maxSerial + 1.

Issue E / Separate PR 2: Proposed empty null_entry extensions (Section 5.2.1)

Require empty extensions (0x0000) on null_entry. Its stated semantics are a no-op, yet the current grammar allows up to 64 KB of extension data. Unless there is an intended use for extensions on null entries, requiring an empty extension vector preserves a simple canonical representation.

Issues F & G: Editorial follow-ups

  - Appendix C: Add one end-to-end wire test vector (TBSCertificateLogEntry -> MTCLogEntry -> CosignedSubtree -> MTCProof -> X.509 certificate).
  - Section 3 (Figures 1 and 2): Label ACME/TLS/monitor/update transports and make the delegated update-service verification boundary explicit.
```

---

## 2. Ready-to-File GitHub Issues & Companion PR Spec (`ietf-plants-wg/merkle-tree-certs`)

Items 1–13 track the non-blocking fixes and narrower Security Considerations issues moved out of the mailing-list email (`TrustAnchorID<1..32>` stays folded into Blocker 2):

| # | Section | Exact Normative / Editorial Edit |
| :--- | :--- | :--- |
| 1 | **Sec 4.4.3 Step 2** (& App B.5, C.1.3 #6) | Add: *"If `n` is 0, check that `root_hash` equals `HASH()` and fail verification otherwise."* (Boulder `trees/subtree/subtree.go`, Torchwood `CheckSubtree`, and BoringSSL `pki/merkle_tree.cc` all follow `-09`.) Extend Appendix C.1.3 item 6 to test `n = 0` bogus roots, and fix the off-by-one step references (Steps 2–8 to Steps 3–9) in Appendix B.5. |
| 2 | **Sec 5.2.1** | Tighten `null_entry` so `extensions` MUST be empty (`0x0000`) when `type` is `null_entry`, preserving a simple canonical no-op representation unless extensions on null entries have an intended use. |
| 3 | **Sec 7.2 Step 2 / 7–9** | Add explicit parser-rejection `MUST`s for: (a) malformed, duplicate, or non-ascending `MTCProof.extensions`, (b) `len(inclusion_proof) % HASH_SIZE != 0`, (c) reconstructed `MTCLogEntry` size `> 65535` bytes, and (d) `cosigner_id` not encoded as 1–32 canonical DER `RELATIVE-OID` contents octets (excluding ASN.1 tag `0x0D` and length). Confirm Step 2 syntax checks run before Step 11 on the landmark path. |
| 4 | **Sec 7.2 Step 1** | Check both `TBSCertificate.signature` and outer `Certificate.signatureAlgorithm` equal `id-alg-mtcProof` with omitted parameters (matching Sec 6.2, since the outer field is not hashed into `TBSCertificateLogEntry`). |
| 5 | **Sec 7.2 Single-Pass Step 3** | Clarify: *"Write the `extensions` vector (including its two-byte length prefix) from the `MTCProof` to the hash."* |
| 6 | **Sec 7.2 Step 12** | Clarify that an invalid signature from a recognized cosigner does not fail verification if other valid signatures satisfy the relying party's policy (preventing malleability-based DoS in non-transcript-bound transports or faulty-cosigner outages in redundant sets, consistent with `MTCProof` malleability in Sec 12.6). |
| 7 | **Sec 5.1 & 7.4** | Note in Sec 5.1 that derived log/landmark/group Trust Anchor IDs add up to 11 bytes (1 B discriminator + 3 B log number up to 65535 + 7 B landmark number bounded by log size), leaving a 21-byte `caID` budget for the full single-log ranges; in Sec 7.4, explicitly require evicting expired landmarks from cached trusted subtrees (cosigner/CA policy cache flushing is covered under Blocker 1). |
| 8 | **Sec 5.1 & Sec 8.2.1** | Align Section 8.2.1 (currently `M` from `0` to `L`) with Section 5.1 (`N >= 1`, `L >= 1`) so landmark groups contain landmark IDs `1 <= M <= L` (minor specification inconsistency since landmark 0 is never active, while wildcard overmatching in `caID.2.{0-}.{0-}` is harmless). |
| 9 | **Sec 5.5 & Sec 7.1** | Clarify that `minSerial > maxSerial` revokes all serial numbers from the CA, and note that `[maxSerial+1, 2^64)` is empty when `maxSerial == mtcMaxSerial` (`2^64 - 1`), so fixed-width verifiers should test `serial > maxSerial` rather than computing `maxSerial + 1`. |
| 10 | **Follow-up Issues (App C & Sec 3)** | (a) Add one non-blocking end-to-end wire test vector (`TBSCertificateLogEntry` -> `MTCLogEntry` -> `CosignedSubtree` -> `MTCProof` -> X.509 cert) in Appendix C; (b) tighten Figures 1 and 2 to label ACME/TLS/monitor/update transports and make the delegated update-service verification boundary explicit. |
| 11 | **Sec 6.2 & Sec 12.2.2** *(GitHub issue)* | Add the monitor-side corollary for failover logs up to `maxSerial >> 48`: without explicit failover activation controls, monitors must either discover active logs from cosigner feeds or cover every allowed log number up to `maxSerial >> 48`. |
| 12 | **Sec 12.3** *(GitHub issue)* | Add one sentence explaining why SPKI hashing hits RSA harder than conventional named elliptic curve keys: under RFC 3279 Section 2.3.1, `rsaEncryption` sets `NULL` parameters (hiding modulus size and exponent inside the hashed `subjectPublicKey` bits), whereas RFC 5480 `id-ecPublicKey` keeps `namedCurve` visible in `subjectPublicKeyAlgorithm`. |
| 13 | **Sec 5.2.1, 6.2 & Sec 12.1** *(GitHub issue)* | Note in Section 12.1 that because MTC derives `serialNumber` deterministically as `(log_number << 48) | index` and omits it from `TBSCertificateLogEntry`, it does not automatically inherit Web PKI arguments relying on CA-chosen random `serialNumber` prefixes (CA/Browser Forum BRs 7.1, RFC 5280 Section 4.1.2.2) against chosen-prefix collisions. |
