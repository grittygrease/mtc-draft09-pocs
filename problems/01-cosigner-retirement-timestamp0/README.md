# WGLC Issue #1: Cosigner Retirement & CA Freeze Under `timestamp = 0`

Spec sections: `draft-ietf-plants-merkle-tree-certs-09` Sections 5.2.1, 5.3.1, 5.3.2, 6.2, 7.2 (Step 12.2), 7.4, and 7.5.

## 1. Exact Draft-09 Cause

In `draft-09`:

- **Section 5.3.1** defines `CosignedSubtree` with a `uint64 timestamp` field, reserving non-zero timestamps for complete checkpoints (`start == 0` and `end ==` largest observed consistent tree). When `timestamp == 0`, no statement is made about signing time or largest observed tree.
- **Section 6.2** and **Section 7.2 Step 12.2** mandate that `CosignedSubtree.timestamp` inside `MTCProof.signatures` MUST be `0`.
- **Sections 5.2.1, 5.3.2, and 7.2** place `TBSCertificate.validity` (`notBefore` and `notAfter`) under CA control inside `TBSCertificateLogEntry`, while cosigners verify only append-only Merkle consistency and do not enforce leaf validity bounds.

Because standalone proofs carry `timestamp = 0`, relying parties have no cosigner-attested signing time inside `MTCProof`. Evaluating a CA freeze or cosigner retirement against `TBSCertificate.notBefore` trusts a CA-controlled field, while relying on stop-signing plus an unverified nominal lifetime fails whenever over-long or future-dated certificates exist.

## 2. Attack and Failure Modes Step by Step

1. **Frozen CA `notBefore` backdating bypass against an active mirror (Negative 1):**
   1. A relying party freezes a CA at `T_freeze` and evaluates the freeze against `TBSCertificate.notBefore < T_freeze` because `MTCProof` carries `timestamp = 0`.
   2. After `T_freeze`, the CA appends a new leaf at index 1 with `TBSCertificate.notBefore` backdated to `T_freeze - 600`.
   3. An active consistency-only mirror (for example, one still serving other relying parties or unaware of the local RP freeze) legitimately cosigns subtree `[0, 2)` with `timestamp = 0`, and `parsed.not_before < T_freeze` passes.

2. **Natural-expiry rotation bypass and early-drop cliff (Negative 2):**
   1. Sixty seconds before an honest mirror stops signing at `T_rotate`, a CA logs a normal 7-day certificate alongside a 365-day certificate (or a future-dated 7-day certificate whose `notBefore` is `T_issue + 30d`) into Log 1.
   2. Because the mirror checks only tree consistency, it cosigns `[0, 3)` with `timestamp = 0`.
   3. Unupdated relying parties relying on stop-signing plus natural expiry still accept the 365-day certificate at `T_rotate + 10 days` after the normal 7-day certificate has expired; mixed-lifetime deployments face an availability cliff if they drop the retiring cosigner before all pre-rotation certificates expire.

3. **Why a wire `timestamp` break does not solve this (Negative 3 and catch-up signing):**
   1. A compromised or acquired cosigner key can sign an arbitrary past `timestamp < T_freeze` in a hypothetical `subtree-ts/v1` format, bypassing any `ts < T_freeze` cutoff.
   2. Conversely, honest catch-up signing, batching, or re-signing of an older pre-freeze subtree `[0, 1)` after `T_freeze` records a signature time `t_attack > T_freeze`. A wire-timestamp cutoff falsely rejects that pre-freeze entry because signature production time is not issuance time.

## 3. What `poc.py` Proves

`poc.py` runs end-to-end against `mtc09`, `der_x509`, and `ed25519_pure` and verifies:

- **Negative 1:** A post-freeze certificate at index 1 with `notBefore = T_freeze - 600` passes `LocalRelyingParty.verify_certificate` and satisfies `not_before < T_freeze`.
- **Negative 2:** A 365-day certificate cosigned 60 seconds before mirror retirement still verifies at `T_rotate + 10 days` on an unupdated RP (after the 7-day certificate expires), while immediately dropping the retiring cosigner breaks the live 7-day certificate.
- **Negative 3:** A compromised cosigner key signs a hypothetical wire timestamp backdated to `T_freeze - 3600` and passes Ed25519 verification.
- **Positive (Separated CA freeze vs. cosigner retirement controls):**
  - **CA freeze (`maxSerial` + Section 7.5 tail ranges):** Setting per-CA `maxSerial = (1 << 48) | 0` blocks the backdated post-freeze certificate at index 1 at Step 4 while keeping pre-freeze index 0 valid, including under post-freeze catch-up signing. Because `maxSerial` is one `uint64` ceiling `(log_number << 48) | index` per CA, freezing a CA that already failed over to Log 2 while Log 1 still holds unexpired entries requires explicit Section 7.5 revoked ranges (`[(1 << 48) | 1, 2 << 48)`) on Log 1's unallocated tail. Per-CA `maxSerial` freezes a CA and is not a mechanism for retiring a shared mirror without freezing healthy CAs.
  - **Planned cosigner retirement (mirror-enforced and per-cosigner `notAfter` cap + fail-closed per-log index bounds):** Mirrors enforcing an absolute `notAfter <= T_rotate + 7d` ceiling at signing time refuse both 365-day and future-dated 7-day certificates before cosigning. Scoped per-cosigner RP `notAfter` caps and fail-closed per-log index bounds (`cutoff_end = 0` on unlisted logs such as failover Log 2) isolate a retiring cosigner without rejecting longer-lived post-rotation certificates signed by a replacement cosigner.
  - **Key compromise caveat:** Per-log index bounds constrain only a still-honest retiring cosigner. A compromised retired key colluding with a malicious CA can sign a 1-leaf split-view subtree `[cutoff_end - 1, cutoff_end)` (valid per Section 4.1 with an empty inclusion proof and `end <= cutoff_end`), so cosigner key compromise requires immediate removal (plus flushing cached Section 7.4 trusted subtrees).

## 4. Run Command

From the repository root:

```bash
python3 problems/01-cosigner-retirement-timestamp0/poc.py
```

Or from inside this problem directory:

```bash
python3 poc.py
```

## 5. Companion Spec PR

- [`pr-04-cosigner-retirement-and-seccons`](https://github.com/grittygrease/merkle-tree-certs/compare/main...pr-04-cosigner-retirement-and-seccons)
