#!/usr/bin/env python3
"""PoC 03: timestamp=0 Cosigner Retirement / Compromise Cliff (Sec 5.3.1 & 6.2).

Demonstrates that because MTCProof subtree signatures MUST set `timestamp = 0`
(Section 6.2 & 7.2 Step 12.2):
1. During a retirement/deprecation grace period, a compromised cosigner key W_old
   can sign brand-new `timestamp = 0` subtrees at any index or log number; RPs
   cannot apply a timestamp cutoff (`SCTNotAfter`-style) to block post-retirement
   signatures while keeping pre-retirement certs valid.
2. Immediately removing W_old from the RP's trusted cosigners blocks the rogue
   cert, but instantaneously breaks honest live standalone certificates signed
   by W_old prior to retirement.
"""

from __future__ import annotations

import sys

from der_x509 import LeafCertTemplate
from ed25519_pure import Ed25519KeyPair
from mtc09 import (
    CosignerKey,
    LocalCA,
    LocalRelyingParty,
    TrustAnchorID,
)


def run() -> dict:
    t_honest = 1_796_000_000
    t_retire = t_honest + 3600  # W_old retired/compromised 1h later
    t_grace = t_retire + 3600   # During grace period, honest cert still live (7d lifetime)

    ca_id = TrustAnchorID.parse("32473.3")
    w_old_id = TrustAnchorID.parse("32473.301")
    w_new_id = TrustAnchorID.parse("32473.302")

    ca_kp = Ed25519KeyPair.deterministic("poc03-ca")
    w_old_kp = Ed25519KeyPair.deterministic("poc03-w-old")
    w_new_kp = Ed25519KeyPair.deterministic("poc03-w-new")

    ca = LocalCA(ca_id, ca_kp)
    w_old = CosignerKey(w_old_id, w_old_kp, role="witness")
    w_new = CosignerKey(w_new_id, w_new_kp, role="witness")

    # 1. Before retirement: honest standalone cert issued on Log 1 with W_old (timestamp=0)
    honest_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc03-honest-leaf").public_key,
        ["honest.example"],
        t_honest - 60,
        t_honest + 7 * 86400,
    )
    _, h_idx, _ = ca.append_leaf_cert(honest_tpl, log_number=1)
    log1 = ca.get_log(1)
    h_st_hash = log1.tree.subtree_hash(0, 1)
    h_ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 1, h_st_hash, timestamp=0)
    h_w_sig = w_old.sign_subtree(log1.log_id, 0, 1, h_st_hash, timestamp=0)
    honest_cert_der = ca.build_certificate(
        honest_tpl, 1, h_idx, 0, 1, cosignatures=[h_ca_sig, h_w_sig]
    )

    # 2. After retirement (t_grace): attacker holding compromised W_old key (+ rogue/stolen CA key)
    # mints a BRAND-NEW cert on Log 2 at arbitrary index 0 with `timestamp = 0`.
    # No timestamp exists inside the MTCProof signature for an RP to reject as "> t_retire"!
    rogue_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc03-rogue-leaf").public_key,
        ["post-retire-rogue.example"],
        t_grace - 60,
        t_grace + 7 * 86400,
    )
    _, r_idx, _ = ca.append_leaf_cert(rogue_tpl, log_number=2)
    log2 = ca.get_log(2)
    r_st_hash = log2.tree.subtree_hash(0, 1)
    r_ca_sig = ca.cosigner.sign_subtree(log2.log_id, 0, 1, r_st_hash, timestamp=0)
    r_w_sig = w_old.sign_subtree(log2.log_id, 0, 1, r_st_hash, timestamp=0)
    rogue_cert_der = ca.build_certificate(
        rogue_tpl, 2, r_idx, 0, 1, cosignatures=[r_ca_sig, r_w_sig]
    )

    # Scenario A: RP keeps W_old during grace period (trying to avoid breaking live certs)
    rp_grace = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            w_old.id_bytes: (w_old_id, w_old.public_key),
            w_new.id_bytes: (w_new_id, w_new.public_key),
        },
        quorum_threshold=1,
        max_serial=(3 << 48) - 1,
    )
    grace_honest = rp_grace.verify_certificate(honest_cert_der, now=t_grace)
    grace_rogue = rp_grace.verify_certificate(rogue_cert_der, now=t_grace)
    assert grace_honest.ok and grace_rogue.ok

    # Scenario B: RP immediately drops W_old to close compromise window -> availability cliff!
    rp_dropped = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_new.id_bytes: (w_new_id, w_new.public_key)},
        quorum_threshold=1,
        max_serial=(3 << 48) - 1,
    )
    dropped_honest = rp_dropped.verify_certificate(honest_cert_der, now=t_grace)
    dropped_rogue = rp_dropped.verify_certificate(rogue_cert_der, now=t_grace)
    assert not dropped_rogue.ok and not dropped_honest.ok

    return {
        "poc": "PoC 03: timestamp=0 Cosigner Retirement Cliff",
        "cosigned_subtree_timestamp": 0,
        "grace_period_honest_accepted": grace_honest.ok,
        "grace_period_post_retire_rogue_accepted": grace_rogue.ok,
        "post_drop_rogue_blocked": not dropped_rogue.ok,
        "post_drop_honest_live_cert_broken": not dropped_honest.ok,
    }


def main() -> int:
    res = run()
    print(f"[PASS] {res['poc']}")
    for k, v in res.items():
        if k != "poc":
            print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
