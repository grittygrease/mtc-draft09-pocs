#!/usr/bin/env python3
"""PoC 04: Disjoint Witness Quorum Split-View Attack (2-of-4 Threshold).

Demonstrates that when an RP configures a non-intersecting threshold policy
(e.g., 2-of-4 witnesses):
- A malicious CA feeds honest History A (`good.example`) to {W1, W2} and rogue
  History B (`victim.example`) to {W3, W4}.
- All 4 witnesses remain 100% honest and internally append-only consistent.
- The 2-of-4 RP accepts BOTH diverging forks.
- A monitor polling only the CA (which serves History A) never detects History B.
- Enforcing quorum intersection (3-of-4) prevents split-view acceptance.
"""

from __future__ import annotations

import sys

from der_x509 import LeafCertTemplate
from ed25519_pure import Ed25519KeyPair
from mtc09 import (
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    TrustAnchorID,
)


def run() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.4")
    ca_kp = Ed25519KeyPair.deterministic("poc04-ca")

    # 4 independent honest witnesses W1..W4
    witnesses: list[LocalPushWitness] = []
    cosigner_map: dict[bytes, tuple[TrustAnchorID, bytes]] = {}
    for i in range(1, 5):
        wid = TrustAnchorID.parse(f"32473.40{i}")
        wkp = Ed25519KeyPair.deterministic(f"poc04-w{i}")
        wkey = CosignerKey(wid, wkp, role="witness")
        witnesses.append(LocalPushWitness(wkey, {ca_id.to_bytes(): ca_kp.public_key}))
        cosigner_map[wkey.id_bytes] = (wid, wkey.public_key)

    # Malicious CA maintains two diverging Log 1 views sharing the same CA key
    ca_fork_a = LocalCA(ca_id, ca_kp)
    ca_fork_b = LocalCA(ca_id, ca_kp)

    good_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc04-good").public_key,
        ["good.example"],
        now - 60,
        now + 7 * 86400,
    )
    evil_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc04-victim").public_key,
        ["victim.example"],
        now - 60,
        now + 7 * 86400,
    )
    ca_fork_a.append_leaf_cert(good_tpl)
    ca_fork_b.append_leaf_cert(evil_tpl)

    log_a = ca_fork_a.get_log(1)
    log_b = ca_fork_b.get_log(1)
    assert log_a.tree.root_hash() != log_b.tree.root_hash()

    # Feed History A to {W1, W2}
    cp_a = ca_fork_a.sign_checkpoint(now)
    sigs_a = [ca_fork_a.cosigner.sign_subtree(log_a.log_id, 0, 1, cp_a.root_hash, 0)]
    for w in witnesses[:2]:
        ok, _, _ = w.push_checkpoint(ca_id, 1, 1, cp_a.root_hash, [], cp_a.ca_signature, now, now)
        assert ok
        ok, _, wsig = w.cosign_subtree(ca_id, 1, 0, 1, cp_a.root_hash, [])
        assert ok and wsig is not None
        sigs_a.append(wsig)
    cert_a = ca_fork_a.build_certificate(good_tpl, 1, 0, 0, 1, cosignatures=sigs_a)

    # Feed History B to {W3, W4}
    cp_b = ca_fork_b.sign_checkpoint(now)
    sigs_b = [ca_fork_b.cosigner.sign_subtree(log_b.log_id, 0, 1, cp_b.root_hash, 0)]
    for w in witnesses[2:]:
        ok, _, _ = w.push_checkpoint(ca_id, 1, 1, cp_b.root_hash, [], cp_b.ca_signature, now, now)
        assert ok
        ok, _, wsig = w.cosign_subtree(ca_id, 1, 0, 1, cp_b.root_hash, [])
        assert ok and wsig is not None
        sigs_b.append(wsig)
    cert_b = ca_fork_b.build_certificate(evil_tpl, 1, 0, 0, 1, cosignatures=sigs_b)

    # 2-of-4 RP accepts BOTH forks (non-intersecting quorums {W1,W2} and {W3,W4})
    rp_2of4 = LocalRelyingParty(ca_id, ca_kp.public_key, cosigner_map, quorum_threshold=2)
    res_a = rp_2of4.verify_certificate(cert_a, now=now)
    res_b = rp_2of4.verify_certificate(cert_b, now=now)
    assert res_a.ok and res_b.ok

    # Monitor polling only the CA (serving History A) never sees victim.example
    monitor = LocalMonitor()
    monitor.scan_log(log_a)
    mon_domains = [d for obs in monitor.observations for d in obs.dns_names]
    assert "good.example" in mon_domains and "victim.example" not in mon_domains

    # 3-of-4 RP (strict majority quorum intersection) rejects the 2-witness split fork
    rp_3of4 = LocalRelyingParty(ca_id, ca_kp.public_key, cosigner_map, quorum_threshold=3)
    res_b_strict = rp_3of4.verify_certificate(cert_b, now=now)
    assert not res_b_strict.ok
    # Even if CA tries to get W1 (on Fork A) to also sign Fork B, W1 rejects rollback/inconsistency
    ok_cross, reason_cross, _ = witnesses[0].push_checkpoint(
        ca_id, 1, 1, cp_b.root_hash, [], cp_b.ca_signature, now, now
    )
    assert not ok_cross

    return {
        "poc": "PoC 04: Disjoint Quorum Split-View (2-of-4)",
        "fork_a_root": cp_a.root_hash.hex()[:16] + "..",
        "fork_b_root": cp_b.root_hash.hex()[:16] + "..",
        "rp_2of4_accepts_fork_a": res_a.ok,
        "rp_2of4_accepts_fork_b_victim": res_b.ok,
        "monitor_sees_victim": "victim.example" in mon_domains,
        "rp_3of4_blocks_split_fork": not res_b_strict.ok,
        "witness_blocks_cross_fork": not ok_cross,
        "cross_fork_reason": reason_cross,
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
