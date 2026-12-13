#!/usr/bin/env python3
"""PoC 02: minSerial Pruning Time-Bomb Against Stale Relying Parties (Sec 7.5 & 8.2.1).

Demonstrates a malicious CA logging a long-lived (+5 year) certificate at index k,
then legally pruning entries < minSerial once minSerial advances in fresh RPs:
- Fresh RP advertises recent landmark group and REJECTS serial < minSerial.
- Late-starting Monitor skips < minSerial and never observes the long-lived cert.
- Stale RP (detectable via TLS `trust_anchors` advertising bare CA ID) ACCEPTS
  the pruned, unmonitored certificate years later.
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
    t0 = 1_796_000_000
    one_year = 365 * 86400
    t_later = t0 + 2 * one_year  # 2 years later

    ca_id = TrustAnchorID.parse("32473.2")
    w1_id = TrustAnchorID.parse("32473.202")
    ca_kp = Ed25519KeyPair.deterministic("poc02-ca")
    w1_kp = Ed25519KeyPair.deterministic("poc02-w1")

    ca = LocalCA(ca_id, ca_kp)
    w1_key = CosignerKey(w1_id, w1_kp, role="witness")
    witness = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})

    # At t0: malicious CA logs normal short-lived cert at idx 0 and 5-year time-bomb at idx 1
    k_bomb = 1
    normal_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc02-normal").public_key,
        ["normal.example"],
        t0 - 60,
        t0 + 7 * 86400,
    )
    bomb_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc02-bomb").public_key,
        ["timebomb.example"],
        t0 - 60,
        t0 + 5 * one_year,  # +5 year notAfter!
    )
    ca.append_leaf_cert(normal_tpl)
    ca.append_leaf_cert(bomb_tpl)

    # Push checkpoint size=2 to witness and cosign [0, 2)
    log1 = ca.get_log(1)
    cp1 = ca.sign_checkpoint(timestamp=t0, log_number=1)
    ok, msg, _ = witness.push_checkpoint(
        ca_id, 1, cp1.tree_size, cp1.root_hash, [], cp1.ca_signature, t0, t0
    )
    assert ok, msg
    st_hash = log1.tree.subtree_hash(0, 2)
    ca_st_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)
    ok, msg, w_st_sig = witness.cosign_subtree(ca_id, 1, 0, 2, st_hash, [])
    assert ok and w_st_sig is not None, msg

    bomb_cert_der = ca.build_certificate(
        bomb_tpl, 1, k_bomb, 0, 2, cosignatures=[ca_st_sig, w_st_sig]
    )

    # Over time, CA appends more certs (indices 2..9) and allocates landmarks
    for i in range(2, 10):
        tpl = LeafCertTemplate(
            ca_id.to_bytes(),
            Ed25519KeyPair.deterministic(f"poc02-later-{i}").public_key,
            [f"fresh-{i}.example"],
            t_later - 3600,
            t_later + 7 * 86400,
        )
        ca.append_leaf_cert(tpl)
    lm = log1.allocate_landmark(expiry=t_later + 7 * 86400)

    # Fresh minSerial advances to index 5; CA & mirrors legally prune entries < 5
    new_min_serial = (1 << 48) | 5
    log1.prune_below(5)
    assert log1.get_entry(k_bomb) is None  # Pruned from log!

    # Late-starting monitor starts at minSerial = (1<<48)|5 -> skips k_bomb completely
    monitor = LocalMonitor()
    monitor.scan_log(log1, min_serial=new_min_serial)
    observed_domains = [d for obs in monitor.observations for d in obs.dns_names]
    assert "timebomb.example" not in observed_domains

    # Up-to-date RP has new minSerial + fresh landmark -> advertises caID.2.1.L and REJECTS bomb
    fresh_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
        min_serial=new_min_serial,
    )
    fresh_rp.install_trusted_subtrees_from_update_service(
        log1.landmark_subtrees(lm.number), landmark_num=lm.number
    )
    fresh_tai_signal = fresh_rp.tls_trust_anchors_extension(log_number=1, stale=False)
    fresh_res = fresh_rp.verify_certificate(bomb_cert_der, now=t_later)
    assert not fresh_res.ok and "revoked" in fresh_res.reason

    # Stale RP still has original minSerial = (1<<48)|0 and signals bare caID in TLS trust_anchors
    stale_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
    )
    stale_tai_signal = stale_rp.tls_trust_anchors_extension(log_number=1, stale=True)
    assert stale_tai_signal == ca_id.to_dotted() and stale_tai_signal != fresh_tai_signal
    stale_res = stale_rp.verify_certificate(bomb_cert_der, now=t_later)
    assert stale_res.ok and stale_res.dns_names == ["timebomb.example"]

    return {
        "poc": "PoC 02: minSerial Pruning Time-Bomb vs Stale RP",
        "bomb_serial": f"0x{((1 << 48) | k_bomb):016x}",
        "new_min_serial": f"0x{new_min_serial:016x}",
        "pruned_at_ca": log1.get_entry(k_bomb) is None,
        "late_monitor_observed_bomb": "timebomb.example" in observed_domains,
        "fresh_rp_tls_signal": fresh_tai_signal,
        "stale_rp_tls_signal": stale_tai_signal,
        "fresh_rp_accepts": fresh_res.ok,
        "stale_rp_accepts": stale_res.ok,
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
