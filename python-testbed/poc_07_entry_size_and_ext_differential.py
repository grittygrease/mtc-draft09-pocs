#!/usr/bin/env python3
"""PoC 07: Entry Size (>65535 B) & Unordered/Duplicate Extension Differential.

Demonstrates a normative parser/verifier differential between Section 5.2.1 and
Section 7.2 single-pass verification:
1. Using Private Use extension 0xF000 (65,450-byte payload), `MTCProof.extensions`
   fits inside `<0..2^16-1>` (65,454 <= 65,535 bytes), while the reconstructed
   `MTCLogEntry` exceeds Section 5.2.1's 65,535-byte hard limit.
2. Using unordered/duplicate extensions `(0xF002, 0xF001, 0xF001)` violates
   Section 5.2.1 ascending uniqueness.
In both cases:
- Consistency-only Witness cosigns the subtree.
- Literal Section 7.2 single-pass RP ACCEPTS the certificate.
- Strict Section 5.2.1 / 64 KiB-framed Monitor REJECTS the entry (blindspot!).
- Hardened RP (`strict_section_521=True`) closes the differential.
"""

from __future__ import annotations

import sys

from der_x509 import LeafCertTemplate
from ed25519_pure import Ed25519KeyPair
from mtc09 import (
    MAX_LOG_ENTRY_BYTES,
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntryExtension,
    TrustAnchorID,
)


def run() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.7")
    w_id = TrustAnchorID.parse("32473.701")

    ca_kp = Ed25519KeyPair.deterministic("poc07-ca")
    w_kp = Ed25519KeyPair.deterministic("poc07-w1")

    ca = LocalCA(ca_id, ca_kp)
    w_key = CosignerKey(w_id, w_kp, role="witness")
    witness = LocalPushWitness(w_key, {ca_id.to_bytes(): ca_kp.public_key})

    # Case (a): Oversized MTCLogEntry (> 65535 bytes) via Private Use extension 0xF000
    oversize_exts = [MTCLogEntryExtension(0xF000, b"\x41" * 65450)]
    tpl_a = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc07-leaf-a").public_key,
        ["oversize-blindspot.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx_a, raw_a = ca.append_leaf_cert(
        tpl_a, extensions=oversize_exts, enforce_max_size=False
    )
    assert len(raw_a) > MAX_LOG_ENTRY_BYTES

    # Case (b): Unordered + duplicate Private Use extensions (0xF002, 0xF001, 0xF001)
    bad_order_exts = [
        MTCLogEntryExtension(0xF002, b"first"),
        MTCLogEntryExtension(0xF001, b"second"),
        MTCLogEntryExtension(0xF001, b"duplicate"),
    ]
    tpl_b = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc07-leaf-b").public_key,
        ["dup-ext-blindspot.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx_b, raw_b = ca.append_leaf_cert(
        tpl_b, extensions=bad_order_exts, enforce_ext_order=False
    )

    # Witness checks Merkle consistency only (never parses MTCLogEntry) -> cosigns [0, 2)
    log1 = ca.get_log(1)
    cp = ca.sign_checkpoint(now)
    ok, _, _ = witness.push_checkpoint(ca_id, 1, 2, cp.root_hash, [], cp.ca_signature, now, now)
    assert ok
    st_hash = log1.tree.subtree_hash(0, 2)
    ok, _, w_sig = witness.cosign_subtree(ca_id, 1, 0, 2, st_hash, [])
    assert ok and w_sig is not None
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)

    cert_a = ca.build_certificate(
        tpl_a, 1, idx_a, 0, 2, cosignatures=[ca_sig, w_sig], extensions=oversize_exts
    )
    cert_b = ca.build_certificate(
        tpl_b,
        1,
        idx_b,
        0,
        2,
        cosignatures=[ca_sig, w_sig],
        extensions=bad_order_exts,
        enforce_ext_order=False,
    )

    # Literal Section 7.2 single-pass RP ACCEPTS both certificates!
    rp = LocalRelyingParty(
        ca_id, ca_kp.public_key, {w_key.id_bytes: (w_id, w_key.public_key)}, quorum_threshold=1
    )
    res_a_lit = rp.verify_certificate(cert_a, now=now, single_pass=True, strict_section_521=False)
    res_b_lit = rp.verify_certificate(cert_b, now=now, single_pass=True, strict_section_521=False)
    assert res_a_lit.ok and res_b_lit.ok

    # Strict Section 5.2.1 / 64 KiB-framed Monitor REJECTS both entries!
    monitor = LocalMonitor()
    monitor.scan_log(log1)
    assert len(monitor.observations) == 0 and len(monitor.rejected_entries) == 2

    # Hardened RP enforcing Section 5.2.1 checks REJECTS both
    res_a_hard = rp.verify_certificate(cert_a, now=now, strict_section_521=True)
    res_b_hard = rp.verify_certificate(cert_b, now=now, strict_section_521=True)
    assert not res_a_hard.ok and not res_b_hard.ok

    return {
        "poc": "PoC 07: Entry Size (>65535 B) & Extension Ordering Differential",
        "oversize_entry_bytes": len(raw_a),
        "section_521_limit_bytes": MAX_LOG_ENTRY_BYTES,
        "literal_7_2_rp_accepts_oversize": res_a_lit.ok,
        "literal_7_2_rp_accepts_unordered_dup": res_b_lit.ok,
        "strict_monitor_observed_count": len(monitor.observations),
        "strict_monitor_rejected_count": len(monitor.rejected_entries),
        "hardened_rp_rejects_both": (not res_a_hard.ok) and (not res_b_hard.ok),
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
