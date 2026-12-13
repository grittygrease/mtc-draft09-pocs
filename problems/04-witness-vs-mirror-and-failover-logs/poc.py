#!/usr/bin/env python3
"""WGLC Security Considerations #1: Consistency-Only Witnesses vs. Mirrors and Failover Logs.

Covers draft-ietf-plants-merkle-tree-certs-09 Sections 7.3, 12.2, and 12.2.2:
  1. Split-view under a non-publishing witness (withheld checkpoint):
     CA gets non-publishing Witness B to sign forked [0, 1) with timestamp=0 and
     withholds Witness B's checkpoint (timestamp != 0). Under a non-intersecting
     1-of-2 quorum, Victim RP accepts while a monitor polling CA + Witness A
     sees zero divergence. Independent Witness B checkpoint publication exposes
     the fork immediately.
  2. Withheld entries and 2^46-leaf null_entry haystack:
     (a) Consistency-only witness cosigns [1, 2) even when the CA withholds
         unrevoked entry 1 from public log servers; RP accepts immediately,
         monitor observes only an opaque missing-index gap without learning the
         subject name, and a mirroring cosigner blocks signing before entries
         are pulled and hashed.
     (b) Consistency-only witness verifies a 46-hash (1,472-byte) proof in
         O(46) hashes and cosigns a hidden cert inside a 2^46-leaf null_entry
         tree; RP accepts, while a mirroring cosigner blocks unpulled subtrees.
  3. Unchecked failover log 42000 under unbounded maxSerial = mtcMaxSerial (2^64 - 1):
     Because serial = (log_number << 48) | index, unbounded maxSerial = 2^64 - 1
     allows logs 1..65535 when a witness cosigns arbitrary log numbers without
     per-log activation limits. Stolen CA key activates Log 42000, accepted by
     RP and invisible to a monitor polling logs 1..10. Bounding maxSerial or
     per-log mirror allowlisting blocks it.
"""

from __future__ import annotations

import pathlib
import sys
import time

TESTBED_DIR = pathlib.Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import LeafCertTemplate  # noqa: E402
from ed25519_pure import Ed25519KeyPair  # noqa: E402
from mtc09 import (  # noqa: E402
    UINT64_MAX,
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPullMirror,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCProof,
    TrustAnchorID,
    hash_children,
    hash_leaf,
    sha256_hash,
)


def _precompute_null_levels(height: int) -> list[bytes]:
    """Compute uniform null_entry subtree hashes for levels 0..height-1."""
    null_raw = MTCLogEntry.null_entry().encode()
    levels = [hash_leaf(null_raw, sha256_hash)]
    for _ in range(height - 1):
        prev = levels[-1]
        levels.append(hash_children(prev, prev, sha256_hash))
    return levels


def _build_null_haystack_root_and_proof(
    null_level_hashes: list[bytes], secret_index: int, target_leaf_hash: bytes
) -> tuple[bytes, list[bytes]]:
    """Compute root hash and [k, k+1) consistency proof for a 2^height tree."""
    cur = target_leaf_hash
    proof: list[bytes] = []
    for h, sib in enumerate(null_level_hashes):
        proof.append(sib)
        if (secret_index >> h) & 1:
            cur = hash_children(sib, cur, sha256_hash)
        else:
            cur = hash_children(cur, sib, sha256_hash)
    return cur, proof


def case_1_withheld_witness_checkpoint(now: int) -> dict[str, object]:
    """Negative 1 + Positive fix: split-view with non-publishing Witness B."""
    day = 86_400
    ca_id = TrustAnchorID.parse("32473.41")
    wa_id = TrustAnchorID.parse("32473.4101")
    wb_id = TrustAnchorID.parse("32473.4102")

    ca_kp = Ed25519KeyPair.deterministic("p04-c1-ca")
    wa_kp = Ed25519KeyPair.deterministic("p04-c1-wa")
    wb_kp = Ed25519KeyPair.deterministic("p04-c1-wb")

    ca_public = LocalCA(ca_id, ca_kp)
    ca_shadow = LocalCA(ca_id, ca_kp)
    wa_key = CosignerKey(wa_id, wa_kp, role="witness")
    wb_key = CosignerKey(wb_id, wb_kp, role="witness")
    wa = LocalPushWitness(wa_key, {ca_id.to_bytes(): ca_kp.public_key})
    wb_non_publishing = LocalPushWitness(wb_key, {ca_id.to_bytes(): ca_kp.public_key})

    tpl_pub = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c1-pub").public_key,
        ["public.example"],
        now - 60,
        now + 7 * day,
    )
    tpl_dark = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c1-dark").public_key,
        ["dark-victim.example"],
        now - 60,
        now + 7 * day,
    )
    ca_public.append_leaf_cert(tpl_pub, log_number=1)
    ca_shadow.append_leaf_cert(tpl_dark, log_number=1)

    cp_pub = ca_public.sign_checkpoint(now, log_number=1)
    cp_dark = ca_shadow.sign_checkpoint(now, log_number=1)

    ok_wa, _, _ = wa.push_checkpoint(
        ca_id, 1, 1, cp_pub.root_hash, [], cp_pub.ca_signature, now, now
    )
    ok_wb, _, _ = wb_non_publishing.push_checkpoint(
        ca_id, 1, 1, cp_dark.root_hash, [], cp_dark.ca_signature, now, now
    )
    assert ok_wa and ok_wb

    # CA gets Witness B to cosign [0, 1) with timestamp=0 and withholds Witness B's checkpoint.
    ok_st, _, wb_sig = wb_non_publishing.cosign_subtree(
        ca_id, 1, 0, 1, cp_dark.root_hash, []
    )
    assert ok_st and wb_sig is not None
    ca_dark_sig = ca_shadow.cosigner.sign_subtree(
        ca_id.log_id(1), 0, 1, cp_dark.root_hash, timestamp=0
    )
    dark_cert = ca_shadow.build_certificate(
        tpl_dark, 1, 0, 0, 1, cosignatures=[ca_dark_sig, wb_sig]
    )

    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            wa_key.id_bytes: (wa_id, wa_key.public_key),
            wb_key.id_bytes: (wb_id, wb_key.public_key),
        },
        quorum_threshold=1,
    )
    rp_res = rp.verify_certificate(dark_cert, now=now)
    assert rp_res.ok and rp_res.dns_names == ["dark-victim.example"]

    # Monitor polling CA + Witness A (Witness B withholds its checkpoint) sees zero divergence.
    log1_id_bytes = ca_id.log_id(1).to_bytes()
    monitor = LocalMonitor()
    monitor.scan_log(ca_public.get_log(1))
    mon_domains = [d for obs in monitor.observations for d in obs.dns_names]
    assert mon_domains == ["public.example"]

    visible_roots = {
        ca_public.get_log(1).tree.root_hash(),
        wa.state[log1_id_bytes][1],
    }
    assert len(visible_roots) == 1

    # Positive fix: independent Witness B checkpoint publication exposes the fork immediately.
    roots_with_independent_wb = visible_roots | {wb_non_publishing.state[log1_id_bytes][1]}
    assert len(roots_with_independent_wb) == 2

    return {
        "victim_rp_accepts_dark_cert": rp_res.ok,
        "monitor_sees_dark_domain": "dark-victim.example" in mon_domains,
        "visible_roots_without_wb_pub": len(visible_roots),
        "roots_with_independent_wb_pub": len(roots_with_independent_wb),
    }


def case_2_withheld_entries_and_null_haystack(now: int) -> dict[str, object]:
    """Negative 2 + Positive fix: withheld entries and 2^46-leaf null_entry haystack."""
    day = 86_400

    # --- Part 2a: Withheld entry on Log 1 ---
    ca_id = TrustAnchorID.parse("32473.42")
    w_id = TrustAnchorID.parse("32473.4201")
    m_id = TrustAnchorID.parse("32473.4202")
    ca_kp = Ed25519KeyPair.deterministic("p04-c2a-ca")
    w_kp = Ed25519KeyPair.deterministic("p04-c2a-w")
    m_kp = Ed25519KeyPair.deterministic("p04-c2a-m")

    ca = LocalCA(ca_id, ca_kp)
    w_key = CosignerKey(w_id, w_kp, role="witness")
    m_key = CosignerKey(m_id, m_kp, role="mirror")
    witness = LocalPushWitness(w_key, {ca_id.to_bytes(): ca_kp.public_key})
    mirror = LocalPullMirror(
        m_key, canonical_sources={(ca_id.to_bytes(), 1): ca.get_log(1)}
    )

    tpl_0 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c2a-0").public_key,
        ["honest-0.example"],
        now - 60,
        now + 7 * day,
    )
    ca.append_leaf_cert(tpl_0, log_number=1)
    log1 = ca.get_log(1)
    ok_m0, _, _ = mirror.sync_and_cosign_subtree(
        ca_id, 1, 0, 1, log1.tree.subtree_hash(0, 1)
    )
    assert ok_m0

    # CA appends index 1, gets consistency-only Witness to cosign [1, 2), then withholds entry 1.
    tpl_withheld = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c2a-1").public_key,
        ["withheld.example"],
        now - 60,
        now + 7 * day,
    )
    ca.append_leaf_cert(tpl_withheld, log_number=1)
    cp2 = ca.sign_checkpoint(now, log_number=1)
    ok_push, _, _ = witness.push_checkpoint(
        ca_id, 1, 2, cp2.root_hash, log1.tree.consistency_proof(2, 0, 2), cp2.ca_signature, now, now
    )
    assert ok_push
    st_1_2 = log1.tree.subtree_hash(1, 2)
    ok_w, _, w_sig = witness.cosign_subtree(
        ca_id, 1, 1, 2, st_1_2, log1.tree.consistency_proof(2, 1, 2)
    )
    assert ok_w and w_sig is not None
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 1, 2, st_1_2, timestamp=0)
    withheld_cert = ca.build_certificate(
        tpl_withheld, 1, 1, 1, 2, cosignatures=[ca_sig, w_sig]
    )

    # Simulate CA withholding unrevoked entry 1 (above minSerial) before monitor/mirror poll.
    log1.prune_below(2)

    rp_witness = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_key.id_bytes: (w_id, w_key.public_key)},
        quorum_threshold=1,
    )
    rp_mirror = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {m_key.id_bytes: (m_id, m_key.public_key)},
        quorum_threshold=1,
    )
    res_withheld_rp = rp_witness.verify_certificate(withheld_cert, now=now)
    assert res_withheld_rp.ok and res_withheld_rp.dns_names == ["withheld.example"]

    # Monitor scanning from min_serial (Log 1, index 0) detects the unrevoked index gap
    # at (1, 1) (logged in skipped_pruned by LocalMonitor), but never learns the subject.
    monitor = LocalMonitor()
    monitor.scan_log(log1, min_serial=1 << 48)
    learned_withheld = any("withheld.example" in obs.dns_names for obs in monitor.observations)
    assert (1, 1) in monitor.skipped_pruned
    assert not learned_withheld

    # Positive fix: mirroring cosigner refuses to sign when entry 1 cannot be pulled.
    ok_m1, mirror_withheld_reason, _ = mirror.sync_and_cosign_subtree(
        ca_id, 1, 1, 2, st_1_2
    )
    assert not ok_m1 and "missing entry 1" in mirror_withheld_reason
    assert not rp_mirror.verify_certificate(withheld_cert, now=now).ok

    # --- Part 2b: 2^46-leaf null_entry haystack in 46 hashes ---
    height = 46
    tree_size = 1 << height
    secret_k = 0x2A7F_19C3_4D81

    ca_h_id = TrustAnchorID.parse("32473.43")
    w_h_id = TrustAnchorID.parse("32473.4301")
    m_h_id = TrustAnchorID.parse("32473.4302")
    ca_h_kp = Ed25519KeyPair.deterministic("p04-c2b-ca")
    w_h_kp = Ed25519KeyPair.deterministic("p04-c2b-w")
    m_h_kp = Ed25519KeyPair.deterministic("p04-c2b-m")

    ca_h_cosigner = CosignerKey(ca_h_id, ca_h_kp, role="ca")
    w_h_key = CosignerKey(w_h_id, w_h_kp, role="witness")
    m_h_key = CosignerKey(m_h_id, m_h_kp, role="mirror")
    ca_h_empty = LocalCA(ca_h_id, ca_h_kp)
    witness_h = LocalPushWitness(w_h_key, {ca_h_id.to_bytes(): ca_h_kp.public_key})
    mirror_h = LocalPullMirror(
        m_h_key, canonical_sources={(ca_h_id.to_bytes(), 1): ca_h_empty.get_log(1)}
    )

    tpl_haystack = LeafCertTemplate(
        ca_h_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c2b-victim").public_key,
        ["haystack-victim.example"],
        now - 60,
        now + 7 * day,
    )
    haystack_entry = MTCLogEntry.tbs_cert_entry(
        tpl_haystack.encode_tbs_log_entry_contents(sha256_hash)
    ).encode()
    haystack_leaf_hash = hash_leaf(haystack_entry, sha256_hash)

    null_levels = _precompute_null_levels(height)
    haystack_root, cproof_46 = _build_null_haystack_root_and_proof(
        null_levels, secret_k, haystack_leaf_hash
    )
    assert len(cproof_46) == 46

    log_h_id = ca_h_id.log_id(1)
    cp_h_sig = ca_h_cosigner.sign_subtree(log_h_id, 0, tree_size, haystack_root, timestamp=now)
    ok_h_push, _, _ = witness_h.push_checkpoint(
        ca_h_id, 1, tree_size, haystack_root, [], cp_h_sig, now, now
    )
    assert ok_h_push

    t0 = time.perf_counter()
    ok_h_st, _, w_h_sig = witness_h.cosign_subtree(
        ca_h_id, 1, secret_k, secret_k + 1, haystack_leaf_hash, cproof_46
    )
    witness_h_ms = (time.perf_counter() - t0) * 1000.0
    assert ok_h_st and w_h_sig is not None

    ca_h_st_sig = ca_h_cosigner.sign_subtree(
        log_h_id, secret_k, secret_k + 1, haystack_leaf_hash, timestamp=0
    )
    haystack_proof = MTCProof.build(
        start=secret_k, end=secret_k + 1, inclusion_proof=[], signatures=[ca_h_st_sig, w_h_sig]
    )
    haystack_cert = tpl_haystack.encode_x509_certificate(
        (1 << 48) | secret_k, haystack_proof.encode()
    )

    rp_h = LocalRelyingParty(
        ca_h_id,
        ca_h_kp.public_key,
        {w_h_key.id_bytes: (w_h_id, w_h_key.public_key)},
        quorum_threshold=1,
    )
    res_haystack_rp = rp_h.verify_certificate(haystack_cert, now=now)
    assert res_haystack_rp.ok and res_haystack_rp.dns_names == ["haystack-victim.example"]

    # Positive fix: mirroring cosigner rejects unpulled 2^46 haystack subtree.
    ok_mh, mirror_haystack_reason, _ = mirror_h.sync_and_cosign_subtree(
        ca_h_id, 1, secret_k, secret_k + 1, haystack_leaf_hash
    )
    assert not ok_mh

    # --- Part 2c: Binary-search pruning nuance on the 2^46 haystack ---
    # (i) Ideal honest interior tiles + identical null_entry padding: a smart monitor precomputes
    #     null_levels[h] and binary-searches down to secret_k in exactly 46 interior-tile queries.
    path_hashes = [haystack_leaf_hash]
    cur_h = haystack_leaf_hash
    for lvl in range(height):
        if (secret_k >> lvl) & 1:
            cur_h = hash_children(null_levels[lvl], cur_h, sha256_hash)
        else:
            cur_h = hash_children(cur_h, null_levels[lvl], sha256_hash)
        path_hashes.append(cur_h)
    assert path_hashes[height] == haystack_root

    def _honest_tile_children(lvl: int, node_idx: int) -> tuple[bytes, bytes]:
        prefix = secret_k >> lvl
        assert node_idx == prefix
        if (secret_k >> (lvl - 1)) & 1:
            return null_levels[lvl - 1], path_hashes[lvl - 1]
        return path_hashes[lvl - 1], null_levels[lvl - 1]

    search_idx = 0
    tile_queries = 0
    for lvl in range(height, 0, -1):
        left_h, right_h = _honest_tile_children(lvl, search_idx)
        tile_queries += 1
        left_is_null = left_h == null_levels[lvl - 1]
        right_is_null = right_h == null_levels[lvl - 1]
        assert left_is_null != right_is_null  # Exactly one child deviates from all-null
        search_idx = (search_idx << 1) | (1 if left_is_null else 0)
    assert search_idx == secret_k and tile_queries == height

    # (ii) Adversarial Case A (withheld interior tiles): binary-search pruning cannot query
    #      interior nodes; sequential monitor faces 2^46 * 4 B ~= 281.47 TB minimum transfer.
    seq_min_bytes = tree_size * 4
    assert seq_min_bytes == 281_474_976_710_656

    # (iii) Adversarial Case B (varied padding hashes): if sibling padding leaves are distinct
    #       (e.g., per-slot dummy leaf hashes instead of identical null_entry bytes), neither
    #       child matches null_levels[h - 1], so 0 subtrees can be pruned by binary search.
    varied_left_root = hash_children(
        hash_leaf(b"dummy-pad-left-0", sha256_hash),
        hash_leaf(b"dummy-pad-left-1", sha256_hash),
        sha256_hash,
    )
    varied_right_root = path_hashes[height - 1]
    prunable_under_varied_padding = (
        (varied_left_root == null_levels[height - 1])
        or (varied_right_root == null_levels[height - 1])
    )
    assert prunable_under_varied_padding is False

    return {
        "withheld_entry_rp_accepts": res_withheld_rp.ok,
        "monitor_detected_opaque_gap": (1, 1) in monitor.skipped_pruned,
        "monitor_learned_withheld_subject": learned_withheld,
        "mirror_blocks_withheld": not ok_m1,
        "mirror_withheld_reason": mirror_withheld_reason,
        "haystack_tree_size": f"2^{height} ({tree_size:,})",
        "haystack_proof_bytes": len(cproof_46) * 32,
        "witness_sign_ms": round(witness_h_ms, 3),
        "haystack_rp_accepts": res_haystack_rp.ok,
        "mirror_blocks_haystack": not ok_mh,
        "mirror_haystack_reason": mirror_haystack_reason,
        "ideal_binary_search_queries": tile_queries,
        "sequential_scan_min_tb": round(seq_min_bytes / 1e12, 2),
        "varied_padding_prunable": prunable_under_varied_padding,
    }


def case_3_failover_log_42000(now: int) -> dict[str, object]:
    """Negative 3 + Positive fix: failover log 42000 under unbounded maxSerial = 2^64-1."""
    day = 86_400
    ca_id = TrustAnchorID.parse("32473.44")
    wa_id = TrustAnchorID.parse("32473.4401")
    m_id = TrustAnchorID.parse("32473.4402")

    ca_kp = Ed25519KeyPair.deterministic("p04-c3-ca")
    wa_kp = Ed25519KeyPair.deterministic("p04-c3-wa")
    m_kp = Ed25519KeyPair.deterministic("p04-c3-m")

    wa_key = CosignerKey(wa_id, wa_kp, role="witness")
    m_key = CosignerKey(m_id, m_kp, role="mirror")
    wa = LocalPushWitness(wa_key, {ca_id.to_bytes(): ca_kp.public_key})

    # Honest CA operates logs 1..10; attacker with stolen CA key activates failover Log 42000.
    honest_ca = LocalCA(ca_id, ca_kp)
    mirror = LocalPullMirror(
        m_key,
        canonical_sources={
            (ca_id.to_bytes(), n): honest_ca.get_log(n) for n in range(1, 11)
        },
    )

    rogue_ca = LocalCA(ca_id, ca_kp)
    rogue_ca.current_log_number = 42_000
    tpl_hi = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p04-c3-hi").public_key,
        ["log42000.example"],
        now - 60,
        now + 7 * day,
    )
    rogue_ca.append_leaf_cert(tpl_hi, log_number=42_000)
    cp_hi = rogue_ca.sign_checkpoint(now, log_number=42_000)

    ok_push, _, _ = wa.push_checkpoint(
        ca_id, 42_000, 1, cp_hi.root_hash, [], cp_hi.ca_signature, now, now
    )
    assert ok_push
    ok_st, _, wa_hi_sig = wa.cosign_subtree(
        ca_id, 42_000, 0, 1, cp_hi.root_hash, []
    )
    assert ok_st and wa_hi_sig is not None
    ca_hi_sig = rogue_ca.cosigner.sign_subtree(
        ca_id.log_id(42_000), 0, 1, cp_hi.root_hash, timestamp=0
    )
    cert_42000 = rogue_ca.build_certificate(
        tpl_hi, 42_000, 0, 0, 1, cosignatures=[ca_hi_sig, wa_hi_sig]
    )

    # Witness A cosigns arbitrary log numbers under caID without per-log activation limits.
    # Unbounded maxSerial = UINT64_MAX (mtcMaxSerial) allows log_number up to 65535.
    rp_unbounded = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
        max_serial=UINT64_MAX,
    )
    res_unbounded = rp_unbounded.verify_certificate(cert_42000, now=now)
    assert res_unbounded.ok and res_unbounded.log_number == 42_000

    # Monitor polling only sequential logs 1..10 misses Log 42000.
    scanned_1_to_10 = {n for n in range(1, 11) if ca_id.log_id(n).to_bytes() in wa.state}
    assert 42_000 not in scanned_1_to_10

    # Positive fix 1: Bounding maxSerial to active logs 1..10 blocks Log 42000 at RP.
    rp_bounded = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
        max_serial=(11 << 48) - 1,
    )
    res_bounded = rp_bounded.verify_certificate(cert_42000, now=now)
    assert not res_bounded.ok

    # Positive fix 2: Mirror configured only for logs 1..10 blocks Log 42000;
    # scanning all 65,535 possible log slots in memory detects Log 42000 (in production,
    # polling 65,535 HTTP endpoints per CA is costly unless discovered via cosigner feeds).
    ok_mirror_hi, mirror_hi_reason, _ = mirror.sync_and_cosign_subtree(
        ca_id, 42_000, 0, 1, cp_hi.root_hash
    )
    assert not ok_mirror_hi
    full_range_logs = {
        n
        for n in range(1, (rp_unbounded.max_serial >> 48) + 1)
        if ca_id.log_id(n).to_bytes() in wa.state
    }
    assert 42_000 in full_range_logs

    return {
        "unbounded_max_serial_max_log": rp_unbounded.max_serial >> 48,
        "rp_unbounded_accepts_log_42000": res_unbounded.ok,
        "monitor_1_to_10_sees_42000": 42_000 in scanned_1_to_10,
        "rp_bounded_1_to_10_blocks_42000": not res_bounded.ok,
        "mirror_blocks_42000": not ok_mirror_hi,
        "mirror_42000_reason": mirror_hi_reason,
        "full_range_poll_detects_42000": 42_000 in full_range_logs,
    }


def run() -> dict[str, dict[str, object]]:
    now = 1_796_000_000
    return {
        "case_1_withheld_checkpoint": case_1_withheld_witness_checkpoint(now),
        "case_2_withheld_entries_and_null_haystack": case_2_withheld_entries_and_null_haystack(now),
        "case_3_failover_log_42000": case_3_failover_log_42000(now),
    }


def main() -> int:
    results = run()
    print("[PASS] 04-witness-vs-mirror-and-failover-logs (Sec 7.3, 12.2, 12.2.2)")
    for section, data in results.items():
        print(f"  [{section}]")
        for key, val in data.items():
            print(f"    {key}: {val}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
