#!/usr/bin/env python3
"""WGLC Security Considerations #3: Update-Service TCB, Unsigned Landmark Feeds, and Non-Repudiation.

Covers draft-ietf-plants-merkle-tree-certs-09 Sections 6.4, 7.2, 7.4, 12, and 12.4:
  1. Delegated hourly trusted-subtree distribution TCB (Sec 7.2 Step 11, Sec 7.4 para 7, Sec 12):
     Compromised update service injects single-leaf (log=1, [4242, 4243)) with
     0 signatures while the honest CA log has size 0. A delegated RP accepts
     `bank.example` via Step 11; local Sec 7.4 consistency verification rejects it.
  2. Unsigned landmark feed slot exhaustion (Sec 6.4.2, Sec 7.4):
     Over an unauthenticated landmark feed, tampering injects 169 valid-consistency
     1-entry subtrees [0, 1)..[168, 169) ahead of honest landmark covering entry 500,
     exhausting the Sec 6.4.2 169-landmark cap (ceil(7d / 1h) + 1 = 169) and evicting
     entry 500 (availability DoS). Enforcing a domain-separated CA landmark-sequence
     signature over (log_id, landmark_number, tree_size, expiry, subtrees) inside
     the RP rejects standalone CosignedSubtree(timestamp=0) replays and split feeds
     while accepting the genuine landmark for entry 500.
  3. Zero-signature landmark certificate non-repudiation (Sec 6.4.4, Sec 12.4):
     A 0-signature landmark-relative certificate cannot prove CA issuance on its own
     once the CA forks or prunes historical tiles (deleting H[2, 4) while keeping
     completed left peak H[0, 4) to extend to size=8) and retains only its latest
     checkpoint. Archiving the CA-signed containing checkpoint plus Sec 4.4.3
     consistency proof restores non-repudiation.
"""

from __future__ import annotations

import pathlib
import struct
import sys
from typing import Sequence

TESTBED_DIR = pathlib.Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import LeafCertTemplate, parse_x509_certificate  # noqa: E402
from ed25519_pure import Ed25519KeyPair, ed25519_verify  # noqa: E402
from mtc09 import (  # noqa: E402
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCProof,
    TrustAnchorID,
    TrustedSubtree,
    evaluate_inclusion_proof,
    find_subtrees,
    hash_leaf,
    reconstruct_mtc_log_entry_bytes,
    verify_consistency_proof,
)


def _u8_lp(data: bytes) -> bytes:
    return bytes([len(data)]) + data


def encode_landmark_sequence_message(
    ca_id: TrustAnchorID,
    log_id: TrustAnchorID,
    landmark_num: int,
    tree_size: int,
    expiry: int,
    subtrees: Sequence[TrustedSubtree],
) -> bytes:
    """Domain-separated landmark sequence payload binding number, size, expiry, and subtrees.

    Distinct from `CosignedSubtree` (`subtree/v1\\n\\x00`) so standalone Sec 6.3 Step 3
    signatures (`timestamp=0`, omitting landmark_number and expiry) cannot be replayed.
    """
    out = bytearray(b"landmark-seq/v1\n\x00")
    out += _u8_lp(ca_id.to_origin().encode("ascii"))
    out += _u8_lp(log_id.to_origin().encode("ascii"))
    out += struct.pack(">QQQ", landmark_num, tree_size, expiry)
    out += struct.pack(">H", len(subtrees))
    for st in subtrees:
        out += struct.pack(">QQ", st.start, st.end) + st.subtree_hash
    return bytes(out)


def ingest_authenticated_landmark_feed(
    rp: LocalRelyingParty,
    *,
    log_number: int,
    now: int,
    ref_size: int,
    ref_root: bytes,
    ref_cosignatures: Sequence[Cosignature],
    ref_timestamp: int,
    authenticated_landmarks: Sequence[
        tuple[int, int, int, Sequence[tuple[TrustedSubtree, Sequence[bytes]]], bytes]
    ],
) -> tuple[int, int]:
    """Verify cosigned ref checkpoint, CA landmark-seq signatures, expiry, and consistency."""
    log_id = rp.ca_id.log_id(log_number)
    ca_ok = False
    valid_witnesses: set[bytes] = set()
    for cs in ref_cosignatures:
        if cs.cosigner_id == rp.ca_id.to_bytes():
            msg = CosignedSubtree(
                rp.ca_id, ref_timestamp, log_id, 0, ref_size, ref_root
            ).encode()
            if ed25519_verify(rp.ca_public_key, msg, cs.signature):
                ca_ok = True
        elif cs.cosigner_id in rp.cosigners:
            cid, pub = rp.cosigners[cs.cosigner_id]
            msg = CosignedSubtree(cid, ref_timestamp, log_id, 0, ref_size, ref_root).encode()
            if ed25519_verify(pub, msg, cs.signature):
                valid_witnesses.add(cs.cosigner_id)
    if not ca_ok or len(valid_witnesses) < rp.quorum_threshold:
        return 0, len(authenticated_landmarks)

    valid_lms: list[tuple[int, int, list[TrustedSubtree]]] = []
    for lm_num, lm_size, expiry, subtrees_with_proofs, lm_sig in authenticated_landmarks:
        if lm_size > ref_size or expiry <= now:
            continue
        subtrees_only = [st for st, _ in subtrees_with_proofs]
        seq_msg = encode_landmark_sequence_message(
            rp.ca_id, log_id, lm_num, lm_size, expiry, subtrees_only
        )
        if not ed25519_verify(rp.ca_public_key, seq_msg, lm_sig):
            continue
        all_ok = True
        for st, cproof in subtrees_with_proofs:
            if not verify_consistency_proof(
                ref_size,
                st.start,
                st.end,
                cproof,
                st.subtree_hash,
                ref_root,
                hash_fn=rp.hash_fn,
            ):
                all_ok = False
                break
        if all_ok:
            valid_lms.append((lm_num, lm_size, subtrees_only))

    accepted = valid_lms[: rp.max_active_landmarks]
    discarded = len(authenticated_landmarks) - len(accepted)
    rp.accepted_landmarks = accepted
    rp.trusted_subtrees.clear()
    for lm_num, _, sts in accepted:
        for st in sts:
            rp.trusted_subtrees[st.key()] = st.subtree_hash
        rp.latest_landmark_per_log[log_number] = lm_num
    return len(accepted), discarded


def case_1_delegated_update_service_forgery(now: int) -> dict[str, object]:
    """Negative 1 + Positive 1: Compromised update service vs local Sec 7.4 check."""
    ca_id = TrustAnchorID.parse("32473.501")
    w1_id = TrustAnchorID.parse("32473.502")
    ca_kp = Ed25519KeyPair.deterministic("p05-c1-ca")
    w1_kp = Ed25519KeyPair.deterministic("p05-c1-w1")
    evil_leaf_kp = Ed25519KeyPair.deterministic("p05-c1-evil")

    honest_ca = LocalCA(ca_id, ca_kp)
    w1_key = CosignerKey(w1_id, w1_kp, role="witness")
    witness = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})

    # Delegated RP relies on an application update service for trusted subtrees (Sec 7.4 para 7).
    delegated_rp = LocalRelyingParty(
        ca_id=ca_id,
        ca_public_key=ca_kp.public_key,
        cosigners={w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
    )

    # Compromised update service fabricates (log=1, [4242, 4243)) for bank.example
    # without the CA key, witness key, or any entry in the honest CA log.
    k = 4242
    evil_tpl = LeafCertTemplate(
        ca_id_bytes=ca_id.to_bytes(),
        subject_public_key_32=evil_leaf_kp.public_key,
        dns_names=["bank.example"],
        not_before=now - 60,
        not_after=now + 7 * 86400,
    )
    evil_entry = MTCLogEntry.tbs_cert_entry(
        evil_tpl.encode_tbs_log_entry_contents(honest_ca.hash_fn)
    ).encode()
    forged_subtree_hash = hash_leaf(evil_entry)
    forged_subtree = TrustedSubtree(
        log_number=1,
        start=k,
        end=k + 1,
        subtree_hash=forged_subtree_hash,
    )
    delegated_rp.install_trusted_subtrees_from_update_service([forged_subtree], landmark_num=99)

    serial = (1 << 48) | k
    forged_proof = MTCProof.build(start=k, end=k + 1, inclusion_proof=[], signatures=[])
    forged_cert_der = evil_tpl.encode_x509_certificate(serial, forged_proof.encode())

    # Negative 1: Delegated RP accepts bank.example via Step 11 with 0 sigs while CA log size is 0.
    victim_res = delegated_rp.verify_certificate(forged_cert_der, now=now)
    assert honest_ca.get_log(1).size == 0
    assert victim_res.ok and victim_res.mode == "landmark"
    assert victim_res.dns_names == ["bank.example"]
    assert len(forged_proof.signatures) == 0

    # Positive 1: Local Sec 7.4 consistency verification against honest CA + witness checkpoint rejects.
    cp0 = honest_ca.sign_checkpoint(now)
    ok_cp0, _, w1_cp0_sig = witness.push_checkpoint(
        ca_id, 1, cp0.tree_size, cp0.root_hash, [], cp0.ca_signature, now, now
    )
    assert ok_cp0 and w1_cp0_sig is not None

    local_rp = LocalRelyingParty(
        ca_id=ca_id,
        ca_public_key=ca_kp.public_key,
        cosigners={w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
    )
    accepted, discarded = local_rp.ingest_unsigned_landmark_feed(
        log_number=1,
        ref_size=cp0.tree_size,
        ref_root=cp0.root_hash,
        ref_cosignatures=[cp0.ca_signature, w1_cp0_sig],
        ref_timestamp=now,
        candidate_landmarks=[(99, k + 1, [(forged_subtree, [])])],
    )
    consistency_ok = verify_consistency_proof(
        cp0.tree_size, k, k + 1, [], forged_subtree_hash, cp0.root_hash
    )
    local_res = local_rp.verify_certificate(forged_cert_der, now=now)
    assert accepted == 0 and discarded == 1
    assert not consistency_ok
    assert not local_res.ok

    return {
        "honest_ca_log_size": honest_ca.get_log(1).size,
        "forged_subtree": f"(log=1, [{k}, {k + 1}))",
        "cert_signatures": len(forged_proof.signatures),
        "delegated_rp_accepts_bank_example": victim_res.ok,
        "local_sec74_consistency_ok": consistency_ok,
        "local_sec74_feed_accepted": accepted,
        "local_rp_rejects_forged_cert": not local_res.ok,
    }


def case_2_unsigned_landmark_slot_exhaustion(now: int) -> dict[str, object]:
    """Negative 2 + Positive 2: 169 1-entry subtrees exhaust Sec 6.4.2 169-landmark cap."""
    ca_id = TrustAnchorID.parse("32473.503")
    w1_id = TrustAnchorID.parse("32473.504")
    ca_kp = Ed25519KeyPair.deterministic("p05-c2-ca")
    w1_kp = Ed25519KeyPair.deterministic("p05-c2-w1")

    ca = LocalCA(ca_id, ca_kp)
    w1_key = CosignerKey(w1_id, w1_kp, role="witness")
    witness = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})

    target_idx = 500
    target_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p05-c2-500").public_key,
        ["legit-500.example"],
        now - 60,
        now + 7 * 86400,
    )
    dummy_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p05-c2-dummy").public_key,
        ["bulk.example"],
        now - 60,
        now + 7 * 86400,
    )
    dummy_raw = MTCLogEntry.tbs_cert_entry(
        dummy_tpl.encode_tbs_log_entry_contents(ca.hash_fn)
    ).encode()

    log1 = ca.get_log(1)
    for i in range(1000):
        if i == target_idx:
            ca.append_leaf_cert(target_tpl)
        else:
            log1.append_entry(dummy_raw)
    assert log1.size == 1000

    cp = ca.sign_checkpoint(now)
    ok_cp, _, w1_cp_sig = witness.push_checkpoint(
        ca_id, 1, 1000, cp.root_hash, [], cp.ca_signature, now, now
    )
    assert ok_cp and w1_cp_sig is not None

    # Honest landmark covers [0, 1000) -> subtrees [0, 512), [512, 1000); cert_500 lives in [0, 512).
    lm_expiry = now + 7 * 86400
    lm_honest = log1.allocate_landmark(expiry=lm_expiry)
    honest_subtrees = log1.landmark_subtrees(lm_honest.number)
    cert_500 = ca.build_certificate(target_tpl, 1, target_idx, 0, 512, cosignatures=[])

    # Sec 6.4.2 example cap: ceil(7d / 1h) + 1 = 169 active landmarks.
    # Tampered unsigned feed prepends 169 valid-consistency 1-entry subtrees [0, 1)..[168, 169)
    # ahead of the remaining honest range [169, 1000) covering entry 500.
    rp_cap = 169
    bogus_count = 169
    tampered_feed = []
    for i in range(bogus_count):
        st = TrustedSubtree(1, i, i + 1, log1.tree.subtree_hash(i, i + 1))
        cproof = log1.tree.consistency_proof(1000, i, i + 1)
        assert verify_consistency_proof(1000, i, i + 1, cproof, st.subtree_hash, cp.root_hash)
        tampered_feed.append((i + 1, i + 1, [(st, cproof)]))

    tail_left, tail_right = find_subtrees(bogus_count, 1000)
    tail_items = [
        (
            TrustedSubtree(1, s, e, log1.tree.subtree_hash(s, e)),
            log1.tree.consistency_proof(1000, s, e),
        )
        for s, e in (tail_left, tail_right)
        if s < e
    ]
    tampered_feed.append((bogus_count + 1, 1000, tail_items))

    # Negative 2: RP ingesting the unsigned feed fills all 169 slots with 1-entry subtrees,
    # discards the honest landmark covering entry 500, and rejects cert_500.
    rp_victim = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
        max_active_landmarks=rp_cap,
    )
    accepted_v, discarded_v = rp_victim.ingest_unsigned_landmark_feed(
        log_number=1,
        ref_size=1000,
        ref_root=cp.root_hash,
        ref_cosignatures=[cp.ca_signature, w1_cp_sig],
        ref_timestamp=now,
        candidate_landmarks=tampered_feed,
    )
    res_victim = rp_victim.verify_certificate(cert_500, now=now + 1)
    assert accepted_v == rp_cap
    assert discarded_v == 1
    assert not res_victim.ok

    # Positive 2: Authenticated landmark-sequence feed enforced inside rp_honest.
    rp_honest = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
        max_active_landmarks=rp_cap,
    )

    # (a) Replaying a real Sec 6.3 Step 3 standalone CosignedSubtree(timestamp=0) signature
    # as a landmark sequence is rejected by domain separation ("landmark-seq/v1\n\0").
    bogus_st0 = tampered_feed[0][2][0][0]
    standalone_sig0 = ca.cosigner.sign_subtree(
        log1.log_id, bogus_st0.start, bogus_st0.end, bogus_st0.subtree_hash, timestamp=0
    )
    replay_items = [
        (lm_num, lm_size, lm_expiry, items, standalone_sig0.signature)
        for lm_num, lm_size, items in tampered_feed[:1]
    ]
    acc_replay, disc_replay = ingest_authenticated_landmark_feed(
        rp_honest,
        log_number=1,
        now=now + 1,
        ref_size=1000,
        ref_root=cp.root_hash,
        ref_cosignatures=[cp.ca_signature, w1_cp_sig],
        ref_timestamp=now,
        authenticated_landmarks=replay_items,
    )
    assert acc_replay == 0 and disc_replay == 1

    # (b) Tampered 169-entry split feed without CA landmark-seq signatures is rejected.
    tampered_auth_attempt = [
        (lm_num, lm_size, lm_expiry, items, b"\x00" * 64)
        for lm_num, lm_size, items in tampered_feed
    ]
    acc_split, disc_split = ingest_authenticated_landmark_feed(
        rp_honest,
        log_number=1,
        now=now + 1,
        ref_size=1000,
        ref_root=cp.root_hash,
        ref_cosignatures=[cp.ca_signature, w1_cp_sig],
        ref_timestamp=now,
        authenticated_landmarks=tampered_auth_attempt,
    )
    assert acc_split == 0 and disc_split == len(tampered_feed)

    # (c) Genuine CA-signed landmark sequence [0, 1000) is accepted and verifies cert_500.
    honest_seq_msg = encode_landmark_sequence_message(
        ca_id, log1.log_id, lm_honest.number, 1000, lm_expiry, honest_subtrees
    )
    honest_seq_sig = ca_kp.sign(honest_seq_msg)
    honest_auth_feed = [
        (
            lm_honest.number,
            1000,
            lm_expiry,
            [(st, log1.tree.consistency_proof(1000, st.start, st.end)) for st in honest_subtrees],
            honest_seq_sig,
        )
    ]
    accepted_h, discarded_h = ingest_authenticated_landmark_feed(
        rp_honest,
        log_number=1,
        now=now + 1,
        ref_size=1000,
        ref_root=cp.root_hash,
        ref_cosignatures=[cp.ca_signature, w1_cp_sig],
        ref_timestamp=now,
        authenticated_landmarks=honest_auth_feed,
    )
    res_honest = rp_honest.verify_certificate(cert_500, now=now + 1)
    assert accepted_h == 1 and discarded_h == 0
    assert res_honest.ok and res_honest.mode == "landmark"

    return {
        "sec642_rp_landmark_cap": rp_cap,
        "bogus_1entry_subtrees_passed_consistency": bogus_count,
        "victim_accepted_slots": accepted_v,
        "victim_discarded_landmarks": discarded_v,
        "victim_accepts_honest_cert_500": res_victim.ok,
        "standalone_subtree_sig_replay_accepted": acc_replay,
        "tampered_split_feed_accepted": acc_split,
        "authenticated_honest_feed_accepted": accepted_h,
        "authenticated_honest_accepts_cert_500": res_honest.ok,
    }


def _audit_landmark_cert_against_checkpoint(
    cert_der: bytes,
    ca_id: TrustAnchorID,
    ca_public_key: bytes,
    cp_size: int,
    cp_root: bytes,
    cp_timestamp: int,
    cp_ca_sig: Cosignature,
    subtree_consistency_proof: list[bytes] | None,
) -> tuple[bool, str]:
    """Verify whether an auditor can prove CA issuance from cert + given checkpoint."""
    parsed = parse_x509_certificate(cert_der)
    proof = MTCProof.decode(parsed.signature_value)
    index = parsed.serial_number & ((1 << 48) - 1)
    log_number = parsed.serial_number >> 48
    log_id = ca_id.log_id(log_number)

    raw_entry = reconstruct_mtc_log_entry_bytes(parsed, proof.extensions_raw)
    leaf_h = hash_leaf(raw_entry)
    expected_st_hash = evaluate_inclusion_proof(
        index, leaf_h, proof.start, proof.end, proof.inclusion_proof
    )
    if expected_st_hash is None:
        return False, "invalid inclusion proof"

    if len(proof.signatures) == 0 and subtree_consistency_proof is None:
        return False, "0 signatures in MTCProof and pruned interior tile H[2, 4) missing"

    cp_msg = CosignedSubtree(
        ca_id, cp_timestamp, log_id, 0, cp_size, cp_root
    ).encode()
    if not ed25519_verify(ca_public_key, cp_msg, cp_ca_sig.signature):
        return False, "invalid CA checkpoint signature"

    if not verify_consistency_proof(
        cp_size,
        proof.start,
        proof.end,
        subtree_consistency_proof or [],
        expected_st_hash,
        cp_root,
    ):
        return False, "subtree does not verify against retained CA checkpoint"
    return True, "proven via CA-signed containing checkpoint and consistency proof"


def case_3_zero_sig_landmark_nonrepudiation(now: int) -> dict[str, object]:
    """Negative 3 + Positive 3: 0-sig landmark cert non-repudiation after fork or pruning."""
    ca_id = TrustAnchorID.parse("32473.505")
    ca_kp = Ed25519KeyPair.deterministic("p05-c3-ca")

    ca_issued = LocalCA(ca_id, ca_kp)
    ca_forked = LocalCA(ca_id, ca_kp)

    # Issued log has 4 entries; victim cert is at index 1 inside landmark subtree [0, 2).
    victim_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p05-c3-victim").public_key,
        ["targeted-victim.example"],
        now - 60,
        now + 7 * 86400,
    )
    filler_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p05-c3-filler").public_key,
        ["filler.example"],
        now - 60,
        now + 7 * 86400,
    )
    ca_issued.append_leaf_cert(filler_tpl)
    _, victim_idx, _ = ca_issued.append_leaf_cert(victim_tpl)
    ca_issued.append_leaf_cert(filler_tpl)
    ca_issued.append_leaf_cert(filler_tpl)

    log_issued = ca_issued.get_log(1)
    assert log_issued.size == 4
    cp_containing = ca_issued.sign_checkpoint(now)
    st_0_2 = log_issued.tree.subtree_hash(0, 2)
    cproof_0_2_in_4 = log_issued.tree.consistency_proof(4, 0, 2)

    # 0-signature landmark-relative certificate covering [0, 2).
    cert_lm_zero_sig = ca_issued.build_certificate(
        victim_tpl, 1, victim_idx, 0, 2, cosignatures=[]
    )
    parsed_cert = parse_x509_certificate(cert_lm_zero_sig)
    decoded_proof = MTCProof.decode(parsed_cert.signature_value)
    assert len(decoded_proof.signatures) == 0

    # Victim RP accepts it via trusted subtree [0, 2).
    rp = LocalRelyingParty(ca_id, ca_kp.public_key, cosigners={})
    rp.install_trusted_subtrees_from_update_service(
        [TrustedSubtree(1, 0, 2, st_0_2)], landmark_num=1
    )
    assert rp.verify_certificate(cert_lm_zero_sig, now=now).ok

    # Mode A (Fork): CA presents a conflicting public fork at size 4 with different root.
    for _ in range(4):
        ca_forked.append_leaf_cert(filler_tpl)
    cp_forked_latest = ca_forked.sign_checkpoint(now + 3600)
    assert cp_forked_latest.root_hash != cp_containing.root_hash

    # Mode B (Pruning below minSerial): CA advances minSerial >= (1<<48)|4, appends 4 more
    # entries (size=8), retains only completed left peak H[0, 4) and [4, 8) in its pruned
    # tile store, and deletes interior tiles below minSerial (including H[2, 4)).
    for _ in range(4):
        ca_issued.append_leaf_cert(filler_tpl)
    cp_pruned_latest = ca_issued.sign_checkpoint(now + 8 * 86400)
    pruned_min_serial = (1 << 48) | 4

    # Explicit pruned tile store (LocalCA keeps full in-memory nodes, so we model
    # tile deletion below minSerial explicitly by retaining only H[0, 4) and H[4, 8)).
    pruned_tile_store: dict[tuple[int, int], bytes] = {
        (0, 4): log_issued.tree.subtree_hash(0, 4),
        (4, 8): log_issued.tree.subtree_hash(4, 8),
    }
    # Consistency proof from [0, 2) to size=8 needs [H[2, 4), H[4, 8)], but H[2, 4) was pruned.
    h_2_4 = pruned_tile_store.get((2, 4))
    h_4_8 = pruned_tile_store.get((4, 8))
    pruned_cproof = [h_2_4, h_4_8] if (h_2_4 is not None and h_4_8 is not None) else None
    assert pruned_cproof is None

    # Negative 3a: Cert alone has 0 signatures.
    assert len(decoded_proof.signatures) == 0

    # Negative 3b: Against forked latest checkpoint, verification fails.
    fork_ok, _ = _audit_landmark_cert_against_checkpoint(
        cert_lm_zero_sig,
        ca_id,
        ca_kp.public_key,
        cp_forked_latest.tree_size,
        cp_forked_latest.root_hash,
        cp_forked_latest.timestamp,
        cp_forked_latest.ca_signature,
        cproof_0_2_in_4,
    )
    assert not fork_ok

    # Negative 3c: Against pruned latest checkpoint (with H[2, 4) deleted), verification fails.
    pruned_ok, _ = _audit_landmark_cert_against_checkpoint(
        cert_lm_zero_sig,
        ca_id,
        ca_kp.public_key,
        cp_pruned_latest.tree_size,
        cp_pruned_latest.root_hash,
        cp_pruned_latest.timestamp,
        cp_pruned_latest.ca_signature,
        pruned_cproof,
    )
    assert not pruned_ok

    # Positive 3: Archiving CA-signed containing checkpoint (size=4) + consistency proof [0, 2)->[0, 4)
    # restores third-party non-repudiation even after the CA forks or prunes below minSerial.
    archived_ok, archived_reason = _audit_landmark_cert_against_checkpoint(
        cert_lm_zero_sig,
        ca_id,
        ca_kp.public_key,
        cp_containing.tree_size,
        cp_containing.root_hash,
        cp_containing.timestamp,
        cp_containing.ca_signature,
        cproof_0_2_in_4,
    )
    assert archived_ok

    return {
        "cert_signatures": len(decoded_proof.signatures),
        "pruned_min_serial_index": pruned_min_serial & ((1 << 48) - 1),
        "pruned_tile_H_2_4_present": (2, 4) in pruned_tile_store,
        "auditor_proves_after_fork_without_archive": fork_ok,
        "auditor_proves_after_prune_without_archive": pruned_ok,
        "auditor_proves_with_archived_cp_and_proof": archived_ok,
        "archived_proof_status": archived_reason,
    }


def run() -> dict[str, dict[str, object]]:
    now = 1_796_000_000
    return {
        "case_1_update_service_tcb": case_1_delegated_update_service_forgery(now),
        "case_2_unsigned_landmark_feed": case_2_unsigned_landmark_slot_exhaustion(now),
        "case_3_zero_sig_nonrepudiation": case_3_zero_sig_landmark_nonrepudiation(now),
    }


def main() -> int:
    results = run()
    print("[PASS] 05-update-service-tcb-and-nonrepudiation (Sec 6.4, 7.2, 7.4, 12, 12.4)")
    for section, data in results.items():
        print(f"  [{section}]")
        for key, val in data.items():
            print(f"    {key}: {val}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
