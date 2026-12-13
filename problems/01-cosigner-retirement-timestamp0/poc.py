#!/usr/bin/env python3
"""WGLC Issue #1: Cosigner retirement & CA freeze under timestamp = 0 (Sec 5.3.1, 6.2, 7.5).

Proves three failure modes under draft-09 standalone `timestamp = 0` subtree
cosignatures and demonstrates the non-breaking specification fixes:

  Negative 1 (notBefore freeze bypass against an active/honest mirror):
    A relying party freezes a CA (or a cosigner under a per-RP freeze) at
    T_freeze and evaluates the freeze via TBSCertificate.notBefore < T_freeze
    because MTCProof signatures carry timestamp = 0. An active mirror that only
    checks Merkle consistency legitimately cosigns a post-freeze entry whose
    CA-chosen notBefore is backdated < T_freeze, bypassing the freeze.

  Negative 2 (Natural-expiry rotation bypass and early-drop cliff):
    A CA logs a 365-day certificate 60s before an honest mirror stops signing.
    Because draft-09 cosigners do not inspect leaf notAfter bounds, unupdated
    relying parties relying on stop-signing + natural expiry still accept the
    365-day certificate 10 days past rotation (after 7-day certs expire), while
    mixed-lifetime deployments face an availability cliff if they drop the
    retiring cosigner early.

  Negative 3 (Compromised/acquired cosigner backdates hypothetical wire timestamp):
    Adding a wire timestamp to CosignedSubtree does not secure a compromised or
    acquired signing key, which can sign an arbitrary past timestamp < T_freeze
    that still passes signature verification.

  Positive (Separated CA freeze vs. cosigner retirement controls):
    1. CA freeze: Per-CA maxSerial blocks a frozen CA on Log 1 regardless of
       backdated notBefore while preserving pre-freeze entries (including under
       post-freeze catch-up signing). When a CA has already failed over past
       Log 1 while older logs still hold unexpired entries, Section 7.5 explicit
       revoked ranges cover each earlier log's unallocated tail.
    2. Planned cosigner retirement: A mirror-enforced absolute notAfter cap
       (rejecting both over-long and future-dated certs at signing time) paired
       with per-cosigner notAfter and fail-closed per-log index bounds
       (cutoff_end = 0 on unlisted logs) isolates retiring cosigners without
       blocking successor cosigners.
    3. Compromise caveat: Per-log index bounds restrict only a still-honest
       retiring cosigner; a compromised retired key + malicious CA can equivocate
       on a 1-leaf subtree [cutoff_end - 1, cutoff_end), so key compromise
       requires immediate cosigner removal (and flushing cached Sec 7.4 subtrees).
"""

from __future__ import annotations

from pathlib import Path
import struct
import sys

TESTBED_DIR = Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import LeafCertTemplate, parse_x509_certificate
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalRelyingParty,
    MTCProof,
    TrustAnchorID,
    TrustedSubtree,
    _u8_lp,
)

DAY = 86_400


def verify_with_retirement_policy(
    ca_id: TrustAnchorID,
    ca_public_key: bytes,
    cosigners: dict[bytes, tuple[TrustAnchorID, bytes]],
    cert_der: bytes,
    *,
    now: int,
    max_serial: int,
    extra_revoked_ranges: list[tuple[int, int]] | None = None,
    cosigner_max_not_after: dict[bytes, int] | None = None,
    cosigner_max_end: dict[bytes, dict[int, int]] | None = None,
    quorum_threshold: int = 1,
) -> tuple[bool, str]:
    """Verify cert_der with draft-09 checks plus per-CA and per-cosigner bounds."""
    parsed = parse_x509_certificate(cert_der)
    proof = MTCProof.decode(parsed.signature_value)
    log_number = parsed.serial_number >> 48

    # Filter out any cosigner whose per-cosigner policy bounds are exceeded.
    # Unretired successor cosigners remain active and can satisfy quorum.
    active_cosigners = dict(cosigners)
    for cid_bytes in list(active_cosigners.keys()):
        if cosigner_max_not_after and cid_bytes in cosigner_max_not_after:
            if parsed.not_after > cosigner_max_not_after[cid_bytes]:
                del active_cosigners[cid_bytes]
                continue
        if cosigner_max_end and cid_bytes in cosigner_max_end:
            # Fail closed: unlisted logs for a bounded/retired cosigner get cutoff_end = 0.
            cutoff_end = cosigner_max_end[cid_bytes].get(log_number, 0)
            if proof.end > cutoff_end:
                del active_cosigners[cid_bytes]
                continue

    rp = LocalRelyingParty(
        ca_id,
        ca_public_key,
        active_cosigners,
        quorum_threshold=quorum_threshold,
        max_serial=max_serial,
    )
    if extra_revoked_ranges:
        rp.extra_revoked_ranges.extend(extra_revoked_ranges)
    res = rp.verify_certificate(cert_der, now=now)
    return res.ok, res.reason


def mirror_cosign_with_notafter_cap(
    mirror: CosignerKey,
    log_id: TrustAnchorID,
    start: int,
    end: int,
    subtree_hash: bytes,
    leaf_templates: list[LeafCertTemplate],
    *,
    max_not_after: int,
):
    """Mirror-side policy: verify absolute notAfter <= max_not_after before cosigning."""
    for tpl in leaf_templates:
        if tpl.not_after > max_not_after:
            return None
    return mirror.sign_subtree(log_id, start, end, subtree_hash, timestamp=0)


def run() -> dict[str, object]:
    t_freeze = 1_796_000_000
    t_attack = t_freeze + 3600  # 1 hour after freeze

    # =========================================================================
    # Negative 1: Frozen CA + active honest mirror bypasses notBefore freeze check
    # =========================================================================
    ca1_id = TrustAnchorID.parse("32473.101")
    mir1_id = TrustAnchorID.parse("32473.102")
    ca1_kp = Ed25519KeyPair.deterministic("issue01-neg1-ca")
    mir1_kp = Ed25519KeyPair.deterministic("issue01-neg1-mirror")

    ca1 = LocalCA(ca1_id, ca1_kp)
    mir1 = CosignerKey(mir1_id, mir1_kp, role="mirror")

    # Pre-freeze honest entry on Log 1 at index 0 (serial = (1 << 48) | 0)
    honest_pre_tpl = LeafCertTemplate(
        ca1_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-neg1-pre-leaf").public_key,
        ["pre-freeze.example"],
        t_freeze - 1800,
        t_freeze + 5 * DAY,
    )
    _, idx_pre, _ = ca1.append_leaf_cert(honest_pre_tpl, log_number=1)
    log1 = ca1.get_log(1)
    st_pre_hash = log1.tree.subtree_hash(0, 1)
    ca1_pre_sig = ca1.cosigner.sign_subtree(log1.log_id, 0, 1, st_pre_hash, timestamp=0)
    mir1_pre_sig = mir1.sign_subtree(log1.log_id, 0, 1, st_pre_hash, timestamp=0)
    honest_pre_cert = ca1.build_certificate(
        honest_pre_tpl, 1, idx_pre, 0, 1, cosignatures=[ca1_pre_sig, mir1_pre_sig]
    )

    # Post-freeze rogue entry on Log 1 at index 1 (serial = (1 << 48) | 1):
    # CA backdates notBefore < T_freeze; an active consistency-only mirror
    # legitimately cosigns [0, 2) with timestamp = 0 without inspecting notBefore.
    rogue_tpl = LeafCertTemplate(
        ca1_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-neg1-rogue-leaf").public_key,
        ["post-freeze-rogue.example"],
        t_freeze - 600,  # backdated 10 minutes before T_freeze
        t_attack + 6 * DAY,
    )
    _, idx_rogue, _ = ca1.append_leaf_cert(rogue_tpl, log_number=1)
    st_post_hash = log1.tree.subtree_hash(0, 2)
    ca1_post_sig = ca1.cosigner.sign_subtree(log1.log_id, 0, 2, st_post_hash, timestamp=0)
    mir1_post_sig = mir1.sign_subtree(log1.log_id, 0, 2, st_post_hash, timestamp=0)
    rogue_post_cert = ca1.build_certificate(
        rogue_tpl, 1, idx_rogue, 0, 2, cosignatures=[ca1_post_sig, mir1_post_sig]
    )

    rp_notbefore_freeze = LocalRelyingParty(
        ca1_id,
        ca1_kp.public_key,
        {mir1.id_bytes: (mir1_id, mir1.public_key)},
        quorum_threshold=1,
        max_serial=(6 << 48) - 1,
    )
    neg1_crypto = rp_notbefore_freeze.verify_certificate(rogue_post_cert, now=t_attack)
    rogue_parsed = parse_x509_certificate(rogue_post_cert)
    notbefore_freeze_passes = rogue_parsed.not_before < t_freeze
    neg1_bypass_succeeded = neg1_crypto.ok and notbefore_freeze_passes
    assert neg1_bypass_succeeded is True

    # =========================================================================
    # Negative 2: 365-day cert logged 60s before honest mirror stops survives 10d
    # =========================================================================
    t_rotate = 1_797_000_000
    t_issue = t_rotate - 60  # 60s before mirror stops signing

    ca2_id = TrustAnchorID.parse("32473.201")
    mir2_old_id = TrustAnchorID.parse("32473.202")
    mir2_new_id = TrustAnchorID.parse("32473.203")
    ca2_kp = Ed25519KeyPair.deterministic("issue01-neg2-ca")
    mir2_old_kp = Ed25519KeyPair.deterministic("issue01-neg2-mir-old")
    mir2_new_kp = Ed25519KeyPair.deterministic("issue01-neg2-mir-new")

    ca2 = LocalCA(ca2_id, ca2_kp)
    mir2_old = CosignerKey(mir2_old_id, mir2_old_kp, role="mirror")
    mir2_new = CosignerKey(mir2_new_id, mir2_new_kp, role="mirror")

    tpl_7d = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-neg2-7d").public_key,
        ["honest-7d.example"],
        t_issue - 60,
        t_issue + 7 * DAY,
    )
    tpl_365d = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-neg2-365d").public_key,
        ["overlong-365d.example"],
        t_issue - 60,
        t_issue + 365 * DAY,
    )
    # Future-dated notBefore with 7-day window (notAfter - notBefore == 7d, yet notAfter >> T_rotate + 7d)
    tpl_future_7d = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-neg2-future7d").public_key,
        ["future-7d.example"],
        t_issue + 30 * DAY,
        t_issue + 37 * DAY,
    )
    _, idx_7d, _ = ca2.append_leaf_cert(tpl_7d, log_number=1)
    _, idx_365d, _ = ca2.append_leaf_cert(tpl_365d, log_number=1)
    _, idx_future_7d, _ = ca2.append_leaf_cert(tpl_future_7d, log_number=1)
    log2 = ca2.get_log(1)

    # Honest draft-09 mirror cosigns [0, 3) without checking leaf notAfter bounds
    st2_hash = log2.tree.subtree_hash(0, 3)
    ca2_sig = ca2.cosigner.sign_subtree(log2.log_id, 0, 3, st2_hash, timestamp=0)
    mir2_old_sig = mir2_old.sign_subtree(log2.log_id, 0, 3, st2_hash, timestamp=0)
    cert_7d = ca2.build_certificate(
        tpl_7d, 1, idx_7d, 0, 3, cosignatures=[ca2_sig, mir2_old_sig]
    )
    cert_365d = ca2.build_certificate(
        tpl_365d, 1, idx_365d, 0, 3, cosignatures=[ca2_sig, mir2_old_sig]
    )
    cert_future_7d = ca2.build_certificate(
        tpl_future_7d, 1, idx_future_7d, 0, 3, cosignatures=[ca2_sig, mir2_old_sig]
    )

    # Unupdated RP relying on stop-signing + natural expiry keeps mir2_old trusted at T_rotate + 10d
    rp_retiring = LocalRelyingParty(
        ca2_id,
        ca2_kp.public_key,
        {
            mir2_old.id_bytes: (mir2_old_id, mir2_old.public_key),
            mir2_new.id_bytes: (mir2_new_id, mir2_new.public_key),
        },
        quorum_threshold=1,
    )
    t_plus_10d = t_rotate + 10 * DAY
    assert rp_retiring.verify_certificate(cert_7d, now=t_plus_10d).ok is False
    neg2_365d_survives_10d = rp_retiring.verify_certificate(cert_365d, now=t_plus_10d).ok
    assert neg2_365d_survives_10d is True

    # Dropping mir2_old immediately during the 7-day drain window breaks live honest cert_7d
    rp_immediate_drop = LocalRelyingParty(
        ca2_id,
        ca2_kp.public_key,
        {mir2_new.id_bytes: (mir2_new_id, mir2_new.public_key)},
        quorum_threshold=1,
    )
    neg2_immediate_drop_breaks_7d = not rp_immediate_drop.verify_certificate(
        cert_7d, now=t_rotate + 3600
    ).ok
    assert neg2_immediate_drop_breaks_7d is True

    # =========================================================================
    # Negative 3: Compromised/acquired mirror backdates hypothetical wire ts
    # =========================================================================
    backdated_wire_ts = t_freeze - 3600  # 1 hour before freeze
    hypothetical_wire_msg = (
        b"subtree-ts/v1\n\x00"
        + _u8_lp(mir1_id.to_origin().encode("ascii"))
        + struct.pack(">Q", backdated_wire_ts)
        + _u8_lp(log1.log_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", 0, 2)
        + st_post_hash
    )
    backdated_wire_sig = mir1_kp.sign(hypothetical_wire_msg)
    neg3_wire_ts_backdated = (
        ed25519_verify(mir1_kp.public_key, hypothetical_wire_msg, backdated_wire_sig)
        and backdated_wire_ts < t_freeze
    )
    assert neg3_wire_ts_backdated is True

    # =========================================================================
    # Positive 1: CA freeze via maxSerial (+ Sec 7.5 tail range on multi-log)
    # =========================================================================
    # Single-log CA freeze: maxSerial = (1 << 48) | idx_pre keeps pre-freeze
    # index 0 valid (even if catch-up signed at t_attack > t_freeze) and
    # blocks backdated index 1 at Step 4.
    pre_freeze_max_serial = (1 << 48) | idx_pre
    pos_pre_ok, _ = verify_with_retirement_policy(
        ca1_id,
        ca1_kp.public_key,
        {mir1.id_bytes: (mir1_id, mir1.public_key)},
        honest_pre_cert,
        now=t_attack,
        max_serial=pre_freeze_max_serial,
    )
    pos_post_blocked, pos_post_reason = verify_with_retirement_policy(
        ca1_id,
        ca1_kp.public_key,
        {mir1.id_bytes: (mir1_id, mir1.public_key)},
        rogue_post_cert,
        now=t_attack,
        max_serial=pre_freeze_max_serial,
    )
    assert pos_pre_ok is True
    assert pos_post_blocked is False

    # Catch-up signing contrast: a legitimate post-freeze catch-up signature over
    # pre-freeze [0, 1) has signing timestamp = t_attack > t_freeze, which a wire
    # timestamp cutoff rejects, whereas maxSerial keeps index 0 valid.
    catchup_fails_wire_cutoff = not (t_attack < t_freeze)
    assert catchup_fails_wire_cutoff is True and pos_pre_ok is True

    # Multi-log caveat: if CA1 had already failed over to Log 2 (index 0 valid)
    # while Log 1 still held unexpired index 0, maxSerial = (2 << 48) | 0 alone
    # cannot block Log 1 index 1; an explicit Sec 7.5 tail range [(1<<48)|1, 2<<48)
    # closes Log 1's unallocated tail.
    tpl_log2_pre = LeafCertTemplate(
        ca1_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-pos-log2-pre").public_key,
        ["log2-pre.example"],
        t_freeze - 1800,
        t_freeze + 5 * DAY,
    )
    _, idx_l2_pre, _ = ca1.append_leaf_cert(tpl_log2_pre, log_number=2)
    log1_l2 = ca1.get_log(2)
    st_l2 = log1_l2.tree.subtree_hash(0, 1)
    cert_l2_pre = ca1.build_certificate(
        tpl_log2_pre,
        2,
        idx_l2_pre,
        0,
        1,
        cosignatures=[
            ca1.cosigner.sign_subtree(log1_l2.log_id, 0, 1, st_l2, timestamp=0),
            mir1.sign_subtree(log1_l2.log_id, 0, 1, st_l2, timestamp=0),
        ],
    )
    multi_log_max_serial = (2 << 48) | idx_l2_pre
    log1_tail_revoked = [((1 << 48) | (idx_pre + 1), 2 << 48)]
    pos_multilog_l2_ok, _ = verify_with_retirement_policy(
        ca1_id,
        ca1_kp.public_key,
        {mir1.id_bytes: (mir1_id, mir1.public_key)},
        cert_l2_pre,
        now=t_attack,
        max_serial=multi_log_max_serial,
        extra_revoked_ranges=log1_tail_revoked,
    )
    pos_multilog_l1_tail_blocked, _ = verify_with_retirement_policy(
        ca1_id,
        ca1_kp.public_key,
        {mir1.id_bytes: (mir1_id, mir1.public_key)},
        rogue_post_cert,
        now=t_attack,
        max_serial=multi_log_max_serial,
        extra_revoked_ranges=log1_tail_revoked,
    )
    assert pos_multilog_l2_ok is True
    assert pos_multilog_l1_tail_blocked is False

    # =========================================================================
    # Positive 2: Mirror-enforced + per-cosigner notAfter cap & fail-closed bounds
    # =========================================================================
    verified_max_not_after = t_rotate + 7 * DAY
    cosigner_map = {
        mir2_old.id_bytes: (mir2_old_id, mir2_old.public_key),
        mir2_new.id_bytes: (mir2_new_id, mir2_new.public_key),
    }

    # (a) Mirror-side enforcement at signing time refuses both 365-day and
    #     future-dated 7-day certs (> absolute max_not_after), while signing 7d.
    assert (
        mirror_cosign_with_notafter_cap(
            mir2_old,
            log2.log_id,
            0,
            3,
            st2_hash,
            [tpl_7d, tpl_365d],
            max_not_after=verified_max_not_after,
        )
        is None
    )
    assert (
        mirror_cosign_with_notafter_cap(
            mir2_old,
            log2.log_id,
            0,
            3,
            st2_hash,
            [tpl_7d, tpl_future_7d],
            max_not_after=verified_max_not_after,
        )
        is None
    )
    assert (
        mirror_cosign_with_notafter_cap(
            mir2_old,
            log2.log_id,
            0,
            1,
            log2.tree.subtree_hash(0, 1),
            [tpl_7d],
            max_not_after=verified_max_not_after,
        )
        is not None
    )

    # (b) Per-cosigner RP notAfter cap blocks over-long/future-dated certs
    #     under mir2_old while keeping cert_7d valid until natural expiry and
    #     allowing successor mir2_new to cosign long-lived post-rotation certs.
    retired_notafter_bounds = {mir2_old.id_bytes: verified_max_not_after}
    pos_7d_grace_ok, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_7d,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
    )
    pos_365d_blocked, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_365d,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
    )
    pos_future_7d_blocked, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_future_7d,
        now=t_issue + 31 * DAY,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
    )
    assert pos_7d_grace_ok is True
    assert pos_365d_blocked is False
    assert pos_future_7d_blocked is False

    # (c) Per-cosigner, fail-closed per-log index bounds ({log_number: max_end})
    #     cap a still-honest retiring cosigner on Log 1 (end <= 3) and fail
    #     closed (cutoff_end = 0) on unlisted Log 2, while allowing mir2_new
    #     to serve post-rotation certificates on Log 1 and Log 2.
    tpl_post_rot = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-pos-post-rot").public_key,
        ["post-rotation-new-mir.example"],
        t_rotate + 60,
        t_rotate + 30 * DAY,  # valid > verified_max_not_after under mir2_new
    )
    _, idx_post_rot, _ = ca2.append_leaf_cert(tpl_post_rot, log_number=1)
    st_post_rot = log2.tree.subtree_hash(3, 4)
    ca2_sig_post = ca2.cosigner.sign_subtree(log2.log_id, 3, 4, st_post_rot, timestamp=0)
    mir2_old_post_cutoff = mir2_old.sign_subtree(
        log2.log_id, 3, 4, st_post_rot, timestamp=0
    )
    mir2_new_post_cutoff = mir2_new.sign_subtree(
        log2.log_id, 3, 4, st_post_rot, timestamp=0
    )
    cert_post_old_only = ca2.build_certificate(
        tpl_post_rot, 1, idx_post_rot, 3, 4, cosignatures=[ca2_sig_post, mir2_old_post_cutoff]
    )
    cert_post_new = ca2.build_certificate(
        tpl_post_rot, 1, idx_post_rot, 3, 4, cosignatures=[ca2_sig_post, mir2_new_post_cutoff]
    )

    # Also test unlisted failover Log 2 signed by mir2_old ([0, 1))
    tpl_unlisted_l2 = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-pos-unlisted-l2").public_key,
        ["unlisted-log2.example"],
        t_rotate + 60,
        t_rotate + 7 * DAY,
    )
    _, idx_ul2, _ = ca2.append_leaf_cert(tpl_unlisted_l2, log_number=2)
    log2_l2 = ca2.get_log(2)
    st_ul2 = log2_l2.tree.subtree_hash(0, 1)
    cert_unlisted_l2_old = ca2.build_certificate(
        tpl_unlisted_l2,
        2,
        idx_ul2,
        0,
        1,
        cosignatures=[
            ca2.cosigner.sign_subtree(log2_l2.log_id, 0, 1, st_ul2, timestamp=0),
            mir2_old.sign_subtree(log2_l2.log_id, 0, 1, st_ul2, timestamp=0),
        ],
    )

    retired_index_bounds = {mir2_old.id_bytes: {1: 3}}
    pos_old_past_cutoff_blocked, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_post_old_only,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
        cosigner_max_end=retired_index_bounds,
    )
    pos_old_unlisted_log2_fail_closed, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_unlisted_l2_old,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
        cosigner_max_end=retired_index_bounds,
    )
    pos_new_mir_30d_post_rot_ok, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_post_new,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
        cosigner_max_end=retired_index_bounds,
    )
    pos_old_pre_cutoff_ok, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_7d,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_not_after=retired_notafter_bounds,
        cosigner_max_end=retired_index_bounds,
    )
    assert pos_old_past_cutoff_blocked is False
    assert pos_old_unlisted_log2_fail_closed is False
    assert pos_new_mir_30d_post_rot_ok is True
    assert pos_old_pre_cutoff_ok is True

    # (d) Compromise caveat: a compromised retired key + malicious CA can still
    #     forge a 1-leaf split-view subtree [2, 3) with end = 3 <= cutoff_end (3),
    #     requiring immediate removal of mir2_old on key compromise.
    ca2_fork = LocalCA(ca2_id, ca2_kp)
    for _ in range(2):
        ca2_fork.append_leaf_cert(tpl_7d, log_number=1)
    tpl_equiv = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue01-equiv-leaf").public_key,
        ["equivocation-in-cutoff.example"],
        t_rotate + 60,
        t_rotate + 7 * DAY,
    )
    _, idx_equiv, _ = ca2_fork.append_leaf_cert(tpl_equiv, log_number=1)
    fork_log = ca2_fork.get_log(1)
    st_equiv = fork_log.tree.subtree_hash(2, 3)  # valid 1-leaf subtree, empty inclusion proof
    cert_equiv_under_cutoff = ca2_fork.build_certificate(
        tpl_equiv,
        1,
        idx_equiv,
        2,
        3,
        cosignatures=[
            ca2_fork.cosigner.sign_subtree(fork_log.log_id, 2, 3, st_equiv, timestamp=0),
            mir2_old.sign_subtree(fork_log.log_id, 2, 3, st_equiv, timestamp=0),
        ],
    )
    caveat_compromised_bypasses_index_bound, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        cosigner_map,
        cert_equiv_under_cutoff,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
        cosigner_max_end=retired_index_bounds,
    )
    caveat_immediate_removal_blocks, _ = verify_with_retirement_policy(
        ca2_id,
        ca2_kp.public_key,
        {mir2_new.id_bytes: (mir2_new_id, mir2_new.public_key)},
        cert_equiv_under_cutoff,
        now=t_rotate + 3600,
        max_serial=(3 << 48) - 1,
    )
    assert caveat_compromised_bypasses_index_bound is True
    assert caveat_immediate_removal_blocks is False

    # (d) Blocker 1 Section 7.4 cache invalidation: removing a compromised cosigner must also
    #     flush or re-validate affected cached trusted subtrees (0-sig landmark-relative certs).
    cert_equiv_landmark = ca2_fork.build_certificate(
        tpl_equiv, 1, idx_equiv, 2, 3, cosignatures=[]
    )
    rp_cached = LocalRelyingParty(
        ca2_id,
        ca2_kp.public_key,
        {
            mir2_old.id_bytes: (mir2_old_id, mir2_old.public_key),
            mir2_new.id_bytes: (mir2_new_id, mir2_new.public_key),
        },
        quorum_threshold=1,
    )
    rp_cached.install_trusted_subtrees_from_update_service([TrustedSubtree(1, 2, 3, st_equiv)])
    assert rp_cached.verify_certificate(cert_equiv_landmark, now=t_rotate + 3600).ok is True
    del rp_cached.cosigners[mir2_old.id_bytes]
    stale_cache_accepts_after_removal = rp_cached.verify_certificate(
        cert_equiv_landmark, now=t_rotate + 3600
    ).ok
    assert stale_cache_accepts_after_removal is True
    rp_cached.trusted_subtrees.clear()
    flushed_cache_blocks_after_removal = not rp_cached.verify_certificate(
        cert_equiv_landmark, now=t_rotate + 3600
    ).ok
    assert flushed_cache_blocks_after_removal is True

    return {
        "neg1_notbefore_freeze_bypass_accepted": neg1_bypass_succeeded,
        "neg2_365d_cert_survives_10d_past_rotation": neg2_365d_survives_10d,
        "neg2_immediate_drop_breaks_live_7d_cert": neg2_immediate_drop_breaks_7d,
        "neg3_compromised_mirror_backdates_wire_ts": neg3_wire_ts_backdated,
        "pos_maxserial_keeps_pre_freeze_cert": pos_pre_ok,
        "pos_maxserial_blocks_backdated_post_freeze_cert": not pos_post_blocked,
        "pos_maxserial_tolerates_catchup_signing": catchup_fails_wire_cutoff and pos_pre_ok,
        "pos_multilog_tail_revocation_works": pos_multilog_l2_ok and not pos_multilog_l1_tail_blocked,
        "pos_per_cosigner_notafter_blocks_365d_and_future_7d": (
            pos_7d_grace_ok and not pos_365d_blocked and not pos_future_7d_blocked
        ),
        "pos_fail_closed_index_bounds_block_retired_only": (
            not pos_old_past_cutoff_blocked
            and not pos_old_unlisted_log2_fail_closed
            and pos_new_mir_30d_post_rot_ok
            and pos_old_pre_cutoff_ok
        ),
        "pos_compromise_requires_immediate_removal": (
            caveat_compromised_bypasses_index_bound and not caveat_immediate_removal_blocks
        ),
        "pos_sec74_cache_flush_blocks_compromised_landmark": (
            stale_cache_accepts_after_removal and flushed_cache_blocks_after_removal
        ),
        "pos_post_block_reason": pos_post_reason,
    }


def main() -> int:
    res = run()
    print("[PASS] WGLC Issue #1: Cosigner retirement & CA freeze under timestamp=0")
    for k, v in res.items():
        print(f"  {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
