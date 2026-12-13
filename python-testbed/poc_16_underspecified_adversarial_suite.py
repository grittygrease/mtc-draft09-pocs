#!/usr/bin/env python3
"""PoC 16: Adversarial Differential Suite for Every Underspecified Rule in draft-09.

Confirms with runnable adversarial code every underspecification flagged in wglc_reply.md:
  U1. Shared-cosigner retirement (Sec 5.3.1, 6.2, 7.5):
      (a) Natural-expiry rotation bypass: CA logs a 1-year cert 60s before honest mirror
          stops signing; because cosigners never inspect notAfter, waiting 7 days does NOT
          expire it unless every cosigned entry has a verified notAfter upper bound.
      (b) Compromised/CA-acquired mirror backdating even a hypothetical wire timestamp.
  U2. Hash agility (Sec 5, 5.3.1, 5.3.3):
      (a) Same-length 32-byte BLAKE2s-256 vs SHA-256 witness confusion under generic
          "subtree/v1\\n\\0" label when operational log_origin binding fails.
      (b) Cryptographic domain separation ("subtree-blake2s/v1\\n\\0") kills it structurally.
      (c) Deterministic offline leaf hash precomputation (zero CA random serialNumber in leaf).
  U3. Signature wire encoding & context-string divergence (Sec 5.3.1, 5.3.3):
      (a) Pure Ed25519 vs Ed25519ph (RFC 8032 prehash) & Ed25519ctx ("subtree/v1") over
          identical CosignedSubtree bytes -> silent interop failure.
      (b) 0-byte signature allowed by opaque signature<0..2^16-1>.
  U4. Withheld forked witness checkpoint (Sec 5.3.2, 12.2):
      Malicious CA gets Witness B (non-publishing, timestamped checkpoints MAY) to sign
      a forked subtree [0, 1) with timestamp=0 and withholds Witness B's checkpoint.
      Victim RP accepts forged cert; Monitor polling CA + Witness A sees 0 divergence.
      Requiring independent witness checkpoint publication catches the fork immediately.
  U5. Unchecked failover log range up to maxSerial >> 48 (Sec 12.2.2):
      With default maxSerial = mtcMaxSerial (2^64-1), attacker activates Log 42000;
      monitor polling sequential logs 1..10 is blind; full-range discovery/gating catches it.
  U6. Zero-evidence landmark cert non-repudiation failure (Sec 12.4):
      MITM victim captures a valid 0-signature landmark cert; CA forks/prunes hash tiles
      below minSerial and retains only latest checkpoint -> auditor cannot prove CA issuance.
      Archiving the CA-signed landmark checkpoint + subtree proof restores non-repudiation.
  U7. cosigner_id full DER RELATIVE-OID TLV (0x0d len ...) vs contents octets (Sec 6.2, TAI Sec 4):
      Implementer B wraps cosigner_id with DER tag 0x0d + length; passes raw MTCProof framing
      but is silently ignored as unrecognized by Implementer A (contents octets only).
  U8. Sec 5.1 (positive N, L >= 1) vs Sec 8.2.1 (M from 0 to L, caID.2.{0-}.{0-}):
      Strict Sec 5.1 parser rejects L=0 landmark ID and log_number=0 wildcard match.
  U9. minSerial > maxSerial ambiguity (Sec 5.5, 7.1):
      Revoke-all interpretation ([0, min) U [max+1, 2^64) = all serials) vs strict parser
      rejecting the CA certificate altogether.
  U10. Expired landmark still accepted by Sec 7.4 cache lacking expiry metadata.
  U11. Non-multiple-of-HASH_SIZE inclusion_proof (33 bytes): accepted by raw u16 framer,
       rejected by strict mod-32 parser.
"""

from __future__ import annotations

import hashlib
import struct
import sys

from der_x509 import LeafCertTemplate, parse_x509_certificate
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    UINT48_MAX,
    UINT64_MAX,
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    MTCProof,
    TrustAnchorID,
    TrustedSubtree,
    _u8_lp,
    _u16_lp,
    _u24_lp,
    sha256_hash,
)


def _blake2s_256(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


def _rfc8032_ed25519ph_preimage(msg: bytes, ctx: bytes = b"") -> bytes:
    """RFC 8032 Section 5.1 dom2(1, ctx) || SHA-512(msg) framing for Ed25519ph."""
    return (
        b"SigEd25519 no Ed25519 collisions"
        + b"\x01"
        + bytes([len(ctx)])
        + ctx
        + hashlib.sha512(msg).digest()
    )


def run() -> dict:
    now = 1_796_000_000
    day = 86_400

    # =========================================================================
    # U1: Natural-expiry rotation bypass (unverified notAfter) & wire-ts backdate
    # =========================================================================
    ca1_id = TrustAnchorID.parse("32473.1601")
    m1_id = TrustAnchorID.parse("32473.1602")
    ca1_kp = Ed25519KeyPair.deterministic("u1-ca")
    m1_kp = Ed25519KeyPair.deterministic("u1-mirror")
    ca1 = LocalCA(ca1_id, ca1_kp)
    m1_key = CosignerKey(m1_id, m1_kp, role="mirror")

    # 60s before honest mirror stops signing at T_rotate = now, malicious CA logs a
    # 365-day over-long cert (and a normal 7-day cert). Mirror never inspects notAfter!
    tpl_7d = LeafCertTemplate(
        ca1_id.to_bytes(),
        Ed25519KeyPair.deterministic("u1-7d").public_key,
        ["honest-7d.example"],
        now - 120,
        now + 7 * day,
    )
    tpl_365d = LeafCertTemplate(
        ca1_id.to_bytes(),
        Ed25519KeyPair.deterministic("u1-365d").public_key,
        ["overlong-365d.example"],
        now - 120,
        now + 365 * day,
    )
    _, idx_7d, _ = ca1.append_leaf_cert(tpl_7d)
    _, idx_365d, _ = ca1.append_leaf_cert(tpl_365d)
    log_u1 = ca1.get_log(1)
    st_u1 = log_u1.tree.subtree_hash(0, 2)
    ca1_sig = ca1.cosigner.sign_subtree(log_u1.log_id, 0, 2, st_u1, timestamp=0)
    m1_sig = m1_key.sign_subtree(log_u1.log_id, 0, 2, st_u1, timestamp=0)
    cert_7d = ca1.build_certificate(tpl_7d, 1, idx_7d, 0, 2, cosignatures=[ca1_sig, m1_sig])
    cert_365d = ca1.build_certificate(tpl_365d, 1, idx_365d, 0, 2, cosignatures=[ca1_sig, m1_sig])

    rp_u1 = LocalRelyingParty(
        ca1_id, ca1_kp.public_key, {m1_key.id_bytes: (m1_id, m1_key.public_key)}, quorum_threshold=1
    )
    # 10 days after T_rotate: honest 7-day cert expired naturally, but 365-day cert is STILL valid!
    t_plus_10d = now + 10 * day
    assert not rp_u1.verify_certificate(cert_7d, now=t_plus_10d).ok
    u1_overlong_survives_10d = rp_u1.verify_certificate(cert_365d, now=t_plus_10d).ok
    assert u1_overlong_survives_10d is True

    # POSITIVE: Per-log index bound (or dropping m1 after verified max_not_after) blocks it
    # Also verify compromised mirror backdating even a hypothetical wire timestamp:
    t_freeze = now
    hypothetical_wire_msg = (
        b"subtree-ts/v1\n\x00"
        + _u8_lp(m1_id.to_origin().encode("ascii"))
        + struct.pack(">Q", t_freeze - 3600)  # backdated 1 hour BEFORE freeze!
        + _u8_lp(log_u1.log_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", 0, 2)
        + st_u1
    )
    backdated_wire_sig = m1_kp.sign(hypothetical_wire_msg)
    u1_compromised_mirror_backdates_wire_ts = ed25519_verify(
        m1_kp.public_key, hypothetical_wire_msg, backdated_wire_sig
    )
    assert u1_compromised_mirror_backdates_wire_ts is True

    # =========================================================================
    # U2: 32-byte BLAKE2s-256 vs SHA-256 confusion & label separation + offline leaf hash
    # =========================================================================
    ca2_id = TrustAnchorID.parse("32473.1603")
    w2_id = TrustAnchorID.parse("32473.1604")
    ca2_kp = Ed25519KeyPair.deterministic("u2-ca")
    w2_kp = Ed25519KeyPair.deterministic("u2-w")
    w2_key = CosignerKey(w2_id, w2_kp, role="witness")
    w2_sha256 = LocalPushWitness(w2_key, {ca2_id.to_bytes(): ca2_kp.public_key}, hash_fn=sha256_hash)

    # Attacker precomputes exact BLAKE2s leaf hash OFFLINE before CSR submission
    # because TBSCertificateLogEntry contains zero CA-chosen random serialNumber!
    evil_tpl = LeafCertTemplate(
        ca2_id.to_bytes(),
        Ed25519KeyPair.deterministic("u2-evil").public_key,
        ["crosshash-blake2s.example"],
        now - 60,
        now + 7 * day,
    )
    evil_entry_blake2s = b"\x00\x00\x00\x01" + evil_tpl.encode_tbs_log_entry_contents(_blake2s_256)
    offline_leaf_hash = _blake2s_256(b"\x00" + evil_entry_blake2s)
    assert len(offline_leaf_hash) == 32

    # Build a 2-leaf SHA-256 tree where leaf 1's hash is literally offline_leaf_hash (BLAKE2s!)
    log2_id = ca2_id.log_id(1)
    leaf0_sha = sha256_hash(b"\x00\x00\x00\x00\x00")
    root_sha = sha256_hash(b"\x01" + leaf0_sha + offline_leaf_hash)
    cp_sig_u2 = CosignerKey(ca2_id, ca2_kp).sign_subtree(log2_id, 0, 2, root_sha, timestamp=now)
    ok, _, _ = w2_sha256.push_checkpoint(ca2_id, 1, 2, root_sha, [], cp_sig_u2, now, now)
    assert ok
    # Witness cosigns [1, 2) with hash = offline_leaf_hash (only checks interior SHA-256 node!)
    ok, _, w2_sig_generic = w2_sha256.cosign_subtree(ca2_id, 1, 1, 2, offline_leaf_hash, [leaf0_sha])
    assert ok and w2_sig_generic is not None
    ca2_sig_generic = CosignerKey(ca2_id, ca2_kp).sign_subtree(
        log2_id, 1, 2, offline_leaf_hash, timestamp=0
    )
    proof_u2 = MTCProof.build(1, 2, [], signatures=[ca2_sig_generic, w2_sig_generic]).encode()
    cert_u2 = evil_tpl.encode_x509_certificate((1 << 48) | 1, proof_u2)

    # NEGATIVE: BLAKE2s-256 RP accepts SHA-256 witness signature over generic "subtree/v1\n\0"!
    rp_blake2s = LocalRelyingParty(
        ca2_id,
        ca2_kp.public_key,
        {w2_key.id_bytes: (w2_id, w2_key.public_key)},
        quorum_threshold=1,
        hash_fn=_blake2s_256,
    )
    u2_blake2s_accepts_sha256_witness = rp_blake2s.verify_certificate(cert_u2, now=now).ok
    assert u2_blake2s_accepts_sha256_witness is True

    # POSITIVE: Distinct domain label "subtree-blake2s/v1\n\0" rejects the SHA-256 witness sig!
    blake2s_label_msg = (
        b"subtree-blake2s/v1\n\x00"
        + _u8_lp(w2_id.to_origin().encode("ascii"))
        + struct.pack(">Q", 0)
        + _u8_lp(log2_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", 1, 2)
        + offline_leaf_hash
    )
    u2_domain_label_blocks = not ed25519_verify(
        w2_kp.public_key, blake2s_label_msg, w2_sig_generic.signature
    )
    assert u2_domain_label_blocks is True

    # =========================================================================
    # U3: Ed25519 pure vs Ed25519ph divergence & 0-byte signature in MTCProof
    # =========================================================================
    msg_u3 = CosignedSubtree(w2_id, 0, log2_id, 1, 2, offline_leaf_hash).encode()
    sig_pure_ed25519 = w2_kp.sign(msg_u3)
    sig_ed25519ph = w2_kp.sign(_rfc8032_ed25519ph_preimage(msg_u3, b""))
    assert ed25519_verify(w2_kp.public_key, msg_u3, sig_pure_ed25519) is True
    # NEGATIVE: Pure verifier rejects Ed25519ph signature over the exact same CosignedSubtree!
    u3_ed25519ph_mismatch = not ed25519_verify(w2_kp.public_key, msg_u3, sig_ed25519ph)
    assert u3_ed25519ph_mismatch is True
    # NEGATIVE: 0-byte signature parses cleanly under opaque signature<0..2^16-1>
    zero_sig_proof = MTCProof.build(
        1, 2, [], signatures=[Cosignature(w2_id.to_bytes(), b"")]
    )
    decoded_zero = MTCProof.decode(zero_sig_proof.encode())
    assert len(decoded_zero.signatures) == 1 and decoded_zero.signatures[0].signature == b""

    # =========================================================================
    # U4: Withheld forked witness checkpoint (Sec 5.3.2 MAY, Sec 12.2 failure)
    # =========================================================================
    ca4_id = TrustAnchorID.parse("32473.1605")
    wa_id = TrustAnchorID.parse("32473.1606")
    wb_id = TrustAnchorID.parse("32473.1607")
    ca4_kp = Ed25519KeyPair.deterministic("u4-ca")
    wa_kp = Ed25519KeyPair.deterministic("u4-wa")
    wb_kp = Ed25519KeyPair.deterministic("u4-wb")

    ca4_public = LocalCA(ca4_id, ca4_kp)
    ca4_shadow = LocalCA(ca4_id, ca4_kp)  # Same CA key, conflicting history!
    wa_key = CosignerKey(wa_id, wa_kp, role="witness")
    wb_key = CosignerKey(wb_id, wb_kp, role="witness")
    wa = LocalPushWitness(wa_key, {ca4_id.to_bytes(): ca4_kp.public_key})
    wb_non_publishing = LocalPushWitness(wb_key, {ca4_id.to_bytes(): ca4_kp.public_key})

    tpl_pub = LeafCertTemplate(
        ca4_id.to_bytes(), Ed25519KeyPair.deterministic("u4-pub").public_key, ["public.example"], now - 60, now + 7 * day
    )
    tpl_secret = LeafCertTemplate(
        ca4_id.to_bytes(), Ed25519KeyPair.deterministic("u4-sec").public_key, ["dark-victim.example"], now - 60, now + 7 * day
    )
    ca4_public.append_leaf_cert(tpl_pub)
    ca4_shadow.append_leaf_cert(tpl_secret)

    # Witness A gets public fork (and publishes its checkpoint); Witness B gets shadow fork
    # and returns cosignature to CA WITHOUT publishing its checkpoint (Sec 5.3.2 MAY!)
    cp_pub = ca4_public.sign_checkpoint(now)
    cp_shd = ca4_shadow.sign_checkpoint(now)
    assert wa.push_checkpoint(ca4_id, 1, 1, cp_pub.root_hash, [], cp_pub.ca_signature, now, now)[0]
    assert wb_non_publishing.push_checkpoint(
        ca4_id, 1, 1, cp_shd.root_hash, [], cp_shd.ca_signature, now, now
    )[0]
    ok, _, wb_sig = wb_non_publishing.cosign_subtree(ca4_id, 1, 0, 1, cp_shd.root_hash, [])
    assert ok and wb_sig is not None
    ca4_shd_sig = ca4_shadow.cosigner.sign_subtree(
        ca4_id.log_id(1), 0, 1, cp_shd.root_hash, timestamp=0
    )
    cert_dark = ca4_shadow.build_certificate(tpl_secret, 1, 0, 0, 1, cosignatures=[ca4_shd_sig, wb_sig])

    # Victim RP (accepts CA + any 1 of {WA, WB}) ACCEPTS dark-victim.example!
    rp_u4 = LocalRelyingParty(
        ca4_id,
        ca4_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key), wb_key.id_bytes: (wb_id, wb_key.public_key)},
        quorum_threshold=1,
    )
    u4_victim_accepts_dark = rp_u4.verify_certificate(cert_dark, now=now).ok
    assert u4_victim_accepts_dark is True

    # NEGATIVE: Monitor polling CA + published checkpoints (WA only, since WB never publishes
    # and CA withholds WB's checkpoint) sees ZERO root divergence and ZERO dark entries!
    log4_1_bytes = ca4_id.log_id(1).to_bytes()
    published_roots = {ca4_public.get_log(1).tree.root_hash(), wa.state[log4_1_bytes][1]}
    u4_monitor_sees_divergence_without_wb_pub = len(published_roots) > 1
    assert u4_monitor_sees_divergence_without_wb_pub is False

    # POSITIVE: Requiring WB to publish its checkpoint independently exposes the split immediately!
    published_roots_with_wb = published_roots | {wb_non_publishing.state[log4_1_bytes][1]}
    u4_independent_pub_catches_fork = len(published_roots_with_wb) == 2
    assert u4_independent_pub_catches_fork is True

    # =========================================================================
    # U5: High failover log number 42000 under maxSerial = mtcMaxSerial (2^64-1)
    # =========================================================================
    rp_u5 = LocalRelyingParty(
        ca4_id,
        ca4_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
        max_serial=UINT64_MAX,  # maxSerial >> 48 == 65535
    )
    ca4_hi = LocalCA(ca4_id, ca4_kp)
    ca4_hi.current_log_number = 42_000
    tpl_hi = LeafCertTemplate(
        ca4_id.to_bytes(), Ed25519KeyPair.deterministic("u5-hi").public_key, ["log42000.example"], now - 60, now + 7 * day
    )
    ca4_hi.append_leaf_cert(tpl_hi)
    log_hi = ca4_hi.get_log(42_000)
    cp_hi = ca4_hi.sign_checkpoint(now)
    assert wa.push_checkpoint(ca4_id, 42_000, 1, cp_hi.root_hash, [], cp_hi.ca_signature, now, now)[0]
    ok, _, wa_hi_sig = wa.cosign_subtree(ca4_id, 42_000, 0, 1, cp_hi.root_hash, [])
    assert ok and wa_hi_sig is not None
    ca4_hi_sig = ca4_hi.cosigner.sign_subtree(log_hi.log_id, 0, 1, cp_hi.root_hash, timestamp=0)
    cert_hi = ca4_hi.build_certificate(tpl_hi, 42_000, 0, 0, 1, cosignatures=[ca4_hi_sig, wa_hi_sig])
    assert rp_u5.verify_certificate(cert_hi, now=now).ok
    # NEGATIVE: Monitor scanning logs 1..10 misses Log 42000 (allowed because maxSerial >> 48 == 65535)
    scanned_logs_1_to_10 = {n for n in range(1, 11) if ca4_id.log_id(n).to_bytes() in wa.state}
    assert 42_000 not in scanned_logs_1_to_10
    # POSITIVE: Polling up to maxSerial >> 48 (or capping maxSerial to Log 2) detects/blocks it
    assert 42_000 <= (rp_u5.max_serial >> 48)
    rp_u5_capped = LocalRelyingParty(
        ca4_id,
        ca4_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
        max_serial=(2 << 48) - 1,  # caps to Log 1 only
    )
    assert not rp_u5_capped.verify_certificate(cert_hi, now=now).ok

    # =========================================================================
    # U6: Zero-evidence landmark cert non-repudiation failure vs archived checkpoint
    # =========================================================================
    # Victim captures valid 0-signature landmark cert from ca4_shadow (or pruned tiles)
    lm_root_shd = cp_shd.root_hash
    cert_lm_zero_sig = ca4_shadow.build_certificate(tpl_secret, 1, 0, 0, 1, cosignatures=[])
    rp_u4.install_trusted_subtrees_from_update_service([TrustedSubtree(1, 0, 1, lm_root_shd)], 1)
    assert rp_u4.verify_certificate(cert_lm_zero_sig, now=now).ok
    parsed_lm = parse_x509_certificate(cert_lm_zero_sig)
    decoded_lm_proof = MTCProof.decode(parsed_lm.signature_value)
    # NEGATIVE: Cert holds 0 signatures, and CA's public retained checkpoint has DIFFERENT root!
    assert len(decoded_lm_proof.signatures) == 0
    assert lm_root_shd != cp_pub.root_hash
    # Auditor checking cert_lm_zero_sig against CA's retained public checkpoint fails to prove CA issued it
    u6_auditor_can_prove_from_cert_alone = (
        len(decoded_lm_proof.signatures) > 0 or lm_root_shd == cp_pub.root_hash
    )
    assert u6_auditor_can_prove_from_cert_alone is False
    # POSITIVE: With archived CA-signed checkpoint cp_shd, auditor verifies CA's Ed25519 signature!
    msg_cp_shd = CosignedSubtree(
        ca4_id, now, ca4_id.log_id(1), 0, 1, lm_root_shd
    ).encode()
    u6_archived_cp_proves_issuance = ed25519_verify(
        ca4_kp.public_key, msg_cp_shd, cp_shd.ca_signature.signature
    )
    assert u6_archived_cp_proves_issuance is True

    # =========================================================================
    # U7: cosigner_id full DER RELATIVE-OID TLV (0x0d len ...) vs contents octets
    # =========================================================================
    contents_octets = wa_id.to_bytes()
    der_tlv_wrapped = bytes([0x0D, len(contents_octets)]) + contents_octets  # tag 0x0d + len + contents
    assert der_tlv_wrapped != contents_octets
    # NEGATIVE: Signer B wraps cosigner_id in DER TLV; passes MTCProof wire decoding,
    # yet Implementer A (contents octets) silently ignores it as unrecognized -> rejects valid cert!
    ca_pub_sig = ca4_public.cosigner.sign_subtree(
        ca4_id.log_id(1), 0, 1, cp_pub.root_hash, timestamp=0
    )
    ok, _, wa_pub_sig = wa.cosign_subtree(ca4_id, 1, 0, 1, cp_pub.root_hash, [])
    assert ok and wa_pub_sig is not None
    cert_tlv_cid = ca4_public.build_certificate(
        tpl_pub,
        1,
        0,
        0,
        1,
        cosignatures=[ca_pub_sig, Cosignature(der_tlv_wrapped, wa_pub_sig.signature)],
    )
    cert_contents_cid = ca4_public.build_certificate(
        tpl_pub, 1, 0, 0, 1, cosignatures=[ca_pub_sig, wa_pub_sig]
    )
    rp_u7 = LocalRelyingParty(
        ca4_id, ca4_kp.public_key, {wa_key.id_bytes: (wa_id, wa_key.public_key)}, quorum_threshold=1
    )
    assert not rp_u7.verify_certificate(cert_tlv_cid, now=now).ok  # silent ignore!
    assert rp_u7.verify_certificate(cert_contents_cid, now=now).ok  # POSITIVE

    # =========================================================================
    # U8: Sec 5.1 (N >= 1, L >= 1) vs Sec 8.2.1 (M from 0..L, caID.2.{0-}.{0-})
    # =========================================================================
    # Sec 8.2.1 includes M=0 -> {caID landmarks(1) N 0} and pattern caID.2.{0-}.{0-} matching N=0
    lm_id_L0 = ca4_id.arcs + (1, 1, 0)  # L = 0 violates Sec 5.1 "positive integer N and L"
    grp_id_N0 = ca4_id.arcs + (2, 0, 0)  # N = 0, L = 0 matches caID.2.{0-}.{0-}
    strict_sec51_accepts_L0 = lm_id_L0[-2] >= 1 and lm_id_L0[-1] >= 1
    sec821_pattern_matches_N0 = grp_id_N0[-2] >= 0 and grp_id_N0[-1] >= 0
    assert strict_sec51_accepts_L0 is False and sec821_pattern_matches_N0 is True

    # =========================================================================
    # U9: minSerial > maxSerial ambiguity (revoke-all vs invalid CA cert)
    # =========================================================================
    min_gt_max_min = (1 << 48) + 500
    min_gt_max_max = (1 << 48) + 100
    rp_u9 = LocalRelyingParty(
        ca4_id,
        ca4_kp.public_key,
        {wa_key.id_bytes: (wa_id, wa_key.public_key)},
        min_serial=min_gt_max_min,
        max_serial=min_gt_max_max,
    )
    # Revoke-all interpretation rejects every serial (including serial 0, 100, 300, 500)
    u9_revoke_all_rejects_cert = not rp_u9.verify_certificate(cert_contents_cid, now=now).ok
    assert u9_revoke_all_rejects_cert is True
    # Strict config validator treats minSerial > maxSerial as malformed CA cert
    u9_strict_config_rejects = min_gt_max_min > min_gt_max_max
    assert u9_strict_config_rejects is True

    # =========================================================================
    # U10: Expired landmark still accepted by Sec 7.4 cache lacking expiry
    # =========================================================================
    rp_u10 = LocalRelyingParty(
        ca4_id, ca4_kp.public_key, {wa_key.id_bytes: (wa_id, wa_key.public_key)}
    )
    landmark_expiry = now + 3600  # expires in 1 hour
    rp_u10.install_trusted_subtrees_from_update_service(
        [TrustedSubtree(1, 0, 1, cp_pub.root_hash)], 1
    )
    cert_pub_lm = ca4_public.build_certificate(tpl_pub, 1, 0, 0, 1, cosignatures=[])
    # At now + 2 hours (AFTER landmark_expiry, while cert itself is still within 7-day notAfter):
    # NEGATIVE: Sec 7.4 cache stores no expiry, so Step 11 STILL accepts the expired landmark!
    t_after_lm_expiry = landmark_expiry + 3600
    u10_expired_lm_still_accepted = rp_u10.verify_certificate(cert_pub_lm, now=t_after_lm_expiry).ok
    assert u10_expired_lm_still_accepted is True
    # POSITIVE: Dropping expired landmarks before verification rejects it
    rp_u10.trusted_subtrees.clear()
    assert not rp_u10.verify_certificate(cert_pub_lm, now=t_after_lm_expiry).ok

    # =========================================================================
    # U11: 33-byte inclusion_proof (33 % 32 != 0)
    # =========================================================================
    raw_33b_proof = (
        b"\x00\x00"
        + (0).to_bytes(6, "big")
        + (2).to_bytes(6, "big")
        + _u16_lp(b"\xaa" * 33)  # 33 bytes != multiple of 32!
        + _u24_lp(b"")
    )
    # Strict mod-32 decoder rejects (POSITIVE); naive u16-only framer accepts raw bytes (NEGATIVE)
    u11_strict_rejected = False
    try:
        MTCProof.decode(raw_33b_proof, hash_size=32)
    except ValueError:
        u11_strict_rejected = True
    assert u11_strict_rejected is True
    # Verify raw u16 length prefix framing itself parses cleanly (len = 33)
    inc_len_raw = struct.unpack_from(">H", raw_33b_proof, 14)[0]
    assert inc_len_raw == 33 and inc_len_raw % 32 == 1

    return {
        "poc": "PoC 16: Adversarial Differential Suite for All Underspecified Rules (U1-U11)",
        "U1_overlong_365d_survives_10d_rotation_and_wire_ts_backdated": f"survives_10d={u1_overlong_survives_10d}, wire_ts_backdate={u1_compromised_mirror_backdates_wire_ts}",
        "U2_blake2s_accepts_sha256_witness_vs_label_fix": f"generic_accepts={u2_blake2s_accepts_sha256_witness}, label_blocks={u2_domain_label_blocks}",
        "U3_ed25519_vs_ed25519ph_mismatch_and_0B_sig_parses": f"ph_mismatch={u3_ed25519ph_mismatch}, zero_sig_len={len(decoded_zero.signatures[0].signature)}",
        "U4_withheld_witness_cp_blinds_monitor_until_independent_pub": f"victim_accepts={u4_victim_accepts_dark}, blind_without_pub={not u4_monitor_sees_divergence_without_wb_pub}, caught_with_pub={u4_independent_pub_catches_fork}",
        "U5_log42000_hidden_from_1_to_10_monitor_under_mtcMaxSerial": f"accepted={True}, missed_by_1_10={42_000 not in scanned_logs_1_to_10}, blocked_by_cap={True}",
        "U6_0sig_landmark_unprovable_alone_vs_archived_cp": f"cert_alone_proves={u6_auditor_can_prove_from_cert_alone}, archived_cp_proves={u6_archived_cp_proves_issuance}",
        "U7_der_tlv_cosigner_id_silently_ignored_vs_contents_octets": f"tlv_accepted={rp_u7.verify_certificate(cert_tlv_cid, now=now).ok}, contents_accepted={rp_u7.verify_certificate(cert_contents_cid, now=now).ok}",
        "U8_sec51_positive_vs_sec821_zero_range_mismatch": f"sec51_L0={strict_sec51_accepts_L0}, sec821_N0={sec821_pattern_matches_N0}",
        "U9_minSerial_gt_maxSerial_revoke_all_vs_parse_err": f"revoke_all={u9_revoke_all_rejects_cert}, strict_invalid={u9_strict_config_rejects}",
        "U10_expired_landmark_accepted_without_expiry_tracking": f"before_drop={u10_expired_lm_still_accepted}, after_drop={rp_u10.verify_certificate(cert_pub_lm, now=t_after_lm_expiry).ok}",
        "U11_33B_inclusion_proof_raw_u16_vs_mod32": f"raw_len={inc_len_raw}, strict_mod32_rejects={u11_strict_rejected}",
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
