#!/usr/bin/env python3
"""Problem 08: Parser, Canonicalization, Verifier & Cached-Subtree Differentials.

Covers Companion PR items #2-#9 across draft-ietf-plants-merkle-tree-certs-09
Sections 5.1, 5.2.1, 5.3.1, 5.5, 6.2, 7.1, 7.2, 7.4, and 8.2.1.

Each check demonstrates both the NEGATIVE differential/attack and the POSITIVE fix.
"""

from __future__ import annotations

import pathlib
import re
import struct
import sys

TESTBED_DIR = pathlib.Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import (  # noqa: E402
    OID_MTC_PROOF,
    LeafCertTemplate,
    der_alg_id,
    der_bit_string,
    der_seq,
    parse_x509_certificate,
)
from ed25519_pure import Ed25519KeyPair, ed25519_verify  # noqa: E402
from mtc09 import (  # noqa: E402
    ENTRY_TYPE_NULL,
    MAX_LOG_ENTRY_BYTES,
    UINT48_MAX,
    UINT64_MAX,
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCLogEntryExtension,
    MTCProof,
    TrustAnchorID,
    TrustedSubtree,
    _u16_lp,
    _u24_lp,
    compute_entry_hash_single_pass,
    evaluate_inclusion_proof,
    hash_leaf,
    tai_sort_key,
)


def _decode_relative_oid_lenient(raw: bytes) -> tuple[int, ...]:
    """Lenient base-128 decoder that fails to reject non-minimal 0x80 prefixes."""
    arcs: list[int] = []
    pos = 0
    while pos < len(raw):
        val = 0
        while True:
            if pos >= len(raw):
                raise ValueError("truncated RELATIVE-OID")
            b = raw[pos]
            pos += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        arcs.append(val)
    return tuple(arcs)


def _decode_relative_oid_canonical_der(
    raw: bytes, *, max_bytes: int = 32
) -> tuple[int, ...]:
    """Strict DER X.690 RELATIVE-OID decoder enforcing 1..max_bytes and minimal arcs."""
    if not raw or len(raw) > max_bytes:
        raise ValueError(f"RELATIVE-OID length {len(raw)} outside 1..{max_bytes}")
    arcs: list[int] = []
    pos = 0
    while pos < len(raw):
        if raw[pos] == 0x80:
            raise ValueError("non-minimal base-128 arc (leading 0x80)")
        val = 0
        while True:
            if pos >= len(raw):
                raise ValueError("truncated RELATIVE-OID")
            b = raw[pos]
            pos += 1
            val = (val << 7) | (b & 0x7F)
            if (b & 0x80) == 0:
                break
        arcs.append(val)
    return tuple(arcs)


def _decode_null_entry_strict(raw: bytes) -> MTCLogEntry:
    """Strict Sec 5.2.1 null_entry decoder requiring empty (00 00) extensions."""
    entry = MTCLogEntry.decode(raw)
    if entry.entry_type == ENTRY_TYPE_NULL and entry.extensions:
        raise ValueError("null_entry MUST have empty extensions")
    return entry


def _build_cert_with_raw_proof(
    tpl: LeafCertTemplate,
    serial: int,
    raw_proof: bytes,
    *,
    outer_sig_alg_tlv: bytes | None = None,
) -> bytes:
    """Wrap TBSCertificate + custom raw MTCProof bytes + optional outer sigAlg."""
    tbs = tpl.encode_tbs_certificate(serial)
    outer_alg = (
        outer_sig_alg_tlv
        if outer_sig_alg_tlv is not None
        else der_alg_id(OID_MTC_PROOF)
    )
    return der_seq(tbs, outer_alg, der_bit_string(raw_proof, 0))


def check_oversize_entry_and_extensions(now: int) -> None:
    """1. Oversized MTCLogEntry (>65535 B) & unordered/dup MTCProof.extensions."""
    ca_id = TrustAnchorID.parse("32473.801")
    w_id = TrustAnchorID.parse("32473.802")
    ca_kp = Ed25519KeyPair.deterministic("p08-case1-ca")
    w_kp = Ed25519KeyPair.deterministic("p08-case1-w1")

    ca = LocalCA(ca_id, ca_kp)
    w_key = CosignerKey(w_id, w_kp, role="witness")
    witness = LocalPushWitness(w_key, {ca_id.to_bytes(): ca_kp.public_key})

    # (a) Oversized MTCLogEntry via Private Use extension 0xF000 (65,450 B payload)
    oversize_exts = [MTCLogEntryExtension(0xF000, b"\x41" * 65450)]
    tpl_a = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case1-leaf-a").public_key,
        ["oversize-entry.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx_a, raw_a = ca.append_leaf_cert(
        tpl_a, extensions=oversize_exts, enforce_max_size=False
    )
    assert len(raw_a) > MAX_LOG_ENTRY_BYTES

    # (b) Unordered + duplicate Private Use extensions (0xF002, 0xF001, 0xF001)
    bad_order_exts = [
        MTCLogEntryExtension(0xF002, b"first"),
        MTCLogEntryExtension(0xF001, b"second"),
        MTCLogEntryExtension(0xF001, b"duplicate"),
    ]
    tpl_b = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case1-leaf-b").public_key,
        ["dup-ext.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx_b, _ = ca.append_leaf_cert(
        tpl_b, extensions=bad_order_exts, enforce_ext_order=False
    )

    # (c) Valid sorted unique extensions (0xF001, 0xF002)
    good_exts = [
        MTCLogEntryExtension(0xF001, b"first"),
        MTCLogEntryExtension(0xF002, b"second"),
    ]
    tpl_c = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case1-leaf-c").public_key,
        ["good-ext.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx_c, _ = ca.append_leaf_cert(tpl_c, extensions=good_exts)

    log1 = ca.get_log(1)
    cp = ca.sign_checkpoint(now)
    ok, _, _ = witness.push_checkpoint(ca_id, 1, 3, cp.root_hash, [], cp.ca_signature, now, now)
    assert ok
    st_hash = log1.tree.subtree_hash(0, 3)
    ok, _, w_sig = witness.cosign_subtree(ca_id, 1, 0, 3, st_hash, [])
    assert ok and w_sig is not None
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 3, st_hash, timestamp=0)

    cert_a = ca.build_certificate(
        tpl_a, 1, idx_a, 0, 3, cosignatures=[ca_sig, w_sig], extensions=oversize_exts
    )
    cert_b = ca.build_certificate(
        tpl_b,
        1,
        idx_b,
        0,
        3,
        cosignatures=[ca_sig, w_sig],
        extensions=bad_order_exts,
        enforce_ext_order=False,
    )
    cert_c = ca.build_certificate(
        tpl_c, 1, idx_c, 0, 3, cosignatures=[ca_sig, w_sig], extensions=good_exts
    )

    rp = LocalRelyingParty(
        ca_id, ca_kp.public_key, {w_key.id_bytes: (w_id, w_key.public_key)}, quorum_threshold=1
    )

    # NEGATIVE: Literal Sec 7.2 single-pass RP accepts oversize and unordered/dup certs,
    # while strict Sec 5.2.1 Monitor rejects both (accepting only cert_c).
    assert rp.verify_certificate(cert_a, now=now, single_pass=True, strict_section_521=False).ok
    assert rp.verify_certificate(cert_b, now=now, single_pass=True, strict_section_521=False).ok
    monitor = LocalMonitor()
    monitor.scan_log(log1)
    assert len(monitor.observations) == 1 and len(monitor.rejected_entries) == 2

    # POSITIVE: Hardened RP (strict_section_521=True) rejects oversize & unordered/dup,
    # and accepts valid ascending unique extensions.
    assert not rp.verify_certificate(cert_a, now=now, strict_section_521=True).ok
    assert not rp.verify_certificate(cert_b, now=now, strict_section_521=True).ok
    assert rp.verify_certificate(cert_c, now=now, strict_section_521=True).ok

    print(
        f"[PASS] 1. Oversize MTCLogEntry ({len(raw_a)}B > {MAX_LOG_ENTRY_BYTES}B) "
        f"& Unordered/Dup Extensions (0xF002,0xF001,0xF001): "
        f"literal_7.2=ACCEPT, strict_5.2.1=REJECT, clean=ACCEPT"
    )


def check_null_entry_extensions() -> None:
    """2. 4 KB-extension null_entry vs canonical 4-byte 00 00 00 00."""
    null_with_exts = MTCLogEntry(
        entry_type=ENTRY_TYPE_NULL,
        body=b"",
        extensions=(MTCLogEntryExtension(0xF000, b"\x55" * 4096),),
    )
    null_raw = null_with_exts.encode()
    assert len(null_raw) == 4104

    # NEGATIVE: draft-09 Sec 5.2.1 parser accepts 4,104-byte null_entry with opaque extension
    decoded_bad = MTCLogEntry.decode(null_raw)
    assert decoded_bad.entry_type == ENTRY_TYPE_NULL and len(decoded_bad.extensions) == 1

    # POSITIVE: Canonical null_entry is 4 bytes (00 00 00 00); tightened parser rejects 4 KB ext
    canon_null = MTCLogEntry.null_entry().encode()
    assert canon_null == b"\x00\x00\x00\x00"
    assert _decode_null_entry_strict(canon_null).entry_type == ENTRY_TYPE_NULL
    rejected = False
    try:
        _decode_null_entry_strict(null_raw)
    except ValueError:
        rejected = True
    assert rejected

    print(
        f"[PASS] 2. null_entry Extensions: "
        f"unconstrained_len={len(null_raw)}B accepted by -09, "
        f"canonical={canon_null.hex()} (4B), strict_rejects_4KB={rejected}"
    )


def check_cosigner_id_canonicalization(now: int) -> None:
    """3. Non-minimal 0x80 RELATIVE-OID (2-of-2 bypass), >32 B TAI, & 0x0d TLV trap."""
    ca_id = TrustAnchorID.parse("32473.803")
    w1_id = TrustAnchorID.parse("32473.804")
    w2_id = TrustAnchorID.parse("32473.805")
    ca_kp = Ed25519KeyPair.deterministic("p08-case3-ca")
    w1_kp = Ed25519KeyPair.deterministic("p08-case3-w1")
    w2_kp = Ed25519KeyPair.deterministic("p08-case3-w2")

    ca = LocalCA(ca_id, ca_kp)
    w1 = CosignerKey(w1_id, w1_kp, role="witness")
    tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case3-leaf").public_key,
        ["oid-canon.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx0, _ = ca.append_leaf_cert(tpl)
    log1 = ca.get_log(1)
    st_hash = log1.tree.subtree_hash(0, 1)
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 1, st_hash, timestamp=0)
    w1_sig = w1.sign_subtree(log1.log_id, 0, 1, st_hash, timestamp=0)

    # (a) Non-minimal leading 0x80 byte passes Sec 6.2 raw (len, bytes) order
    canon_w1 = w1_id.to_bytes()
    nonmin_w1 = b"\x80" + canon_w1
    assert tai_sort_key(canon_w1) < tai_sort_key(nonmin_w1)
    assert _decode_relative_oid_lenient(canon_w1) == _decode_relative_oid_lenient(nonmin_w1)

    dup_proof = MTCProof.build(
        0,
        1,
        [],
        signatures=[
            ca_sig,
            Cosignature(canon_w1, w1_sig.signature),
            Cosignature(nonmin_w1, w1_sig.signature),
        ],
    )
    decoded_dup = MTCProof.decode(dup_proof.encode())
    assert len(decoded_dup.signatures) == 3

    # NEGATIVE: Lenient ASCII-keyed verifier counts W1 twice -> 2-of-2 bypassed with 1 witness
    ascii_witnesses = {w1_id.to_origin(): w1.public_key, w2_id.to_origin(): w2_kp.public_key}
    naive_count = 0
    for cs in decoded_dup.signatures:
        if cs.cosigner_id == ca_id.to_bytes():
            continue
        arcs = _decode_relative_oid_lenient(cs.cosigner_id)
        origin = "oid/1.3.6.1.4.1." + ".".join(str(a) for a in arcs)
        if origin in ascii_witnesses:
            msg = CosignedSubtree(TrustAnchorID(arcs), 0, log1.log_id, 0, 1, st_hash).encode()
            if ed25519_verify(ascii_witnesses[origin], msg, cs.signature):
                naive_count += 1
    assert naive_count == 2

    # POSITIVE: Strict canonical DER RELATIVE-OID check rejects 0x80 prefix and >32 B TAIs
    strict_rejected_0x80 = False
    try:
        _decode_relative_oid_canonical_der(nonmin_w1)
    except ValueError:
        strict_rejected_0x80 = True
    assert strict_rejected_0x80
    assert _decode_relative_oid_canonical_der(canon_w1) == w1_id.arcs

    # (b) >=61-byte binary TAI overflows CosignedSubtree.cosigner_name (<1..255>); 32-byte cap fits
    tai_60b = TrustAnchorID(tuple([127] * 60))
    tai_61b = TrustAnchorID(tuple([127] * 61))
    tai_64b = TrustAnchorID(tuple([127] * 64))
    assert len(tai_60b.to_origin().encode("ascii")) == 255
    assert len(tai_61b.to_origin().encode("ascii")) == 259 > 255
    assert len(tai_64b.to_bytes()) == 64 <= 255
    assert len(tai_64b.to_origin().encode("ascii")) == 271 > 255

    strict_rejected_64b = False
    try:
        _decode_relative_oid_canonical_der(tai_64b.to_bytes())
    except ValueError:
        strict_rejected_64b = True
    assert strict_rejected_64b

    overflow_61b = False
    try:
        CosignedSubtree(tai_61b, 0, log1.log_id, 0, 1, st_hash).encode()
    except ValueError:
        overflow_61b = True
    assert overflow_61b

    tai_32b = TrustAnchorID(tuple([127] * 32))
    assert len(tai_32b.to_bytes()) == 32
    assert len(tai_32b.to_origin().encode("ascii")) <= 255
    assert len(CosignedSubtree(tai_32b, 0, log1.log_id, 0, 1, st_hash).encode()) > 0

    # (c) DER TLV (0x0d len ...) silent-ignore trap vs contents octets
    tlv_w1 = bytes([0x0D, len(canon_w1)]) + canon_w1
    cert_tlv = ca.build_certificate(
        tpl, 1, idx0, 0, 1, cosignatures=[ca_sig, Cosignature(tlv_w1, w1_sig.signature)]
    )
    cert_canon = ca.build_certificate(tpl, 1, idx0, 0, 1, cosignatures=[ca_sig, w1_sig])
    rp = LocalRelyingParty(
        ca_id, ca_kp.public_key, {w1.id_bytes: (w1_id, w1.public_key)}, quorum_threshold=1
    )
    # NEGATIVE: DER TLV passes MTCProof.decode yet is silently ignored as unrecognized -> rejects valid cert
    parsed_tlv = parse_x509_certificate(cert_tlv)
    assert len(MTCProof.decode(parsed_tlv.signature_value).signatures) == 2
    assert not rp.verify_certificate(cert_tlv, now=now).ok
    # POSITIVE: Contents octets only is recognized and accepted
    assert rp.verify_certificate(cert_canon, now=now).ok

    # (d) Derived TrustAnchorID 32-byte headroom overflow (Sec 5.1 / 5.2 / 8.2.1):
    #     Appending a 1B discriminator, 3B log_number (<=65535), and 7B landmark_number
    #     (<=2^48-1) adds up to 11 bytes, leaving a 21-byte caID budget for full single-log ranges.
    ca_id_22b = TrustAnchorID(tuple([127] * 22))
    assert len(ca_id_22b.to_bytes()) == 22 <= 32
    max_log_num = 65_535
    max_lm_num = (1 << 48) - 1
    assert len(TrustAnchorID(ca_id_22b.arcs + (1, max_log_num, max_lm_num)).to_bytes()) == 33 > 32
    assert len(TrustAnchorID(ca_id_22b.arcs + (2, max_log_num, max_lm_num)).to_bytes()) == 33 > 32

    ca_id_30b = TrustAnchorID(tuple([127] * 30))
    assert len(ca_id_30b.to_bytes()) == 30 <= 32
    derived_log_30b = ca_id_30b.log_id(42_000)
    derived_lm_30b = TrustAnchorID(ca_id_30b.arcs + (1, 42_000, 100_000))
    derived_grp_30b = TrustAnchorID(ca_id_30b.arcs + (2, 42_000, 100_000))
    assert len(derived_log_30b.to_bytes()) == 34 > 32
    assert len(derived_lm_30b.to_bytes()) == 37 > 32
    assert len(derived_grp_30b.to_bytes()) == 37 > 32

    # POSITIVE: A 21-byte caID accommodates the full 11-byte single-log suffix (21 + 11 == 32 B).
    ca_id_21b = TrustAnchorID(tuple([127] * 21))
    assert len(ca_id_21b.log_id(max_log_num).to_bytes()) == 25 <= 32
    assert len(TrustAnchorID(ca_id_21b.arcs + (1, max_log_num, max_lm_num)).to_bytes()) == 32
    assert len(TrustAnchorID(ca_id_21b.arcs + (2, max_log_num, max_lm_num)).to_bytes()) == 32

    print(
        "[PASS] 3. cosigner_id Canonicalization & Derived TAI Headroom: "
        "0x80_bypass=2/2(1_witness), strict_DER_rejects_0x80_and_64B=True, "
        "22B_caID+11B_max=33B(>32B)_vs_21B_caID+11B_max=32B(OK), "
        "DER_TLV_silent_ignore=True_vs_contents=ACCEPT"
    )


def check_single_pass_step3_prefix(now: int) -> None:
    """4. Single-pass Sec 7.2 Step 3 missing 2-byte extensions length prefix."""
    ca_id = TrustAnchorID.parse("32473.806")
    w1_id = TrustAnchorID.parse("32473.807")
    ca_kp = Ed25519KeyPair.deterministic("p08-case4-ca")
    w1_kp = Ed25519KeyPair.deterministic("p08-case4-w1")

    ca = LocalCA(ca_id, ca_kp)
    w1 = CosignerKey(w1_id, w1_kp, role="witness")

    tpl0 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case4-leaf0").public_key,
        ["empty-sp.example"],
        now - 60,
        now + 7 * 86400,
    )
    tpl1 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case4-leaf1").public_key,
        ["ext-sp.example"],
        now - 60,
        now + 7 * 86400,
    )
    ext1 = [MTCLogEntryExtension(0xF001, b"hello")]
    _, idx0, raw0 = ca.append_leaf_cert(tpl0)
    _, idx1, raw1 = ca.append_leaf_cert(tpl1, extensions=ext1)
    log1 = ca.get_log(1)
    st_hash = log1.tree.subtree_hash(0, 2)
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)
    w1_sig = w1.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)

    cert0 = ca.build_certificate(tpl0, 1, idx0, 0, 2, cosignatures=[ca_sig, w1_sig])
    cert1 = ca.build_certificate(
        tpl1, 1, idx1, 0, 2, cosignatures=[ca_sig, w1_sig], extensions=ext1
    )

    p0 = parse_x509_certificate(cert0)
    p1 = parse_x509_certificate(cert1)
    proof0 = MTCProof.decode(p0.signature_value)
    proof1 = MTCProof.decode(p1.signature_value)

    # NEGATIVE: Omitting 2-byte length prefix breaks both empty and non-empty certs
    assert compute_entry_hash_single_pass(p0, proof0.extensions_raw[2:]) != hash_leaf(raw0)
    assert compute_entry_hash_single_pass(p1, proof1.extensions_raw[2:]) != hash_leaf(raw1)

    # POSITIVE: Including the 2-byte length prefix matches logged leaf hash identically
    assert compute_entry_hash_single_pass(p0, proof0.extensions_raw) == hash_leaf(raw0)
    assert compute_entry_hash_single_pass(p1, proof1.extensions_raw) == hash_leaf(raw1)

    print(
        "[PASS] 4. Single-Pass Step 3 2-Byte Prefix: "
        "without_u16_prefix=MISMATCH(empty+nonempty), with_u16_prefix=EXACT_MATCH"
    )


def check_step2_vs_step11_and_verifier_tightening(now: int) -> None:
    """5. Step 2 vs Step 11, 33 B inclusion_proof, outer sigAlg, Step 12, serial/OID bounds."""
    ca_id = TrustAnchorID.parse("32473.808")
    w1_id = TrustAnchorID.parse("32473.809")
    w2_id = TrustAnchorID.parse("32473.810")
    w3_id = TrustAnchorID.parse("32473.811")
    ca_kp = Ed25519KeyPair.deterministic("p08-case5-ca")
    w1_kp = Ed25519KeyPair.deterministic("p08-case5-w1")
    w2_kp = Ed25519KeyPair.deterministic("p08-case5-w2")
    w3_kp = Ed25519KeyPair.deterministic("p08-case5-w3")

    ca = LocalCA(ca_id, ca_kp)
    w1 = CosignerKey(w1_id, w1_kp, role="witness")
    w2 = CosignerKey(w2_id, w2_kp, role="witness")
    w3 = CosignerKey(w3_id, w3_kp, role="witness")

    tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case5-leaf").public_key,
        ["verifier-tightening.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx0, raw0 = ca.append_leaf_cert(tpl)
    log1 = ca.get_log(1)
    st_hash = log1.tree.subtree_hash(0, 1)
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 1, st_hash, timestamp=0)
    w1_sig = w1.sign_subtree(log1.log_id, 0, 1, st_hash, timestamp=0)
    w2_sig = w2.sign_subtree(log1.log_id, 0, 1, st_hash, timestamp=0)

    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            w1.id_bytes: (w1_id, w1.public_key),
            w2.id_bytes: (w2_id, w2.public_key),
            w3.id_bytes: (w3_id, w3.public_key),
        },
        quorum_threshold=1,
    )
    rp.install_trusted_subtrees_from_update_service([TrustedSubtree(1, 0, 1, st_hash)], 1)

    # (a) Step 2 vs Step 11 deferred signatures check on landmark cert
    serial0 = (1 << 48) | idx0
    malformed_sigs_raw = (
        b"\x00\x00"
        + (0).to_bytes(6, "big")
        + (1).to_bytes(6, "big")
        + _u16_lp(b"")
        + _u24_lp(w2_sig.encode() + w1_sig.encode())  # out-of-order cosigner_ids!
    )
    cert_bad_lm = _build_cert_with_raw_proof(tpl, serial0, malformed_sigs_raw)
    cert_good_lm = ca.build_certificate(tpl, 1, idx0, 0, 1, cosignatures=[])

    def verify_deferred_sigs(cert_der: bytes) -> bool:
        c = parse_x509_certificate(cert_der)
        raw = c.signature_value
        ext_len = struct.unpack_from(">H", raw, 0)[0]
        pos = 2 + ext_len
        start = int.from_bytes(raw[pos : pos + 6], "big")
        end = int.from_bytes(raw[pos + 6 : pos + 12], "big")
        pos += 12
        inc_len = struct.unpack_from(">H", raw, pos)[0]
        pos += 2
        inc_raw = raw[pos : pos + inc_len]
        pos += inc_len
        sigs_len = int.from_bytes(raw[pos : pos + 3], "big")
        pos += 3
        if pos + sigs_len != len(raw):
            return False
        eh = compute_entry_hash_single_pass(c, raw[: 2 + ext_len])
        hashes = [inc_raw[i : i + 32] for i in range(0, inc_len, 32)]
        root = evaluate_inclusion_proof(c.serial_number & UINT48_MAX, eh, start, end, hashes)
        return root == rp.trusted_subtrees.get((c.serial_number >> 48, start, end))

    # NEGATIVE: Deferred Step 11 fast path accepts misordered signatures; POSITIVE: Step 2 rejects
    assert verify_deferred_sigs(cert_bad_lm) is True
    assert not rp.verify_certificate(cert_bad_lm, now=now).ok
    assert rp.verify_certificate(cert_good_lm, now=now).ok

    # (b) 33-byte inclusion_proof (33 % 32 != 0): 32-byte valid sibling + 1 trailing junk byte
    tpl_pad = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case5-pad").public_key,
        ["pad-case5.example"],
        now - 60,
        now + 7 * 86400,
    )
    ca.append_leaf_cert(tpl_pad)
    st02_hash = log1.tree.subtree_hash(0, 2)
    inc_02 = log1.tree.inclusion_proof(0, 2, idx0)
    assert len(inc_02) == 1 and len(inc_02[0]) == 32
    inc_33b = inc_02[0] + b"\xaa"
    raw_33b = (
        b"\x00\x00"
        + (0).to_bytes(6, "big")
        + (2).to_bytes(6, "big")
        + _u16_lp(inc_33b)
        + _u24_lp(b"")
    )
    # NEGATIVE: Naive inc_len // 32 chunking silently drops the trailing byte and evaluates st02_hash
    naive_hashes = [inc_33b[i : i + 32] for i in range(0, (len(inc_33b) // 32) * 32, 32)]
    assert evaluate_inclusion_proof(idx0, hash_leaf(raw0), 0, 2, naive_hashes) == st02_hash
    # POSITIVE: Strict % HASH_SIZE == 0 decoder rejects the 33-byte inclusion_proof
    rejected_33b = False
    try:
        MTCProof.decode(raw_33b, hash_size=32)
    except ValueError:
        rejected_33b = True
    assert rejected_33b

    # (c) Outer Certificate.signatureAlgorithm mismatch (Step 1)
    cert_standalone = ca.build_certificate(tpl, 1, idx0, 0, 1, cosignatures=[ca_sig, w1_sig])
    parsed_standalone = parse_x509_certificate(cert_standalone)
    oid_sha256_rsa = (1, 2, 840, 113549, 1, 1, 11)
    cert_outer_mismatch = _build_cert_with_raw_proof(
        tpl, serial0, parsed_standalone.signature_value, outer_sig_alg_tlv=der_alg_id(oid_sha256_rsa)
    )
    parsed_outer = parse_x509_certificate(cert_outer_mismatch)
    # NEGATIVE: checking only TBSCertificate.signature passes; POSITIVE: checking both rejects
    assert parsed_outer.tbs_sig_alg_tlv == der_alg_id(OID_MTC_PROOF)
    assert parsed_outer.cert_sig_alg_tlv != der_alg_id(OID_MTC_PROOF)
    assert not rp.verify_certificate(cert_outer_mismatch, now=now).ok

    # (d) Step 12 invalid recognized cosigner alongside valid quorum (MITM DoS differential)
    rp_standalone = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1.id_bytes: (w1_id, w1.public_key), w3.id_bytes: (w3_id, w3.public_key)},
        quorum_threshold=1,
    )
    bad_w3 = Cosignature(w3_id.to_bytes(), b"\x00" * 64)
    cert_bad_w3 = ca.build_certificate(tpl, 1, idx0, 0, 1, cosignatures=[ca_sig, w1_sig, bad_w3])
    cert_only_bad_w3 = ca.build_certificate(tpl, 1, idx0, 0, 1, cosignatures=[ca_sig, bad_w3])

    def verify_fail_on_first_bad_recognized(cert_der: bytes) -> bool:
        c = parse_x509_certificate(cert_der)
        p = MTCProof.decode(c.signature_value)
        eh = compute_entry_hash_single_pass(c, p.extensions_raw)
        root = evaluate_inclusion_proof(
            c.serial_number & UINT48_MAX, eh, p.start, p.end, p.inclusion_proof
        )
        assert root is not None
        log_id = ca_id.log_id(c.serial_number >> 48)
        for cs in p.signatures:
            if cs.cosigner_id == ca_id.to_bytes():
                msg = CosignedSubtree(ca_id, 0, log_id, p.start, p.end, root).encode()
                if not ed25519_verify(ca_kp.public_key, msg, cs.signature):
                    return False
            elif cs.cosigner_id in rp_standalone.cosigners:
                cid, pub = rp_standalone.cosigners[cs.cosigner_id]
                msg = CosignedSubtree(cid, 0, log_id, p.start, p.end, root).encode()
                if not ed25519_verify(pub, msg, cs.signature):
                    return False
        return True

    # NEGATIVE: fail-on-first-bad-recognized enables MITM DoS on valid quorum; quorum-less fails
    assert not verify_fail_on_first_bad_recognized(cert_bad_w3)
    assert not rp_standalone.verify_certificate(cert_only_bad_w3, now=now).ok
    # POSITIVE: Sec 7.2 Step 12 accepts when valid cosignatures still satisfy policy
    assert rp_standalone.verify_certificate(cert_bad_w3, now=now).ok

    # (e) minSerial > maxSerial across all 3 regions, uint64 wraparound, & Sec 5.1 vs 8.2.1
    min_inv = (1 << 48) + 500
    max_inv = (1 << 48) + 100
    rp_min_gt_max = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1.id_bytes: (w1_id, w1.public_key)},
        min_serial=min_inv,
        max_serial=max_inv,
    )
    # Clarified revoke-all rule revokes all 3 serial regions: <= max, (max, min), and >= min
    assert rp_min_gt_max._is_serial_revoked((1 << 48) + 50)
    assert rp_min_gt_max._is_serial_revoked(max_inv)
    assert rp_min_gt_max._is_serial_revoked((1 << 48) + 300)
    assert rp_min_gt_max._is_serial_revoked(min_inv)
    assert rp_min_gt_max._is_serial_revoked((1 << 48) + 600)
    assert not rp_min_gt_max.verify_certificate(cert_standalone, now=now).ok

    # uint64(mtcMaxSerial + 1) wraps to 0 -> serial >= wrapped_u64 false-revokes valid serial0
    wrapped_u64 = (UINT64_MAX + 1) & UINT64_MAX
    assert wrapped_u64 == 0
    assert serial0 >= wrapped_u64
    assert rp_standalone.verify_certificate(cert_standalone, now=now).ok
    assert not (serial0 > UINT64_MAX)  # inclusive check avoids wraparound

    h0 = hash_leaf(raw0)
    assert evaluate_inclusion_proof(UINT64_MAX & UINT48_MAX, h0, 0, UINT48_MAX, []) is None
    assert (
        evaluate_inclusion_proof(UINT48_MAX - 1, h0, UINT48_MAX - 1, UINT48_MAX, [])
        == h0
    )

    def _parse_landmark_id_sec51(arcs: tuple[int, ...], base: tuple[int, ...]) -> bool:
        return (
            len(arcs) == len(base) + 3
            and arcs[: len(base)] == base
            and arcs[-3] == 1
            and arcs[-2] >= 1
            and arcs[-1] >= 1
        )

    sec821_group_re = re.compile(
        rf"^{re.escape(ca_id.to_dotted())}\.2\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$"
    )
    lm_id_L0 = TrustAnchorID(ca_id.arcs + (1, 1, 0))
    lm_id_valid = TrustAnchorID(ca_id.arcs + (1, 1, 1))
    grp_id_N0 = TrustAnchorID(ca_id.arcs + (2, 0, 0))
    assert not _parse_landmark_id_sec51(lm_id_L0.arcs, ca_id.arcs)
    assert _parse_landmark_id_sec51(lm_id_valid.arcs, ca_id.arcs)
    assert sec821_group_re.match(grp_id_N0.to_dotted()) is not None

    print(
        "[PASS] 5. Verifier Tightening: "
        "deferred_Step11=ACCEPT_vs_Step2=REJECT, naive_33B=ACCEPT_vs_mod32=REJECT, "
        "outer_sigAlg=REJECT, Step12_fail_fast=REJECT_vs_quorum=ACCEPT, "
        f"u64_wrap={wrapped_u64}_vs_gt_check=OK, min>max=revoke_all_3_regions"
    )


def check_cached_subtree_flush_and_expiry(now: int) -> None:
    """6. Stale cached landmark after cosigner removal (forked tree) & expired landmark."""
    ca_id = TrustAnchorID.parse("32473.812")
    w_rogue_id = TrustAnchorID.parse("32473.813")
    w_honest_id = TrustAnchorID.parse("32473.814")
    ca_kp = Ed25519KeyPair.deterministic("p08-case6-ca")
    w_rogue_kp = Ed25519KeyPair.deterministic("p08-case6-w-rogue")
    w_honest_kp = Ed25519KeyPair.deterministic("p08-case6-w-honest")

    # Separate CA instances sharing (ca_id, ca_kp) create a genuine split-view fork on log 1
    ca_fork = LocalCA(ca_id, ca_kp)
    ca_honest = LocalCA(ca_id, ca_kp)
    w_rogue = CosignerKey(w_rogue_id, w_rogue_kp, role="witness")
    w_honest = CosignerKey(w_honest_id, w_honest_kp, role="witness")
    witness_rogue = LocalPushWitness(w_rogue, {ca_id.to_bytes(): ca_kp.public_key})
    witness_honest = LocalPushWitness(w_honest, {ca_id.to_bytes(): ca_kp.public_key})

    tpl_rogue = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case6-leaf-rogue").public_key,
        ["forked-rogue-lm.example"],
        now - 60,
        now + 7 * 86400,
    )
    tpl_pad = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case6-leaf-pad").public_key,
        ["pad.example"],
        now - 60,
        now + 7 * 86400,
    )
    tpl_honest = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("p08-case6-leaf-honest").public_key,
        ["honest-lm.example"],
        now - 60,
        now + 7 * 86400,
    )

    # Forked tree [0, 2) cosigned ONLY by {CA, W_rogue}
    _, idx_fork0, _ = ca_fork.append_leaf_cert(tpl_rogue)
    ca_fork.append_leaf_cert(tpl_pad)
    fork_log1 = ca_fork.get_log(1)
    cp_fork = ca_fork.sign_checkpoint(now)
    ok, _, w_rogue_cp_sig = witness_rogue.push_checkpoint(
        ca_id, 1, 2, cp_fork.root_hash, [], cp_fork.ca_signature, now, now
    )
    assert ok and w_rogue_cp_sig is not None

    st_fork_01 = fork_log1.tree.subtree_hash(0, 1)
    st_fork_02 = fork_log1.tree.subtree_hash(0, 2)
    ca_sig_fork_01 = ca_fork.cosigner.sign_subtree(fork_log1.log_id, 0, 1, st_fork_01, timestamp=0)
    ok, _, w_rogue_st_sig = witness_rogue.cosign_subtree(
        ca_id, 1, 0, 1, st_fork_01, fork_log1.tree.consistency_proof(2, 0, 1)
    )
    assert ok and w_rogue_st_sig is not None
    cert_rogue_standalone = ca_fork.build_certificate(
        tpl_rogue, 1, idx_fork0, 0, 1, cosignatures=[ca_sig_fork_01, w_rogue_st_sig]
    )
    cert_rogue_landmark = ca_fork.build_certificate(tpl_rogue, 1, idx_fork0, 0, 2, cosignatures=[])

    # Canonical honest tree [0, 4) cosigned by {CA, W_honest}; honest landmark covers [2, 4)
    ca_honest.append_leaf_cert(tpl_pad)
    ca_honest.append_leaf_cert(tpl_pad)
    _, idx_honest2, _ = ca_honest.append_leaf_cert(tpl_honest)
    ca_honest.append_leaf_cert(tpl_pad)
    honest_log1 = ca_honest.get_log(1)
    assert st_fork_02 != honest_log1.tree.subtree_hash(0, 2)  # true split-view fork!
    cp_honest = ca_honest.sign_checkpoint(now + 10)
    ok, _, w_honest_cp_sig = witness_honest.push_checkpoint(
        ca_id, 1, 4, cp_honest.root_hash, [], cp_honest.ca_signature, now + 10, now + 10
    )
    assert ok and w_honest_cp_sig is not None
    st_honest_24 = honest_log1.tree.subtree_hash(2, 4)
    cproof_24 = honest_log1.tree.consistency_proof(4, 2, 4)
    cert_honest_landmark = ca_honest.build_certificate(
        tpl_honest, 1, idx_honest2, 2, 4, cosignatures=[]
    )

    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            w_rogue.id_bytes: (w_rogue_id, w_rogue.public_key),
            w_honest.id_bytes: (w_honest_id, w_honest.public_key),
        },
        quorum_threshold=1,
    )

    def _validate_and_cache(
        ref_size: int,
        ref_root: bytes,
        ref_sigs: list[Cosignature],
        ref_ts: int,
        subtree: TrustedSubtree,
        cproof: list[bytes],
    ) -> bool:
        snapshot = dict(rp.trusted_subtrees)
        acc, _ = rp.ingest_unsigned_landmark_feed(
            1, ref_size, ref_root, ref_sigs, ref_ts, [(1, ref_size, [(subtree, cproof)])]
        )
        if acc == 1:
            snapshot[subtree.key()] = subtree.subtree_hash
            rp.trusted_subtrees = snapshot
            return True
        rp.trusted_subtrees = snapshot
        return False

    assert _validate_and_cache(
        2, cp_fork.root_hash, [cp_fork.ca_signature, w_rogue_cp_sig], now, TrustedSubtree(1, 0, 2, st_fork_02), []
    )
    assert _validate_and_cache(
        4, cp_honest.root_hash, [cp_honest.ca_signature, w_honest_cp_sig], now + 10, TrustedSubtree(1, 2, 4, st_honest_24), cproof_24
    )
    assert rp.verify_certificate(cert_rogue_landmark, now=now + 20).ok
    assert rp.verify_certificate(cert_honest_landmark, now=now + 20).ok

    # (a) Remove W_rogue for compromise/collusion
    del rp.cosigners[w_rogue.id_bytes]
    assert not rp.verify_certificate(cert_rogue_standalone, now=now + 30).ok

    # NEGATIVE: Without explicit flush, cached [0, 2) still accepts forked cert_rogue_landmark
    assert rp.verify_certificate(cert_rogue_landmark, now=now + 30).ok

    # POSITIVE: Flushing & re-validating against surviving cosigners drops forked landmark
    # (W_rogue checkpoint fails quorum AND st_fork_02 fails consistency against cp_honest)
    rp.trusted_subtrees.clear()
    reval_rogue_cp = _validate_and_cache(
        2, cp_fork.root_hash, [cp_fork.ca_signature, w_rogue_cp_sig], now, TrustedSubtree(1, 0, 2, st_fork_02), []
    )
    reval_rogue_against_honest = _validate_and_cache(
        4, cp_honest.root_hash, [cp_honest.ca_signature, w_honest_cp_sig], now + 10, TrustedSubtree(1, 0, 2, st_fork_02), []
    )
    reval_honest = _validate_and_cache(
        4, cp_honest.root_hash, [cp_honest.ca_signature, w_honest_cp_sig], now + 10, TrustedSubtree(1, 2, 4, st_honest_24), cproof_24
    )
    assert (not reval_rogue_cp) and (not reval_rogue_against_honest) and reval_honest
    assert not rp.verify_certificate(cert_rogue_landmark, now=now + 30).ok
    assert rp.verify_certificate(cert_honest_landmark, now=now + 30).ok

    # (b) Expired landmark in Sec 7.4 cache:
    # Sec 6.4.1 requires landmark_expiry >= cert.notAfter; landmark_expiry < now < notAfter
    # models a misbehaving or buggy CA violating Sec 6.4.1 (and unbounded stale cache growth).
    landmark_expiry = now + 3600
    t_after_expiry = landmark_expiry + 3600  # still inside 7-day leaf notAfter
    # NEGATIVE: Sec 7.4 cache lacks expiry metadata -> accepts cert_honest_landmark after expiry
    assert rp.verify_certificate(cert_honest_landmark, now=t_after_expiry).ok
    # POSITIVE: Dropping expired landmarks before Step 11 rejects it
    cached_expiries = {(1, 2, 4): landmark_expiry}
    for key, exp in list(cached_expiries.items()):
        if t_after_expiry > exp:
            rp.trusted_subtrees.pop(key, None)
    assert not rp.verify_certificate(cert_honest_landmark, now=t_after_expiry).ok

    print(
        "[PASS] 6. Sec 7.4 Cache Flush & Expiry: "
        "unflushed_rogue=ACCEPT->flushed_rogue=REJECT(honest=ACCEPT), "
        "expired_lm_without_drop=ACCEPT->dropped=REJECT"
    )


def main() -> int:
    now = 1_796_000_000
    check_oversize_entry_and_extensions(now)
    check_null_entry_extensions()
    check_cosigner_id_canonicalization(now)
    check_single_pass_step3_prefix(now)
    check_step2_vs_step11_and_verifier_tightening(now)
    check_cached_subtree_flush_and_expiry(now)
    print("\nALL 6 PARSER, CANONICALIZATION, VERIFIER & CACHE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
