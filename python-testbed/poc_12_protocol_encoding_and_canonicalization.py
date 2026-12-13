#!/usr/bin/env python3
"""PoC 12: Protocol Encoding, Canonicalization & Parser Differential Suite.

Covers WGLC Items 5, 6, Nit 1, and Nit 3 with explicit POSITIVE and NEGATIVE cases:
  12A. Single-Pass Step 3 omitting 2-byte extensions length prefix (Sec 7.2).
  12B. Step 2 vs. Step 11 differential parsing on MTCProof.signatures (Sec 6.2 vs 7.2).
  12C. Non-minimal DER RELATIVE-OID cosigner_id double-counting & TrustAnchorID
       >55-byte binary -> >255-byte ASCII CosignedSubtree overflow (Sec 5.3.1, 6.2, 7.1).
  12D. Recognized cosigner with invalid signature alongside valid quorum (Step 12)
       and outer Certificate.signatureAlgorithm mismatch omitted in Step 1 (Sec 6.2, 7.2).
  12E. null_entry carrying opaque extensions (Sec 5.2.1, 5.4) and serial-number
       boundary overflows: [maxSerial+1, 2^64) wraparound, minSerial > maxSerial,
       and unreachable mtcMaxSerial index 2^48 - 1 (Sec 5.2, 5.5, 7.1).
"""

from __future__ import annotations

import struct
import sys

from der_x509 import (
    OID_MTC_PROOF,
    LeafCertTemplate,
    der_alg_id,
    der_bit_string,
    der_seq,
    parse_x509_certificate,
    read_der_tlv,
)
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    ENTRY_TYPE_NULL,
    ENTRY_TYPE_TBS_CERT,
    UINT48_MAX,
    UINT64_MAX,
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCLogEntryExtension,
    MTCProof,
    TrustAnchorID,
    TrustedSubtree,
    _u8_lp,
    _u16_lp,
    _u24_lp,
    compute_entry_hash_single_pass,
    encode_log_entry_extensions,
    evaluate_inclusion_proof,
    hash_leaf,
    reconstruct_mtc_log_entry_bytes,
    sha256_hash,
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


def _decode_relative_oid_canonical_der(raw: bytes) -> tuple[int, ...]:
    """Strict DER X.690 RELATIVE-OID decoder rejecting non-minimal 0x80 prefixes."""
    if not raw:
        raise ValueError("empty RELATIVE-OID")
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


def run() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.12")
    w1_id = TrustAnchorID.parse("32473.1201")
    w2_id = TrustAnchorID.parse("32473.1202")
    w3_id = TrustAnchorID.parse("32473.1203")

    ca_kp = Ed25519KeyPair.deterministic("poc12-ca")
    w1_kp = Ed25519KeyPair.deterministic("poc12-w1")
    w2_kp = Ed25519KeyPair.deterministic("poc12-w2")
    w3_kp = Ed25519KeyPair.deterministic("poc12-w3")

    ca = LocalCA(ca_id, ca_kp)
    w1 = CosignerKey(w1_id, w1_kp, role="witness")
    w2 = CosignerKey(w2_id, w2_kp, role="witness")
    w3 = CosignerKey(w3_id, w3_kp, role="witness")

    # Issue two certs: index 0 with empty extensions, index 1 with a valid extension
    tpl0 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc12-leaf0").public_key,
        ["empty-ext.example"],
        now - 60,
        now + 7 * 86400,
    )
    tpl1 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc12-leaf1").public_key,
        ["with-ext.example"],
        now - 60,
        now + 7 * 86400,
    )
    ext1 = [MTCLogEntryExtension(0xF001, b"hello")]
    _, idx0, raw_entry0 = ca.append_leaf_cert(tpl0)
    _, idx1, raw_entry1 = ca.append_leaf_cert(tpl1, extensions=ext1)
    log1 = ca.get_log(1)
    st_hash = log1.tree.subtree_hash(0, 2)

    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)
    w1_sig = w1.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)
    w2_sig = w2.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)

    cert0 = ca.build_certificate(tpl0, 1, idx0, 0, 2, cosignatures=[ca_sig, w1_sig])
    cert1 = ca.build_certificate(
        tpl1, 1, idx1, 0, 2, cosignatures=[ca_sig, w1_sig], extensions=ext1
    )

    # ------------------------------------------------------------------
    # 12A: Single-Pass Step 3 omitting 2-byte extensions length prefix
    # ------------------------------------------------------------------
    parsed0 = parse_x509_certificate(cert0)
    parsed1 = parse_x509_certificate(cert1)
    proof0 = MTCProof.decode(parsed0.signature_value)
    proof1 = MTCProof.decode(parsed1.signature_value)

    # POSITIVE: including 2-byte length prefix matches logged leaf hash
    h0_good = compute_entry_hash_single_pass(parsed0, proof0.extensions_raw)
    h1_good = compute_entry_hash_single_pass(parsed1, proof1.extensions_raw)
    assert h0_good == hash_leaf(raw_entry0)
    assert h1_good == hash_leaf(raw_entry1)

    # NEGATIVE: literal reading ("Write the extensions field") hashing inner slice
    # without the 2-byte length prefix fails on BOTH empty and non-empty extensions
    h0_missing_len = compute_entry_hash_single_pass(parsed0, proof0.extensions_raw[2:])
    h1_missing_len = compute_entry_hash_single_pass(parsed1, proof1.extensions_raw[2:])
    assert h0_missing_len != h0_good
    assert h1_missing_len != h1_good

    # ------------------------------------------------------------------
    # 12B: Step 2 vs. Step 11 differential parsing on MTCProof.signatures
    # ------------------------------------------------------------------
    inc0 = log1.tree.inclusion_proof(0, 2, idx0)
    # Build a landmark-relative proof whose signatures vector contains
    # MISORDERED + TRUNCATED garbage bytes (violates Sec 6.2 parser MUST)
    malformed_sigs_payload = w2_sig.encode() + w1_sig.encode()  # wrong order!
    malformed_proof_raw = (
        b"\x00\x00"
        + (0).to_bytes(6, "big")
        + (2).to_bytes(6, "big")
        + _u16_lp(b"".join(inc0))
        + _u24_lp(malformed_sigs_payload)
    )
    serial0 = (1 << 48) | idx0
    cert_bad_landmark_sigs = _build_cert_with_raw_proof(tpl0, serial0, malformed_proof_raw)
    cert_good_landmark = ca.build_certificate(tpl0, 1, idx0, 0, 2, cosignatures=[])

    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1.id_bytes: (w1_id, w1.public_key), w2.id_bytes: (w2_id, w2.public_key)},
        quorum_threshold=1,
    )
    rp.install_trusted_subtrees_from_update_service([TrustedSubtree(1, 0, 2, st_hash)], 1)

    # Strict Step-2 parser (like WG demo & mtc09.LocalRelyingParty):
    # POSITIVE on clean landmark cert, NEGATIVE (rejects) on malformed signatures
    assert rp.verify_certificate(cert_good_landmark, now=now).ok
    res_strict_bad_lm = rp.verify_certificate(cert_bad_landmark_sigs, now=now)
    assert not res_strict_bad_lm.ok

    # BoringSSL-style fast-path verifier that defers `signatures` parsing to Step 12:
    # NEGATIVE (differential): ACCEPTS the cert with misordered signatures on Step 11!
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
        # Skips parsing `signatures` contents before Step 11!
        eh = compute_entry_hash_single_pass(c, raw[: 2 + ext_len])
        inc_hashes = [inc_raw[i : i + 32] for i in range(0, inc_len, 32)]
        root = evaluate_inclusion_proof(
            c.serial_number & UINT48_MAX, eh, start, end, inc_hashes
        )
        return root == rp.trusted_subtrees.get((c.serial_number >> 48, start, end))

    deferred_accepts_malformed_landmark = verify_deferred_sigs(cert_bad_landmark_sigs)
    assert deferred_accepts_malformed_landmark is True

    # ------------------------------------------------------------------
    # 12C: Non-minimal RELATIVE-OID double-counting & >255B ASCII overflow
    # ------------------------------------------------------------------
    canon_w1 = w1_id.to_bytes()
    nonmin_w1 = b"\x80" + canon_w1  # leading 0x80 padding byte (invalid DER)
    # Passes Section 6.2 raw-byte shortlex order strictly (len(canon) < len(nonmin))!
    assert tai_sort_key(canon_w1) < tai_sort_key(nonmin_w1)
    assert _decode_relative_oid_lenient(canon_w1) == _decode_relative_oid_lenient(nonmin_w1)

    # Craft proof with CA + 1 real witness (W1) duplicated via non-minimal RELATIVE-OID
    dup_proof = MTCProof.build(
        0,
        2,
        inc0,
        signatures=[
            ca_sig,
            Cosignature(canon_w1, w1_sig.signature),
            Cosignature(nonmin_w1, w1_sig.signature),
        ],
    )
    decoded_dup = MTCProof.decode(dup_proof.encode())  # Passes Sec 6.2 raw-byte sort check!
    assert len(decoded_dup.signatures) == 3

    # NEGATIVE: Naive ASCII-keyed verifier accepting non-minimal RELATIVE-OIDs counts W1 TWICE!
    ascii_keyed_witnesses = {
        w1_id.to_origin(): w1.public_key,
        w2_id.to_origin(): w2.public_key,
    }
    naive_valid_witness_sigs = 0
    for cs in decoded_dup.signatures:
        if cs.cosigner_id == ca_id.to_bytes():
            continue
        arcs = _decode_relative_oid_lenient(cs.cosigner_id)
        origin = "oid/1.3.6.1.4.1." + ".".join(str(a) for a in arcs)
        if origin in ascii_keyed_witnesses:
            msg = CosignedSubtree(
                TrustAnchorID(arcs), 0, log1.log_id, 0, 2, st_hash
            ).encode()
            if ed25519_verify(ascii_keyed_witnesses[origin], msg, cs.signature):
                naive_valid_witness_sigs += 1
    assert naive_valid_witness_sigs == 2  # 2-of-2 quorum bypassed with 1 witness!

    # POSITIVE: Strict DER RELATIVE-OID check rejects nonmin_w1 immediately
    strict_der_rejected = False
    try:
        _decode_relative_oid_canonical_der(nonmin_w1)
    except ValueError:
        strict_der_rejected = True
    assert strict_der_rejected
    assert _decode_relative_oid_canonical_der(canon_w1) == w1_id.arcs

    # NEGATIVE: Binary TrustAnchorID within MTCProof <1..255> (e.g., 64 bytes of 0x7F = "127" * 64)
    # expands to 16 + 64*4 - 1 = 271 ASCII bytes -> overflows uint8 (<1..255>) in CosignedSubtree!
    long_binary_tai = TrustAnchorID(tuple([127] * 64))
    assert len(long_binary_tai.to_bytes()) == 64 <= 255
    long_origin_ascii = long_binary_tai.to_origin().encode("ascii")
    assert len(long_origin_ascii) == 271 > 255
    ascii_overflow_raised = False
    try:
        CosignedSubtree(long_binary_tai, 0, log1.log_id, 0, 2, st_hash).encode()
    except ValueError:
        ascii_overflow_raised = True
    assert ascii_overflow_raised

    # POSITIVE: TAI's 32-byte binary cap expands to at most 143-151 bytes (<= 255)
    max_32b_tai = TrustAnchorID(tuple([127] * 32))
    assert len(max_32b_tai.to_bytes()) == 32
    assert len(max_32b_tai.to_origin().encode("ascii")) <= 255
    encoded_32b = CosignedSubtree(max_32b_tai, 0, log1.log_id, 0, 2, st_hash).encode()
    assert len(encoded_32b) > 0

    # ------------------------------------------------------------------
    # 12D: Recognized invalid cosignature (Step 12) & outer sigAlg (Step 1)
    # ------------------------------------------------------------------
    bad_w3_sig = Cosignature(w3_id.to_bytes(), b"\x00" * 64)
    cert_with_bad_w3 = ca.build_certificate(
        tpl0, 1, idx0, 0, 2, cosignatures=[ca_sig, w1_sig, bad_w3_sig]
    )
    rp_standalone = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            w1.id_bytes: (w1_id, w1.public_key),
            w2.id_bytes: (w2_id, w2.public_key),
            w3.id_bytes: (w3_id, w3.public_key),
        },
        quorum_threshold=1,
    )
    # Ignore-bad-if-quorum-met verifier (BoringSSL / WG demo / mtc09): ACCEPTS
    res_ignore_bad_w3 = rp_standalone.verify_certificate(cert_with_bad_w3, now=now)
    assert res_ignore_bad_w3.ok

    # Strict fail-on-any-invalid-recognized-cosigner verifier: REJECTS (MITM DoS differential!)
    def verify_fail_on_any_bad_recognized(cert_der: bytes) -> bool:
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

    assert verify_fail_on_any_bad_recognized(cert0) is True  # POSITIVE
    assert verify_fail_on_any_bad_recognized(cert_with_bad_w3) is False  # NEGATIVE differential

    # Outer Certificate.signatureAlgorithm mismatch (Step 1 only checks TBSCertificate.signature)
    oid_sha256_rsa = (1, 2, 840, 113549, 1, 1, 11)
    cert_outer_mismatch = _build_cert_with_raw_proof(
        tpl0,
        serial0,
        parsed0.signature_value,
        outer_sig_alg_tlv=der_alg_id(oid_sha256_rsa),
    )
    parsed_mismatch = parse_x509_certificate(cert_outer_mismatch)
    # NEGATIVE: literal Step 1 check (TBSCertificate.signature only) passes!
    literal_step1_passes = parsed_mismatch.tbs_sig_alg_tlv == der_alg_id(OID_MTC_PROOF)
    assert literal_step1_passes is True
    # POSITIVE: checking both inner and outer rejects the mismatched cert
    assert not rp_standalone.verify_certificate(cert_outer_mismatch, now=now).ok

    # ------------------------------------------------------------------
    # 12E: null_entry with 4 KB extensions & serial-number boundary nits
    # ------------------------------------------------------------------
    null_with_exts = MTCLogEntry(
        entry_type=ENTRY_TYPE_NULL,
        body=b"",
        extensions=(MTCLogEntryExtension(0xF000, b"\x55" * 4096),),
    )
    null_raw = null_with_exts.encode()
    # NEGATIVE: Sec 5.2.1 struct allows 4,104-byte null_entry with arbitrary extensions!
    assert len(null_raw) == 2 + 4 + 4096 + 2
    decoded_null = MTCLogEntry.decode(null_raw)
    assert decoded_null.entry_type == ENTRY_TYPE_NULL and len(decoded_null.extensions) == 1
    assert len(decoded_null.extensions[0].extension_data) == 4096
    # POSITIVE: canonical empty null_entry is 4 bytes (00 00 00 00)
    canon_null = MTCLogEntry.null_entry().encode()
    assert canon_null == b"\x00\x00\x00\x00"

    # Serial boundary: uint64(mtcMaxSerial + 1) wraps to 0 -> [0, 2^64) revokes everything!
    max_serial = UINT64_MAX
    wrapped_u64 = (max_serial + 1) & UINT64_MAX
    assert wrapped_u64 == 0
    # Inclusive check (serial > max_serial) handles mtcMaxSerial safely (POSITIVE)
    assert not (serial0 > max_serial)

    # mtcMaxSerial has index = 2^48 - 1, which cannot be proven because uint48 end <= 2^48 - 1
    max_serial_index = max_serial & UINT48_MAX
    assert max_serial_index == UINT48_MAX
    # Valid inclusion proof requires index < end <= UINT48_MAX -> impossible when index == UINT48_MAX!
    assert evaluate_inclusion_proof(max_serial_index, h0_good, 0, UINT48_MAX, []) is None
    # POSITIVE: max provable index is UINT48_MAX - 1 (2^48 - 2) inside [UINT48_MAX - 1, UINT48_MAX)
    assert (
        evaluate_inclusion_proof(
            UINT48_MAX - 1, h0_good, UINT48_MAX - 1, UINT48_MAX, []
        )
        == h0_good
    )

    return {
        "poc": "PoC 12: Encoding, Canonicalization & Parser Differential Suite (WGLC #5, #6, Nits)",
        "12A_step3_missing_u16_len_breaks_valid_cert": (h0_missing_len != h0_good) and (h1_missing_len != h1_good),
        "12B_step2_strict_vs_step11_deferred_differential": (not res_strict_bad_lm.ok) and deferred_accepts_malformed_landmark,
        "12C_nonmin_reloid_2of2_bypass_with_1_witness": f"{naive_valid_witness_sigs}/2 (strict DER rejects={strict_der_rejected})",
        "12C_64B_tai_overflows_cosigned_u8": f"{len(long_origin_ascii)}B > 255B (32B TAI fits={len(max_32b_tai.to_origin())}B)",
        "12D_bad_recognized_cosig_differential": f"ignore={res_ignore_bad_w3.ok}, strict_fail={verify_fail_on_any_bad_recognized(cert_with_bad_w3)}",
        "12D_outer_sigalg_mismatch_step1_only_passes": f"step1_only={literal_step1_passes}, full_check={rp_standalone.verify_certificate(cert_outer_mismatch, now=now).ok}",
        "12E_null_entry_accepts_4KB_exts": f"{len(null_raw)}B (canonical={len(canon_null)}B)",
        "12E_mtcMaxSerial_u64_wrap_and_unprovable_index": f"wrap={wrapped_u64}, index_2^48-1_provable=False, index_2^48-2_provable=True",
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
