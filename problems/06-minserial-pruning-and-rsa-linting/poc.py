#!/usr/bin/env python3
"""WGLC Security Considerations #4 PoC: minSerial Pruning Horizon & RSA Linting Loss.

Proves two Security Considerations gaps in draft-ietf-plants-merkle-tree-certs-09
(Sections 10.3 and 12.3) and their mitigations:

1. minSerial pruning horizon vs. unupdated relying parties and late monitors:
   - Negative: A 5-year certificate logged at serial 0x0001000000000001 is pruned
     when minSerial advances to 0x0001000000000005. A newly started monitor
     skipping < minSerial (or reading the pruned log) misses it completely,
     while an unupdated relying party (advertising bare caID or an older
     landmark group in TLS trust_anchors) still accepts the pruned certificate
     until notAfter.
   - Positive: Retaining log entries until every pruned entry passes its
     notAfter keeps the entry visible to late monitors starting at the retention
     floor, and bounding issued notAfter strictly below the pruning horizon
     makes even permanently unupdated relying parties reject pruned entries via
     RFC 5280 expiration.

2. rsaEncryption NULL-parameter RSA linting loss when hashing SPKI:
   - Negative: Weak (512-bit, e=3) and strong (2048-bit, e=65537) RSA keys
     produce byte-identical subjectPublicKeyAlgorithm TLVs
     (SEQUENCE { OID rsaEncryption, NULL }) in TBSCertificateLogEntry. A monitor
     inspecting log entries sees only an opaque subjectPublicKeyInfoHash and
     cannot lint modulus size or public exponent. (Part 2 uses synthetic DER
     integer and curve-point fixtures, sufficient because Section 7.2 checks
     the MTC proof rather than leaf key proof-of-possession.)
   - Positive: Elliptic curve SPKIs (id-ecPublicKey with namedCurve OID) expose
     the curve OID directly in subjectPublicKeyAlgorithm (e.g. secp256r1 vs.
     secp384r1), and binding full SPKI preimage inspection to
     subjectPublicKeyInfoHash restores RSA modulus/exponent linting.
"""

from __future__ import annotations

from pathlib import Path
import sys

TESTBED_DIR = Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import (
    OID_EKU_SERVER_AUTH,
    OID_MTC_PROOF,
    TAG_BIT_STRING,
    TAG_INTEGER,
    TAG_NULL,
    TAG_OCTET_STRING,
    TAG_OID,
    TAG_SEQUENCE,
    LeafCertTemplate,
    decode_der_int,
    decode_der_time,
    der_alg_id,
    der_basic_constraints_extension,
    der_bit_string,
    der_cn_name,
    der_eku_extension,
    der_explicit,
    der_int,
    der_key_usage_extension,
    der_oid,
    der_san_extension,
    der_seq,
    der_tai_name,
    der_time,
    parse_x509_certificate,
    read_der_tlv_slice,
)
from ed25519_pure import Ed25519KeyPair
from mtc09 import (
    ENTRY_TYPE_NULL,
    ENTRY_TYPE_TBS_CERT,
    CosignerKey,
    LocalCA,
    LocalIssuanceLog,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCProof,
    TrustAnchorID,
    reconstruct_mtc_log_entry_bytes,
    sha256_hash,
)

OID_RSA_ENCRYPTION = (1, 2, 840, 113549, 1, 1, 1)
OID_EC_PUBLIC_KEY = (1, 2, 840, 10045, 2, 1)
OID_SECP256R1 = (1, 2, 840, 10045, 3, 1, 7)
OID_SECP384R1 = (1, 3, 132, 0, 34)


def _extract_entry_not_after(raw_entry: bytes) -> int | None:
    """Decode TBSCertificateLogEntry validity.notAfter, or None for null_entry."""
    entry = MTCLogEntry.decode(raw_entry, strict_size=True, strict_ext_order=True)
    if entry.entry_type == ENTRY_TYPE_NULL:
        return None
    if entry.entry_type != ENTRY_TYPE_TBS_CERT:
        raise ValueError(f"Unsupported log entry type: {entry.entry_type}")
    pos = 0
    if pos < len(entry.body) and entry.body[pos] == 0xA0:  # optional [0] version
        _, _, _, pos = read_der_tlv_slice(entry.body, pos)
    _, _, _, pos = read_der_tlv_slice(entry.body, pos)  # issuer
    t_val, _, val_body, _ = read_der_tlv_slice(entry.body, pos)  # validity
    if t_val != TAG_SEQUENCE:
        raise ValueError("TBSCertificateLogEntry validity is not SEQUENCE")
    _, _, _, vp = read_der_tlv_slice(val_body, 0)  # notBefore
    t_na, _, na_content, vp = read_der_tlv_slice(val_body, vp)  # notAfter
    if vp != len(val_body):
        raise ValueError("Trailing bytes in TBSCertificateLogEntry validity")
    return decode_der_time(t_na, na_content)


def _safe_prune_below(log: LocalIssuanceLog, target_min_index: int, now: int) -> int:
    """Only advance log.pruned_below across entries whose notAfter has passed."""
    safe_idx = log.pruned_below
    upper = min(target_min_index, log.size)
    while safe_idx < upper:
        raw = log.get_entry(safe_idx)
        if raw is None:
            safe_idx += 1
            continue
        try:
            not_after = _extract_entry_not_after(raw)
        except ValueError:
            break
        if not_after is not None and not_after >= now:
            break
        safe_idx += 1
    log.prune_below(safe_idx)
    return safe_idx


def _issue_custom_spki_cert(
    ca: LocalCA,
    witness: LocalPushWitness,
    spki_der: bytes,
    dns_name: str,
    now: int,
    lifetime_sec: int,
    log_number: int = 1,
) -> tuple[int, bytes, bytes]:
    """Build, log, cosign, and return (index, cert_der, raw_log_entry) for custom SPKI."""
    log = ca.get_log(log_number)
    idx = log.size
    serial = (log_number << 48) | idx

    tbs_cert = der_seq(
        der_explicit(0, der_int(2)),
        der_int(serial),
        der_alg_id(OID_MTC_PROOF),
        der_tai_name(ca.ca_id.to_bytes()),
        der_seq(der_time(now - 60), der_time(now + lifetime_sec)),
        der_cn_name(None),
        spki_der,
        der_explicit(
            3,
            der_seq(
                der_key_usage_extension(digital_signature=True, key_cert_sign=False),
                der_eku_extension([OID_EKU_SERVER_AUTH], critical=False),
                der_san_extension([dns_name], critical=True),
                der_basic_constraints_extension(False),
            ),
        ),
    )
    unsigned_cert = der_seq(tbs_cert, der_alg_id(OID_MTC_PROOF), der_bit_string(b"", 0))
    parsed = parse_x509_certificate(unsigned_cert)
    raw_entry = reconstruct_mtc_log_entry_bytes(parsed, b"\x00\x00", hash_fn=sha256_hash)
    appended_idx = log.append_entry(raw_entry)
    assert appended_idx == idx

    start = idx
    end = idx + 1
    prev_size = witness.state.get(log.log_id.to_bytes(), (0, b""))[0]
    cp = ca.sign_checkpoint(timestamp=now, log_number=log_number)
    cp_proof = log.tree.consistency_proof(cp.tree_size, 0, prev_size)
    ok, msg, _ = witness.push_checkpoint(
        ca.ca_id,
        log_number,
        cp.tree_size,
        cp.root_hash,
        cp_proof,
        cp.ca_signature,
        now,
        now,
    )
    assert ok, msg
    st_hash = log.tree.subtree_hash(start, end)
    st_proof = log.tree.consistency_proof(cp.tree_size, start, end)
    ca_sig = ca.cosigner.sign_subtree(log.log_id, start, end, st_hash, timestamp=0)
    ok, msg, w_sig = witness.cosign_subtree(ca.ca_id, log_number, start, end, st_hash, st_proof)
    assert ok and w_sig is not None, msg
    proof = MTCProof.build(start, end, [], signatures=[ca_sig, w_sig]).encode()
    cert_der = der_seq(tbs_cert, der_alg_id(OID_MTC_PROOF), der_bit_string(proof, 0))
    return idx, cert_der, raw_entry


def _der_rsa_spki(modulus: int, exponent: int) -> bytes:
    """Build RFC 3279 SubjectPublicKeyInfo with rsaEncryption + NULL parameters."""
    alg_id = der_seq(der_oid(OID_RSA_ENCRYPTION), b"\x05\x00")
    rsa_pub_seq = der_seq(der_int(modulus), der_int(exponent))
    return der_seq(alg_id, der_bit_string(rsa_pub_seq, 0))


def _der_ec_spki(curve_oid: tuple[int, ...], point_bytes: bytes) -> bytes:
    """Build RFC 5480 SubjectPublicKeyInfo with id-ecPublicKey + namedCurve OID."""
    alg_id = der_seq(der_oid(OID_EC_PUBLIC_KEY), der_oid(curve_oid))
    return der_seq(alg_id, der_bit_string(point_bytes, 0))


def _extract_spki_fields_from_log_entry(raw_entry: bytes) -> tuple[bytes, bytes]:
    """Decode (subjectPublicKeyAlgorithm TLV, subjectPublicKeyInfoHash bytes) from MTCLogEntry."""
    entry = MTCLogEntry.decode(raw_entry, strict_size=True, strict_ext_order=True)
    if entry.entry_type != ENTRY_TYPE_TBS_CERT:
        raise ValueError(f"Expected TBS cert entry, got type {entry.entry_type}")
    pos = 0
    if pos < len(entry.body) and entry.body[pos] == 0xA0:  # optional [0] version
        _, _, _, pos = read_der_tlv_slice(entry.body, pos)
    for _ in range(3):  # issuer, validity, subject
        _, _, _, pos = read_der_tlv_slice(entry.body, pos)
    t_alg, alg_tlv, _, pos = read_der_tlv_slice(entry.body, pos)
    if t_alg != TAG_SEQUENCE:
        raise ValueError("subjectPublicKeyAlgorithm is not SEQUENCE")
    t_hash, _, hash_bytes, _ = read_der_tlv_slice(entry.body, pos)
    if t_hash != TAG_OCTET_STRING:
        raise ValueError("subjectPublicKeyInfoHash is not OCTET STRING")
    return alg_tlv, hash_bytes


def _lint_rsa_spki_preimage(spki_der: bytes, expected_hash: bytes) -> tuple[bool, int, int, str]:
    """Verify SPKI hash preimage and enforce >= 2048-bit positive modulus and e >= 65537."""
    if sha256_hash(spki_der) != expected_hash:
        return False, 0, 0, "SPKI preimage does not match subjectPublicKeyInfoHash"
    try:
        t_spki, _, spki_body, nxt = read_der_tlv_slice(spki_der, 0)
        if t_spki != TAG_SEQUENCE or nxt != len(spki_der):
            return False, 0, 0, "SPKI is not a single SEQUENCE"
        t_alg, _, alg_body, pos = read_der_tlv_slice(spki_body, 0)
        if t_alg != TAG_SEQUENCE:
            return False, 0, 0, "AlgorithmIdentifier is not SEQUENCE"
        t_oid, oid_tlv, _, ap = read_der_tlv_slice(alg_body, 0)
        t_param, _, param_body, ap = read_der_tlv_slice(alg_body, ap)
        if (
            t_oid != TAG_OID
            or oid_tlv != der_oid(OID_RSA_ENCRYPTION)
            or t_param != TAG_NULL
            or param_body != b""
            or ap != len(alg_body)
        ):
            return False, 0, 0, "not rsaEncryption with NULL parameters"
        t_bs, _, bs_body, pos = read_der_tlv_slice(spki_body, pos)
        if t_bs != TAG_BIT_STRING or pos != len(spki_body) or len(bs_body) < 2 or bs_body[0] != 0:
            return False, 0, 0, "invalid subjectPublicKey BIT STRING"
        t_rsa, _, rsa_body, r_end = read_der_tlv_slice(bs_body[1:], 0)
        if t_rsa != TAG_SEQUENCE or r_end != len(bs_body[1:]):
            return False, 0, 0, "invalid RSAPublicKey SEQUENCE"
        t_n, _, n_bytes, rp = read_der_tlv_slice(rsa_body, 0)
        t_e, _, e_bytes, rp = read_der_tlv_slice(rsa_body, rp)
        if t_n != TAG_INTEGER or t_e != TAG_INTEGER or rp != len(rsa_body):
            return False, 0, 0, "invalid RSAPublicKey integers"
    except (ValueError, IndexError) as exc:
        return False, 0, 0, f"malformed DER SPKI: {exc}"
    n = decode_der_int(n_bytes)
    e = decode_der_int(e_bytes)
    if n <= 0:
        return False, 0, e, f"non-positive RSA modulus n={n}"
    if e <= 0:
        return False, n.bit_length(), e, f"non-positive RSA exponent e={e}"
    mod_bits = n.bit_length()
    if mod_bits < 2048:
        return False, mod_bits, e, f"weak RSA modulus {mod_bits} bits (< 2048)"
    if e < 65537 or (e % 2 == 0):
        return False, mod_bits, e, f"weak RSA public exponent e={e}"
    return True, mod_bits, e, "compliant RSA SPKI"


def run_part1_minserial_pruning() -> dict:
    """Negative + Positive proof for minSerial pruning horizon vs. stale RPs and late monitors."""
    t0 = 1_796_000_000
    one_year = 365 * 86400
    seven_days = 7 * 86400
    t_later = t0 + 2 * one_year

    ca_id = TrustAnchorID.parse("32473.2")
    w1_id = TrustAnchorID.parse("32473.202")
    ca_kp = Ed25519KeyPair.deterministic("wglc-seccons4-ca1")
    w1_kp = Ed25519KeyPair.deterministic("wglc-seccons4-w1")
    w1_key = CosignerKey(w1_id, w1_kp, role="witness")

    # ------------------------------------------------------------------
    # NEGATIVE 1: Pruning 5-year cert at 0x0001000000000001 below minSerial=0x0001000000000005
    # ------------------------------------------------------------------
    ca = LocalCA(ca_id, ca_kp)
    witness = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})

    normal_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("part1-normal-0").public_key,
        ["normal.example"],
        t0 - 60,
        t0 + seven_days,
    )
    longlived_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("part1-longlived-1").public_key,
        ["longlived.example"],
        t0 - 60,
        t0 + 5 * one_year,
    )
    _, idx_normal, _ = ca.append_leaf_cert(normal_tpl)
    _, k_longlived, _ = ca.append_leaf_cert(longlived_tpl)
    assert idx_normal == 0 and k_longlived == 1
    longlived_serial = (1 << 48) | k_longlived
    assert longlived_serial == 0x0001000000000001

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
    longlived_cert_der = ca.build_certificate(
        longlived_tpl, 1, k_longlived, 0, 2, cosignatures=[ca_st_sig, w_st_sig]
    )

    for i in range(2, 10):
        ca.append_leaf_cert(
            LeafCertTemplate(
                ca_id.to_bytes(),
                Ed25519KeyPair.deterministic(f"part1-later-{i}").public_key,
                [f"fresh-{i}.example"],
                t_later - 3600,
                t_later + seven_days,
            )
        )
    # Sec 6.4.1 requires landmark expiry >= max notAfter of all entries < tree_size (5 years).
    lm = log1.allocate_landmark(expiry=t0 + 5 * one_year)

    new_min_serial = 0x0001000000000005
    log1.prune_below(5)
    assert log1.get_entry(k_longlived) is None

    # Newly started monitor skipping < minSerial misses the 5-year cert completely
    late_monitor = LocalMonitor()
    late_monitor.scan_log(log1, min_serial=new_min_serial)
    late_domains = [d for obs in late_monitor.observations for d in obs.dns_names]
    assert "longlived.example" not in late_domains

    # Even a monitor starting at index 0 sees only skipped_pruned at index 1
    full_monitor = LocalMonitor()
    full_monitor.scan_log(log1, min_serial=1 << 48)
    assert (1, k_longlived) in full_monitor.skipped_pruned
    assert "longlived.example" not in [d for obs in full_monitor.observations for d in obs.dns_names]

    # Fresh RP rejects via minSerial; unupdated RP still accepts at t_later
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
    fresh_res = fresh_rp.verify_certificate(longlived_cert_der, now=t_later)
    assert not fresh_res.ok and "revoked" in fresh_res.reason

    stale_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
        min_serial=1 << 48,
    )
    stale_signal = stale_rp.tls_trust_anchors_extension(log_number=1, stale=True)
    fresh_signal = fresh_rp.tls_trust_anchors_extension(log_number=1, stale=False)
    assert stale_signal == ca_id.to_dotted() and stale_signal != fresh_signal
    stale_res = stale_rp.verify_certificate(longlived_cert_der, now=t_later)
    assert stale_res.ok and stale_res.dns_names == ["longlived.example"]

    # ------------------------------------------------------------------
    # POSITIVE 1: Retain until notAfter passes + bound notAfter below prune horizon
    # ------------------------------------------------------------------
    # (a) Retention check skips null_entry and stops pruning at index 2 (notAfter > t_later)
    ca_ret = LocalCA(ca_id, ca_kp)
    ca_ret.append_leaf_cert(normal_tpl)
    log_ret = ca_ret.get_log(1)
    log_ret.append_entry(MTCLogEntry.null_entry().encode())  # index 1: null_entry
    ca_ret.append_leaf_cert(longlived_tpl)  # index 2: 5-year cert
    for i in range(3, 10):
        ca_ret.append_leaf_cert(
            LeafCertTemplate(
                ca_id.to_bytes(),
                Ed25519KeyPair.deterministic(f"part1-ret-{i}").public_key,
                [f"fresh-{i}.example"],
                t_later - 3600,
                t_later + seven_days,
            )
        )
    safe_idx = _safe_prune_below(log_ret, 5, t_later)
    assert safe_idx == 2  # index 0 (7d) and index 1 (null_entry) pruned, index 2 (5yr) retained
    assert log_ret.get_entry(2) is not None

    retained_monitor = LocalMonitor()
    retained_monitor.scan_log(log_ret, min_serial=(1 << 48) | safe_idx)
    retained_domains = [d for obs in retained_monitor.observations for d in obs.dns_names]
    assert "longlived.example" in retained_domains

    # (b) When CA enforces notAfter <= issuance + 7d and prunes only after notAfter < now,
    #     even an unupdated stale RP rejects the pruned cert at t_later.
    ca_bounded = LocalCA(ca_id, ca_kp)
    w_bounded = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})
    ca_bounded.append_leaf_cert(normal_tpl)
    short_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("part1-short-1").public_key,
        ["bounded.example"],
        t0 - 60,
        t0 + seven_days,
    )
    _, k_short, _ = ca_bounded.append_leaf_cert(short_tpl)
    assert k_short == 1
    log_b = ca_bounded.get_log(1)
    cp_b = ca_bounded.sign_checkpoint(timestamp=t0, log_number=1)
    ok, msg, _ = w_bounded.push_checkpoint(
        ca_id, 1, cp_b.tree_size, cp_b.root_hash, [], cp_b.ca_signature, t0, t0
    )
    assert ok, msg
    st_b = log_b.tree.subtree_hash(0, 2)
    ca_b_sig = ca_bounded.cosigner.sign_subtree(log_b.log_id, 0, 2, st_b, timestamp=0)
    ok, msg, w_b_sig = w_bounded.cosign_subtree(ca_id, 1, 0, 2, st_b, [])
    assert ok and w_b_sig is not None, msg
    short_cert_der = ca_bounded.build_certificate(
        short_tpl, 1, k_short, 0, 2, cosignatures=[ca_b_sig, w_b_sig]
    )
    for i in range(2, 10):
        t_issue = t0 if i < 5 else t_later
        ca_bounded.append_leaf_cert(
            LeafCertTemplate(
                ca_id.to_bytes(),
                Ed25519KeyPair.deterministic(f"part1-b-{i}").public_key,
                [f"fresh-{i}.example"],
                t_issue - 60,
                t_issue + seven_days,
            )
        )
    safe_idx_b = _safe_prune_below(log_b, 5, t_later)
    assert safe_idx_b == 5 and log_b.get_entry(k_short) is None
    stale_res_bounded = stale_rp.verify_certificate(short_cert_der, now=t_later)
    assert not stale_res_bounded.ok and "expired" in stale_res_bounded.reason

    return {
        "longlived_serial": f"0x{longlived_serial:016x}",
        "new_min_serial": f"0x{new_min_serial:016x}",
        "landmark_expiry": lm.expiry,
        "neg_pruned_at_ca": log1.get_entry(k_longlived) is None,
        "neg_late_monitor_observed_longlived": "longlived.example" in late_domains,
        "neg_fresh_rp_accepts_longlived": fresh_res.ok,
        "neg_stale_rp_accepts_longlived": stale_res.ok,
        "neg_stale_rp_tls_signal": stale_signal,
        "neg_fresh_rp_tls_signal": fresh_signal,
        "pos_safe_prune_stops_at_index": safe_idx,
        "pos_retained_monitor_observed_longlived": "longlived.example" in retained_domains,
        "pos_bounded_pruned_stale_rp_accepts": stale_res_bounded.ok,
        "pos_bounded_pruned_stale_rp_reason": stale_res_bounded.reason,
    }


def run_part2_rsa_linting_loss() -> dict:
    """Negative + Positive proof for rsaEncryption NULL-parameter linting loss when hashing SPKI."""
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.6")
    w1_id = TrustAnchorID.parse("32473.601")
    ca_kp = Ed25519KeyPair.deterministic("wglc-seccons4-ca2")
    w1_kp = Ed25519KeyPair.deterministic("wglc-seccons4-w2")
    w1_key = CosignerKey(w1_id, w1_kp, role="witness")

    ca = LocalCA(ca_id, ca_kp)
    witness = LocalPushWitness(w1_key, {ca_id.to_bytes(): ca_kp.public_key})
    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w1_key.id_bytes: (w1_id, w1_key.public_key)},
        quorum_threshold=1,
    )

    # ------------------------------------------------------------------
    # NEGATIVE 2: Weak RSA-512 (e=3) vs. Strong RSA-2048 (e=65537)
    # ------------------------------------------------------------------
    # Synthetic RSA moduli and EC points are sufficient because Sec 7.2 checks MTC proofs, not leaf PoP.
    mod_weak_512 = (1 << 511) | 0xA5A5_5A5A_1234_5679
    mod_strong_2048 = (1 << 2047) | 0xCAFE_BABE_DEAD_BEEF_1234_5679
    assert mod_weak_512.bit_length() == 512
    assert mod_strong_2048.bit_length() == 2048

    spki_rsa_weak = _der_rsa_spki(mod_weak_512, 3)
    spki_rsa_strong = _der_rsa_spki(mod_strong_2048, 65537)
    assert spki_rsa_weak != spki_rsa_strong

    idx_weak, cert_rsa_weak, entry_rsa_weak = _issue_custom_spki_cert(
        ca, witness, spki_rsa_weak, "weak-rsa.example", now, 7 * 86400
    )
    idx_strong, cert_rsa_strong, entry_rsa_strong = _issue_custom_spki_cert(
        ca, witness, spki_rsa_strong, "strong-rsa.example", now, 7 * 86400
    )
    assert rp.verify_certificate(cert_rsa_weak, now=now).ok
    assert rp.verify_certificate(cert_rsa_strong, now=now).ok

    log1 = ca.get_log(1)
    logged_weak = log1.get_entry(idx_weak)
    logged_strong = log1.get_entry(idx_strong)
    assert logged_weak == entry_rsa_weak and logged_strong == entry_rsa_strong

    alg_weak, hash_weak = _extract_spki_fields_from_log_entry(logged_weak)
    alg_strong, hash_strong = _extract_spki_fields_from_log_entry(logged_strong)

    # Exact DER SEQUENCE { OID 1.2.840.113549.1.1.1, NULL }
    expected_rsa_alg = bytes.fromhex("300d06092a864886f70d0101010500")
    assert alg_weak == expected_rsa_alg and alg_strong == expected_rsa_alg
    assert alg_weak == alg_strong
    assert len(hash_weak) == 32 and len(hash_strong) == 32 and hash_weak != hash_strong

    # ------------------------------------------------------------------
    # POSITIVE 2: EC SPKIs expose namedCurve OID directly in TBSCertificateLogEntry,
    #             and full-SPKI preimage auditing restores RSA parameter linting.
    # ------------------------------------------------------------------
    ec_point_p256 = b"\x04" + (b"\x11" * 32) + (b"\x22" * 32)
    ec_point_p384 = b"\x04" + (b"\x33" * 48) + (b"\x44" * 48)
    spki_p256 = _der_ec_spki(OID_SECP256R1, ec_point_p256)
    spki_p384 = _der_ec_spki(OID_SECP384R1, ec_point_p384)

    idx_p256, cert_p256, _ = _issue_custom_spki_cert(
        ca, witness, spki_p256, "p256-ec.example", now, 7 * 86400
    )
    idx_p384, cert_p384, _ = _issue_custom_spki_cert(
        ca, witness, spki_p384, "p384-ec.example", now, 7 * 86400
    )
    assert rp.verify_certificate(cert_p256, now=now).ok
    assert rp.verify_certificate(cert_p384, now=now).ok

    alg_p256, _ = _extract_spki_fields_from_log_entry(log1.get_entry(idx_p256))
    alg_p384, _ = _extract_spki_fields_from_log_entry(log1.get_entry(idx_p384))
    assert alg_p256 != alg_p384
    assert der_oid(OID_SECP256R1) in alg_p256 and der_oid(OID_SECP384R1) in alg_p384

    # Full-SPKI preimage linting catches RSA-512 / e=3 and accepts RSA-2048 / e=65537
    weak_lint_ok, weak_bits, weak_e, weak_reason = _lint_rsa_spki_preimage(
        spki_rsa_weak, hash_weak
    )
    strong_lint_ok, strong_bits, strong_e, strong_reason = _lint_rsa_spki_preimage(
        spki_rsa_strong, hash_strong
    )
    assert not weak_lint_ok and weak_bits == 512 and weak_e == 3
    assert strong_lint_ok and strong_bits == 2048 and strong_e == 65537

    # Guardrail checks: non-positive RSA modulus and malformed DER return False uniformly
    spki_zero_mod = _der_rsa_spki(0, 65537)
    zero_ok, _, _, zero_reason = _lint_rsa_spki_preimage(
        spki_zero_mod, sha256_hash(spki_zero_mod)
    )
    assert not zero_ok and "non-positive" in zero_reason

    bad_der_spki = der_seq(der_int(1), der_bit_string(b"\x00", 0))
    bad_ok, _, _, bad_reason = _lint_rsa_spki_preimage(bad_der_spki, sha256_hash(bad_der_spki))
    assert not bad_ok and "not SEQUENCE" in bad_reason

    # Verify v1 (omitted [0] version) TBSCertificateLogEntry parsing in both helpers
    v1_body = (
        der_tai_name(ca_id.to_bytes())
        + der_seq(der_time(now - 60), der_time(now + 7 * 86400))
        + der_cn_name(None)
        + alg_weak
        + b"\x04\x20"
        + hash_weak
    )
    v1_entry = MTCLogEntry.tbs_cert_entry(v1_body).encode()
    assert _extract_entry_not_after(v1_entry) == now + 7 * 86400
    v1_alg, v1_hash = _extract_spki_fields_from_log_entry(v1_entry)
    assert v1_alg == alg_weak and v1_hash == hash_weak

    return {
        "neg_rsa_spki_alg_hex": alg_weak.hex(),
        "neg_rsa_512_e3_vs_2048_e65537_alg_identical": alg_weak == alg_strong,
        "neg_rsa_512_spki_hash_hex": hash_weak.hex()[:16] + "...",
        "neg_rsa_2048_spki_hash_hex": hash_strong.hex()[:16] + "...",
        "pos_ec_p256_vs_p384_alg_distinct": alg_p256 != alg_p384,
        "pos_ec_p256_alg_hex": alg_p256.hex(),
        "pos_ec_p384_alg_hex": alg_p384.hex(),
        "pos_full_spki_lint_weak": f"ok={weak_lint_ok} ({weak_reason})",
        "pos_full_spki_lint_strong": f"ok={strong_lint_ok} ({strong_bits}b, e={strong_e}, {strong_reason})",
    }


def main() -> int:
    part1 = run_part1_minserial_pruning()
    part2 = run_part2_rsa_linting_loss()
    print("[PASS] WGLC SecCons #4: minSerial Pruning Horizon & rsaEncryption Linting Loss")
    print("  [Part 1: minSerial pruning vs. stale RPs & late monitors]")
    for k, v in part1.items():
        print(f"    {k}: {v}")
    print("  [Part 2: rsaEncryption NULL-parameter RSA linting loss]")
    for k, v in part2.items():
        print(f"    {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
