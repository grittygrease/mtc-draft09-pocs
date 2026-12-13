#!/usr/bin/env python3
"""PoC 13: Unlogged Subordinate CA Bypass & Cosignature Verification CPU DoS.

Covers WGLC Item 8 (Sec 6.2, 7.2, 12.9) with explicit POSITIVE and NEGATIVE cases:
  13A. A malicious MTC CA logs a single BasicConstraints cA=TRUE intermediate
       certificate (even self-issued to bypass RFC 5280 pathLenConstraint=0).
       That subordinate CA then signs arbitrary traditional X.509 leaves
       completely off-log. A generic RFC 5280 verifier that only hooks Section 7.2
       into signature verification ACCEPTS the unlogged leaf; enforcing MUST reject
       cA=TRUE in Section 7.2 blocks it while still accepting normal end-entity MTCs.
  13B. Because MTCProof.signatures allows up to 2^24-1 bytes (16 MB), an
       unauthenticated peer can pack 64 bogus signatures under recognized cosigner
       IDs before/without a valid CA signature. An uncapped verifier performs all
       64 full signature verifications per handshake, whereas checking the CA
       signature first + capping failed attempts reduces work to 1 check.
"""

from __future__ import annotations

import sys

from der_x509 import (
    OID_ED25519,
    LeafCertTemplate,
    der_alg_id,
    der_basic_constraints_extension,
    der_bit_string,
    der_int,
    der_seq,
    parse_x509_certificate,
)
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    UINT48_MAX,
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalMonitor,
    LocalPushWitness,
    LocalRelyingParty,
    MTCProof,
    TrustAnchorID,
    compute_entry_hash_single_pass,
    evaluate_inclusion_proof,
)


def _has_basic_constraints_ca_true(tbs_tail_after_spki: bytes) -> bool:
    """Detect DER BasicConstraints extension with cA=TRUE inside its OCTET STRING value."""
    from der_x509 import read_der_tlv

    # tbs_tail_after_spki begins with [3] EXPLICIT SEQUENCE OF Extension
    pos = 0
    while pos < len(tbs_tail_after_spki):
        tag, body, _, pos = read_der_tlv(tbs_tail_after_spki, pos)
        if tag == 0xA3:
            _, seq_body, _, _ = read_der_tlv(body, 0)
            epos = 0
            while epos < len(seq_body):
                _, ext_body, _, epos = read_der_tlv(seq_body, epos)
                oid_tag, oid_val, _, fpos = read_der_tlv(ext_body, 0)
                if oid_tag == 0x06 and oid_val == b"\x55\x1d\x13":
                    t2, v2, _, fpos = read_der_tlv(ext_body, fpos)
                    if t2 == 0x01:  # optional critical BOOLEAN
                        t2, v2, _, fpos = read_der_tlv(ext_body, fpos)
                    if t2 == 0x04:  # extnValue OCTET STRING -> BasicConstraints SEQUENCE
                        _, bc_body, _, _ = read_der_tlv(v2, 0)
                        if bc_body:
                            btag, bval, _, _ = read_der_tlv(bc_body, 0)
                            return btag == 0x01 and bval == b"\xff"
                    return False
    return False


def run() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.13")
    w1_id = TrustAnchorID.parse("32473.1301")

    ca_kp = Ed25519KeyPair.deterministic("poc13-ca")
    w1_kp = Ed25519KeyPair.deterministic("poc13-w1")
    sub_ca_kp = Ed25519KeyPair.deterministic("poc13-subca")
    leaf_kp = Ed25519KeyPair.deterministic("poc13-offlog-leaf")
    honest_leaf_kp = Ed25519KeyPair.deterministic("poc13-honest-leaf")

    ca = LocalCA(ca_id, ca_kp)
    w1 = CosignerKey(w1_id, w1_kp, role="witness")
    witness = LocalPushWitness(w1, {ca_id.to_bytes(): ca_kp.public_key})

    # Entry 0: Honest end-entity MTC certificate (cA=FALSE)
    tpl_honest = LeafCertTemplate(
        ca_id.to_bytes(),
        honest_leaf_kp.public_key,
        ["honest.example"],
        now - 60,
        now + 7 * 86400,
        extra_extensions=[der_basic_constraints_extension(False)],
    )
    _, idx_honest, _ = ca.append_leaf_cert(tpl_honest)

    # Entry 1: Malicious MTC CA logs ONE subordinate CA cert (BasicConstraints cA=TRUE)
    tpl_subca = LeafCertTemplate(
        ca_id.to_bytes(),
        sub_ca_kp.public_key,
        ["subca-cover.example"],
        now - 60,
        now + 7 * 86400,
        extra_extensions=[der_basic_constraints_extension(True)],
    )
    _, idx_subca, _ = ca.append_leaf_cert(tpl_subca)

    log1 = ca.get_log(1)
    cp = ca.sign_checkpoint(now)
    ok, _, _ = witness.push_checkpoint(ca_id, 1, 2, cp.root_hash, [], cp.ca_signature, now, now)
    assert ok
    st_hash = log1.tree.subtree_hash(0, 2)
    ok, _, w1_sig = witness.cosign_subtree(ca_id, 1, 0, 2, st_hash, [])
    assert ok and w1_sig is not None
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, 0, 2, st_hash, timestamp=0)

    cert_honest = ca.build_certificate(
        tpl_honest, 1, idx_honest, 0, 2, cosignatures=[ca_sig, w1_sig]
    )
    cert_subca = ca.build_certificate(
        tpl_subca, 1, idx_subca, 0, 2, cosignatures=[ca_sig, w1_sig]
    )

    # Subordinate CA signs a traditional X.509 end-entity cert for secret-victim.example
    # COMPLETELY OFF-LOG (never added to the MTC issuance log!)
    offlog_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        leaf_kp.public_key,
        ["secret-victim.example"],
        now - 60,
        now + 7 * 86400,
        extra_extensions=[der_basic_constraints_extension(False)],
    )
    offlog_tbs = der_seq(
        offlog_tpl._der_version(),
        der_int(999),
        der_alg_id(OID_ED25519),
        offlog_tpl._der_issuer(),
        offlog_tpl._der_validity(),
        offlog_tpl._der_subject(),
        offlog_tpl._der_spki(),
        offlog_tpl._der_extensions(),
    )
    offlog_sig = sub_ca_kp.sign(offlog_tbs)
    offlog_leaf_cert = der_seq(
        offlog_tbs, der_alg_id(OID_ED25519), der_bit_string(offlog_sig, 0)
    )

    # Monitor scans the entire MTC log: NEVER sees "secret-victim.example"
    monitor = LocalMonitor()
    monitor.scan_log(log1)
    seen_domains = {d for obs in monitor.observations for d in obs.dns_names}
    assert "honest.example" in seen_domains
    assert "secret-victim.example" not in seen_domains

    rp = LocalRelyingParty(
        ca_id, ca_kp.public_key, {w1.id_bytes: (w1_id, w1.public_key)}, quorum_threshold=1
    )

    def verify_chain(
        leaf_der: bytes, intermediate_der: bytes | None, *, forbid_mtc_subca: bool
    ) -> bool:
        if intermediate_der is None:
            res = rp.verify_certificate(leaf_der, now=now)
            if not res.ok:
                return False
            parsed_leaf = parse_x509_certificate(leaf_der)
            if forbid_mtc_subca and _has_basic_constraints_ca_true(
                parsed_leaf.tbs_tail_after_spki
            ):
                return False
            return True
        # Two-cert chain: MTC intermediate -> traditional X.509 leaf
        res_int = rp.verify_certificate(intermediate_der, now=now)
        if not res_int.ok:
            return False
        parsed_int = parse_x509_certificate(intermediate_der)
        if not _has_basic_constraints_ca_true(parsed_int.tbs_tail_after_spki):
            return False
        if forbid_mtc_subca:
            return False
        # Verify traditional Ed25519 signature on off-log leaf using intermediate's key
        parsed_leaf = parse_x509_certificate(leaf_der)
        return ed25519_verify(
            sub_ca_kp.public_key, parsed_leaf.raw_tbs, parsed_leaf.signature_value
        )

    # NEGATIVE: Generic RFC 5280 verifier without Sec 7.2 MUST-reject-subCA ACCEPTS off-log leaf!
    generic_accepts_offlog = verify_chain(
        offlog_leaf_cert, cert_subca, forbid_mtc_subca=False
    )
    assert generic_accepts_offlog is True

    # POSITIVE: Hardened verifier forbidding cA=TRUE under MTC CA REJECTS off-log chain
    # while still ACCEPTING the honest end-entity MTC cert
    hardened_rejects_offlog = not verify_chain(
        offlog_leaf_cert, cert_subca, forbid_mtc_subca=True
    )
    hardened_accepts_honest = verify_chain(cert_honest, None, forbid_mtc_subca=True)
    assert hardened_rejects_offlog and hardened_accepts_honest

    # ------------------------------------------------------------------
    # 13B: Cosignature verification CPU DoS in 16 MB signatures<0..2^24-1>
    # ------------------------------------------------------------------
    # Configure RP with 64 recognized cosigners (e.g., ecosystem-wide cosigner pool)
    pool_cosigners: dict[bytes, tuple[TrustAnchorID, bytes]] = {}
    bogus_sigs: list[Cosignature] = []
    for i in range(1, 65):
        cid = TrustAnchorID.parse(f"32473.99.{i}")
        kp = Ed25519KeyPair.deterministic(f"poc13-pool-{i}")
        pool_cosigners[cid.to_bytes()] = (cid, kp.public_key)
        bogus_sigs.append(Cosignature(cid.to_bytes(), bytes([i]) * 64))

    # Attach 64 bogus signatures from recognized cosigners + NO valid CA signature
    dos_cert = ca.build_certificate(
        tpl_honest, 1, idx_honest, 0, 2, cosignatures=bogus_sigs
    )

    def count_verifications(
        cert_der: bytes, *, check_ca_first: bool, max_failed_checks: int | None
    ) -> tuple[bool, int]:
        c = parse_x509_certificate(cert_der)
        p = MTCProof.decode(c.signature_value)
        eh = compute_entry_hash_single_pass(c, p.extensions_raw)
        root = evaluate_inclusion_proof(
            c.serial_number & UINT48_MAX, eh, p.start, p.end, p.inclusion_proof
        )
        assert root is not None
        log_id = ca_id.log_id(c.serial_number >> 48)
        checks = 0
        failed = 0

        if check_ca_first:
            ca_entry = next(
                (cs for cs in p.signatures if cs.cosigner_id == ca_id.to_bytes()), None
            )
            if ca_entry is None:
                return False, 0
            checks += 1
            msg = CosignedSubtree(ca_id, 0, log_id, p.start, p.end, root).encode()
            if not ed25519_verify(ca_kp.public_key, msg, ca_entry.signature):
                return False, checks

        ca_ok = check_ca_first
        witness_ok = 0
        for cs in p.signatures:
            if cs.cosigner_id == ca_id.to_bytes():
                if check_ca_first:
                    continue
                checks += 1
                msg = CosignedSubtree(ca_id, 0, log_id, p.start, p.end, root).encode()
                if ed25519_verify(ca_kp.public_key, msg, cs.signature):
                    ca_ok = True
                else:
                    failed += 1
            elif cs.cosigner_id in pool_cosigners or cs.cosigner_id == w1.id_bytes:
                if max_failed_checks is not None and failed >= max_failed_checks:
                    break
                cid, pub = (
                    (w1_id, w1.public_key)
                    if cs.cosigner_id == w1.id_bytes
                    else pool_cosigners[cs.cosigner_id]
                )
                checks += 1
                msg = CosignedSubtree(cid, 0, log_id, p.start, p.end, root).encode()
                if ed25519_verify(pub, msg, cs.signature):
                    witness_ok += 1
                else:
                    failed += 1
        return (ca_ok and witness_ok >= 1), checks

    # NEGATIVE: Uncapped verifier (BoringSSL style) runs all 64 full verifications before rejecting!
    ok_uncapped, checks_uncapped = count_verifications(
        dos_cert, check_ca_first=False, max_failed_checks=None
    )
    assert not ok_uncapped and checks_uncapped == 64

    # Even if attacker includes a bogus CA signature, checking CA first stops at 1 verification!
    dos_cert_with_bad_ca = ca.build_certificate(
        tpl_honest,
        1,
        idx_honest,
        0,
        2,
        cosignatures=[Cosignature(ca_id.to_bytes(), b"\xff" * 64)] + bogus_sigs,
    )
    ok_capped_bad_ca, checks_capped_bad_ca = count_verifications(
        dos_cert_with_bad_ca, check_ca_first=True, max_failed_checks=4
    )
    assert not ok_capped_bad_ca and checks_capped_bad_ca == 1

    # POSITIVE: Honest standalone cert passes in exactly 2 verifications under hardened policy
    ok_honest, checks_honest = count_verifications(
        cert_honest, check_ca_first=True, max_failed_checks=4
    )
    assert ok_honest and checks_honest == 2

    return {
        "poc": "PoC 13: Unlogged Subordinate CA Bypass & Cosignature CPU DoS (WGLC #8)",
        "13A_offlog_leaf_visible_to_monitor": "secret-victim.example" in seen_domains,
        "13A_generic_5280_verifier_accepts_offlog_leaf": generic_accepts_offlog,
        "13A_hardened_verifier_blocks_subca_allows_ee": hardened_rejects_offlog and hardened_accepts_honest,
        "13B_uncapped_verifier_wasted_sig_checks": checks_uncapped,
        "13B_ca_first_capped_verifier_checks_on_attack": checks_capped_bad_ca,
        "13B_hardened_verifier_checks_on_valid_cert": f"{checks_honest} (accepted={ok_honest})",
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
