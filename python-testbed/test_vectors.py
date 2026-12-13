#!/usr/bin/env python3
"""Official test vector validation for mtc09.py, ed25519_pure.py, and der_x509.py.

Validates:
1. RFC 8032 Section 7.1 Ed25519 official test vectors (Tests 1, 2, 3).
2. draft-ietf-plants-merkle-tree-certs-09 Appendix C.1.1-C.1.4 accumulated SHA-256 vectors,
   including positive + negative truncation/extension/bit-flip tests.
3. Appendix C.2.1 (Large Subtree Validity) and C.2.4 (Large Covering Subtrees).
4. LargeInclusionProofs & LargeConsistencyProofs JSON vectors (when present).
5. Real DER X.509 Certificate & CA cert encoding/decoding + single-pass vs two-pass
   entry_hash equivalence + OpenSSL DER parser compatibility check.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import subprocess
import sys
import time

from der_x509 import (
    LeafCertTemplate,
    build_unsigned_mtc_ca_cert,
    parse_x509_certificate,
)
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    LocalCA,
    LocalRelyingParty,
    MerkleTree,
    TrustAnchorID,
    compute_entry_hash_single_pass,
    evaluate_inclusion_proof,
    find_subtrees,
    hash_leaf,
    is_valid_subtree,
    reconstruct_mtc_log_entry_bytes,
    verify_consistency_proof,
)


def test_rfc8032_ed25519() -> str:
    # Official RFC 8032 Section 7.1 Test Vectors 1, 2, 3
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for i, (sk_hex, pk_hex, msg_hex, sig_hex) in enumerate(vectors, 1):
        kp = Ed25519KeyPair.from_seed(bytes.fromhex(sk_hex))
        assert kp.public_key.hex() == pk_hex, f"RFC8032 vec {i} pubkey mismatch"
        msg = bytes.fromhex(msg_hex)
        sig = kp.sign(msg)
        assert sig.hex() == sig_hex, f"RFC8032 vec {i} signature mismatch"
        assert ed25519_verify(kp.public_key, msg, sig), f"RFC8032 vec {i} verify failed"
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        assert not ed25519_verify(kp.public_key, msg, bad_sig), f"RFC8032 vec {i} forged"
    return "3/3 RFC 8032 Ed25519 vectors verified (sign + verify + tamper reject)"


def test_appendix_c1() -> str:
    entries = [bytes([i]) for i in range(130)]
    tree = MerkleTree(entries)

    # C.1.1 Subtree Hashes
    h1 = hashlib.sha256()
    valid_count = 0
    for end in range(0, 131):
        for start in range(end + 1):
            if is_valid_subtree(start, end):
                valid_count += 1
                sh = tree.subtree_hash(start, end)
                h1.update(f"[{start}, {end}) {sh.hex()}\n".encode())
    exp_c11 = "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81"
    assert h1.hexdigest() == exp_c11, f"C.1.1 mismatch: {h1.hexdigest()} != {exp_c11}"

    # C.1.2 Subtree Inclusion Proofs (+ eval & negative truncation/extension tests)
    h2 = hashlib.sha256()
    inc_count = 0
    for end in range(0, 131):
        for start in range(end + 1):
            if is_valid_subtree(start, end):
                sh = tree.subtree_hash(start, end)
                for index in range(start, end):
                    inc_count += 1
                    proof = tree.inclusion_proof(start, end, index)
                    line = f"{index} [{start}, {end})"
                    for p in proof:
                        line += f" {p.hex()}"
                    h2.update(f"{line}\n".encode())
                    ev = evaluate_inclusion_proof(
                        index, tree.leaf_hashes[index], start, end, proof
                    )
                    assert ev == sh, f"C.1.2 eval failed for {index} in [{start},{end})"
                    if proof:
                        assert (
                            evaluate_inclusion_proof(
                                index, tree.leaf_hashes[index], start, end, proof[:-1]
                            )
                            is None
                        )
                    assert (
                        evaluate_inclusion_proof(
                            index,
                            tree.leaf_hashes[index],
                            start,
                            end,
                            proof + [b"\x00" * 32],
                        )
                        is None
                    )
    exp_c12 = "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f"
    assert h2.hexdigest() == exp_c12, f"C.1.2 mismatch: {h2.hexdigest()} != {exp_c12}"

    # C.1.3 Subtree Consistency Proofs (+ verify & negative tests)
    h3 = hashlib.sha256()
    con_count = 0
    for n in range(131):
        root = tree.root_hash(n)
        for end in range(0, n + 1):
            for start in range(end + 1):
                if is_valid_subtree(start, end):
                    con_count += 1
                    sh = tree.subtree_hash(start, end)
                    cproof = tree.consistency_proof(n, start, end)
                    line = f"[{start}, {end}) {n}"
                    for p in cproof:
                        line += f" {p.hex()}"
                    h3.update(f"{line}\n".encode())
                    assert verify_consistency_proof(n, start, end, cproof, sh, root), (
                        f"C.1.3 verify failed for [{start},{end}) n={n}"
                    )
                    # Negative tests per C.1.3 items 3-6
                    if cproof:
                        assert not verify_consistency_proof(
                            n, start, end, cproof[:-1], sh, root
                        )
                    assert not verify_consistency_proof(
                        n, start, end, cproof + [b"\x00" * 32], sh, root
                    )
                    flipped_sh = bytes([sh[0] ^ 1]) + sh[1:]
                    assert not verify_consistency_proof(
                        n, start, end, cproof, flipped_sh, root
                    )
                    if start < end:
                        flipped_root = bytes([root[0] ^ 1]) + root[1:]
                        assert not verify_consistency_proof(
                            n, start, end, cproof, sh, flipped_root
                        )
    exp_c13 = "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74"
    assert h3.hexdigest() == exp_c13, f"C.1.3 mismatch: {h3.hexdigest()} != {exp_c13}"

    # C.1.4 Efficient Covering Subtrees
    h4 = hashlib.sha256()
    for end in range(0, 131):
        for start in range(end + 1):
            (ls, le), (rs, re) = find_subtrees(start, end)
            h4.update(f"[{ls}, {le}) [{rs}, {re})\n".encode())
    exp_c14 = "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0"
    assert h4.hexdigest() == exp_c14, f"C.1.4 mismatch: {h4.hexdigest()} != {exp_c14}"

    return (
        f"C.1.1 ({valid_count} subtrees), C.1.2 ({inc_count} inclusion proofs), "
        f"C.1.3 ({con_count} consistency proofs), C.1.4 all EXACT SHA-256 matches"
    )


def test_appendix_c2() -> str:
    # C.2.1 Subtree Validity
    valid_cases = [
        (0, (1 << 47) + 1),
        (0, (1 << 48) - 1),
        (0, (1 << 62) + 1),
        (0, (1 << 63) - 1),
        (0, (1 << 63) + 1),
        (0, (1 << 64) - 1),
    ]
    invalid_cases = [
        (1 << 46, (1 << 47) + 1),
        (1 << 46, (1 << 48) - 1),
        (1 << 61, (1 << 62) + 1),
        (1 << 61, (1 << 63) - 1),
        (1 << 62, (1 << 63) + 1),
        (1 << 62, (1 << 64) - 1),
    ]
    for s, e in valid_cases:
        assert is_valid_subtree(s, e), f"C.2.1 expected valid: [{s}, {e})"
    for s, e in invalid_cases:
        assert not is_valid_subtree(s, e), f"C.2.1 expected invalid: [{s}, {e})"

    # C.2.4 Efficient Covering Subtrees
    c24_cases = [
        ((0x0, 0x800000000000), ((0x0, 0x400000000000), (0x400000000000, 0x800000000000))),
        ((0x500000000000, 0xD00000000000), ((0x400000000000, 0x800000000000), (0x800000000000, 0xD00000000000))),
        ((0x7FFFFFFFFFFF, 0x800000000001), ((0x7FFFFFFFFFFF, 0x800000000000), (0x800000000000, 0x800000000001))),
        ((0xFFFFFFFFFFFE, 0xFFFFFFFFFFFF), ((0xFFFFFFFFFFFE, 0xFFFFFFFFFFFF), (0xFFFFFFFFFFFF, 0xFFFFFFFFFFFF))),
        ((0xFFFFFFFFFFFF, 0xFFFFFFFFFFFF), ((0xFFFFFFFFFFFF, 0xFFFFFFFFFFFF), (0xFFFFFFFFFFFF, 0xFFFFFFFFFFFF))),
        ((0x0, 0x4000000000000000), ((0x0, 0x2000000000000000), (0x2000000000000000, 0x4000000000000000))),
        ((0x2800000000000000, 0x6800000000000000), ((0x2000000000000000, 0x4000000000000000), (0x4000000000000000, 0x6800000000000000))),
        ((0x3FFFFFFFFFFFFFFF, 0x4000000000000001), ((0x3FFFFFFFFFFFFFFF, 0x4000000000000000), (0x4000000000000000, 0x4000000000000001))),
        ((0x7FFFFFFFFFFFFFFE, 0x7FFFFFFFFFFFFFFF), ((0x7FFFFFFFFFFFFFFE, 0x7FFFFFFFFFFFFFFF), (0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF))),
        ((0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF), ((0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF), (0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF))),
        ((0x0, 0x8000000000000000), ((0x0, 0x4000000000000000), (0x4000000000000000, 0x8000000000000000))),
        ((0x5000000000000000, 0xD000000000000000), ((0x4000000000000000, 0x8000000000000000), (0x8000000000000000, 0xD000000000000000))),
        ((0x7FFFFFFFFFFFFFFF, 0x8000000000000001), ((0x7FFFFFFFFFFFFFFF, 0x8000000000000000), (0x8000000000000000, 0x8000000000000001))),
        ((0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF), ((0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF))),
        ((0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF), ((0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF), (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF))),
    ]
    for (s, e), expected in c24_cases:
        assert find_subtrees(s, e) == expected, f"C.2.4 mismatch for [{s:#x}, {e:#x})"

    # External JSON vectors from ietf-plants-wg/merkle-tree-certs/demo
    demo_dir = pathlib.Path(__file__).resolve().parent / "vectors"
    inc_extra = 0
    con_extra = 0
    inc_file = demo_dir / "large_inclusion_proofs.json"
    if inc_file.exists():
        data = json.loads(inc_file.read_text())
        for v in data:
            raw_p = base64.b64decode(v["Proof"])
            proof = [raw_p[i : i + 32] for i in range(0, len(raw_p), 32)]
            ev = evaluate_inclusion_proof(
                int(v["Index"]),
                base64.b64decode(v["EntryHash"]),
                int(v["Start"]),
                int(v["End"]),
                proof,
            )
            assert ev == base64.b64decode(v["SubtreeHash"])
            inc_extra += 1
    con_file = demo_dir / "large_consistency_proofs.json"
    if con_file.exists():
        data = json.loads(con_file.read_text())
        for v in data:
            raw_p = base64.b64decode(v["Proof"])
            proof = [raw_p[i : i + 32] for i in range(0, len(raw_p), 32)]
            assert verify_consistency_proof(
                int(v["TreeSize"]),
                int(v["Start"]),
                int(v["End"]),
                proof,
                base64.b64decode(v["SubtreeHash"]),
                base64.b64decode(v["TreeHash"]),
            )
            con_extra += 1

    return (
        f"C.2.1 (12/12), C.2.4 (15/15), C.2.2 large inclusion ({inc_extra}), "
        f"C.2.3 large consistency ({con_extra}) passed"
    )


def test_der_x509_and_single_pass() -> str:
    ca_id = TrustAnchorID.parse("32473.100")
    ca_kp = Ed25519KeyPair.deterministic("tv-ca")
    leaf_kp = Ed25519KeyPair.deterministic("tv-leaf")
    now = 1_796_000_000

    ca = LocalCA(ca_id, ca_kp)
    tpl = LeafCertTemplate(
        ca_id_bytes=ca_id.to_bytes(),
        subject_public_key_32=leaf_kp.public_key,
        dns_names=["example.org", "www.example.org"],
        not_before=now - 3600,
        not_after=now + 7 * 86400,
    )
    log_num, idx, raw_entry = ca.append_leaf_cert(tpl)
    st_hash = ca.get_log(log_num).tree.subtree_hash(0, 1)
    ca_sig = ca.cosigner.sign_subtree(ca_id.log_id(log_num), 0, 1, st_hash, timestamp=0)
    cert_der = ca.build_certificate(tpl, log_num, idx, 0, 1, cosignatures=[ca_sig])

    parsed = parse_x509_certificate(cert_der)
    ext_wire = b"\x00\x00"
    h_single = compute_entry_hash_single_pass(parsed, ext_wire)
    h_two = hash_leaf(reconstruct_mtc_log_entry_bytes(parsed, ext_wire))
    h_log = hash_leaf(raw_entry)
    assert h_single == h_two == h_log, "Single-pass / two-pass / logged entry hash mismatch"

    rp = LocalRelyingParty(ca_id, ca_kp.public_key, cosigners={}, quorum_threshold=0)
    res = rp.verify_certificate(cert_der, now=now, single_pass=True)
    assert res.ok and res.mode == "standalone" and res.dns_names == ["example.org", "www.example.org"]

    # Unsigned CA cert per Section 5.5
    ca_cert_der = build_unsigned_mtc_ca_cert(
        ca_id.to_bytes(), ca_kp.public_key, now - 86400, now + 365 * 86400, 1 << 48, (2 << 48) - 1
    )

    # Verify OpenSSL parses both DER certificates cleanly
    openssl_note = "openssl skipped"
    try:
        for label, der_blob in [("leaf", cert_der), ("ca", ca_cert_der)]:
            p = subprocess.run(
                ["openssl", "x509", "-inform", "DER", "-noout", "-serial", "-dates"],
                input=der_blob,
                capture_output=True,
                check=True,
            )
            assert b"serial=" in p.stdout, f"OpenSSL failed on {label}"
        openssl_note = "OpenSSL X.509 DER parse OK (leaf + unsigned CA cert)"
    except FileNotFoundError:
        pass

    return f"Single-pass == Two-pass == Logged entry_hash ({h_single.hex()[:16]}..); {openssl_note}"


def main() -> int:
    t0 = time.perf_counter()
    checks = [
        ("RFC 8032 Ed25519", test_rfc8032_ed25519),
        ("Appendix C.1 (Accumulated)", test_appendix_c1),
        ("Appendix C.2 (Large Subtrees)", test_appendix_c2),
        ("DER X.509 & Single-Pass 7.2", test_der_x509_and_single_pass),
    ]
    for name, fn in checks:
        t1 = time.perf_counter()
        detail = fn()
        dt = (time.perf_counter() - t1) * 1000
        print(f"[PASS] {name:30s} ({dt:6.1f} ms) | {detail}")
    total_ms = (time.perf_counter() - t0) * 1000
    print(f"All official test vectors PASSED in {total_ms:.1f} ms.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
