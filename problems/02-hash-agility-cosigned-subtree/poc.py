#!/usr/bin/env python3
"""WGLC Issue #2: Hash Agility, [k, k+1) Cross-Hash Witness Confusion, and
Missing CA-Chosen Random serialNumber in TBSCertificateLogEntry.

Covers draft-ietf-plants-merkle-tree-certs-09 Sections 5, 5.2.1, 5.3.1, 5.3.3,
5.5, and 12.1:

- Negative 1: Cross-hash [k, k+1) witness confusion between SHA-256 and both
  BLAKE2s-256 and SHA3-256 when "subtree/v1\\n\\0" is shared. A 1-leaf subtree
  root equals the leaf hash itself, so inclusion_proof is empty and a
  consistency-only witness never hashes leaf bytes.
- Negative 2: Reduced-bit (24-bit) Merkle-Damgard chosen-prefix collision
  proving that omitting a CA-chosen random serialNumber from
  TBSCertificateLogEntry allows a subscriber to precompute colliding leaf pairs
  offline. Also demonstrates that a trailing ca_nonce still collides, whereas a
  leading MTCLogEntryExtension nonce before tbs_cert_entry_data destroys the
  offline collision without breaking RFC 9162 or single-pass verification.
- Positive: Freezing "subtree/v1\\n\\0" strictly to SHA-256 and requiring a
  distinct signed label for any alternate hash blocks cross-hash reuse even
  when the same witness key, ca_id, and log_id are reused.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

TESTBED_DIR = Path(__file__).resolve().parents[2] / "python-testbed"
if str(TESTBED_DIR) not in sys.path:
    sys.path.insert(0, str(TESTBED_DIR))

from der_x509 import LeafCertTemplate, der_octet_string, der_oid, der_seq, parse_x509_certificate
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    CosignedSubtree,
    CosignerKey,
    HashFn,
    LocalCA,
    LocalPushWitness,
    LocalRelyingParty,
    MTCLogEntry,
    MTCLogEntryExtension,
    MTCProof,
    TrustAnchorID,
    _u8_lp,
    compute_entry_hash_single_pass,
    hash_leaf,
    sha256_hash,
    sha3_256_hash,
)


def blake2s_256_hash(data: bytes) -> bytes:
    return hashlib.blake2s(data, digest_size=32).digest()


TREE_CONSTRUCTION_SHA256_V1 = 0x0001
TREE_CONSTRUCTION_SHA3_256_V1 = 0x0002
TREE_CONSTRUCTION_BLAKE2S_256_V1 = 0x0003


def _signed_subtree_message_v2(
    tree_construction: int,
    cosigner_id: TrustAnchorID,
    timestamp: int,
    log_id: TrustAnchorID,
    start: int,
    end: int,
    subtree_hash: bytes,
    binary_tai: bool = True,
) -> bytes:
    """Proposed CosignedSubtree with uint16 tree_construction and binary TrustAnchorID<1..32>."""
    if binary_tai:
        cosigner_field = _u8_lp(cosigner_id.to_bytes())
        log_field = _u8_lp(log_id.to_bytes())
    else:
        cosigner_field = _u8_lp(cosigner_id.to_origin().encode("ascii"))
        log_field = _u8_lp(log_id.to_origin().encode("ascii"))
    return (
        b"subtree/v1\n\x00"
        + struct.pack(">H", tree_construction)
        + cosigner_field
        + struct.pack(">Q", timestamp)
        + log_field
        + struct.pack(">QQ", start, end)
        + subtree_hash
    )


def _signed_subtree_message(
    label: bytes,
    cosigner_id: TrustAnchorID,
    timestamp: int,
    log_id: TrustAnchorID,
    start: int,
    end: int,
    subtree_hash: bytes,
) -> bytes:
    return (
        label
        + _u8_lp(cosigner_id.to_origin().encode("ascii"))
        + struct.pack(">Q", timestamp)
        + _u8_lp(log_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", start, end)
        + subtree_hash
    )


def _run_cross_hash_attack(
    ca: LocalCA,
    sha256_witness: LocalPushWitness,
    ca_id: TrustAnchorID,
    ca_kp: Ed25519KeyPair,
    w_key: CosignerKey,
    alt_name: str,
    alt_hash_fn: HashFn,
    alt_label: bytes,
    now: int,
) -> dict:
    """Splice an alt-hash leaf hash into a SHA-256 tree and verify [k, k+1) confusion."""
    log1 = ca.get_log(1)
    prev_size = log1.size
    k = prev_size

    evil_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic(f"evil-{alt_name}").public_key,
        [f"cross-hash-{alt_name}.example"],
        now - 60,
        now + 7 * 86_400,
    )
    evil_entry = MTCLogEntry.tbs_cert_entry(
        evil_tpl.encode_tbs_log_entry_contents(alt_hash_fn)
    ).encode()
    l_k_alt = hash_leaf(evil_entry, hash_fn=alt_hash_fn)
    assert len(l_k_alt) == 32

    # Splice the opaque 32-byte alternate-hash digest into the SHA-256 interior tree.
    log1.tree.append_prehashed_leaf(l_k_alt, raw_entry=evil_entry)
    new_size = log1.size
    cp_new = ca.sign_checkpoint(now + k)
    cproof = log1.tree.consistency_proof(new_size, 0, prev_size)

    ok_cp, msg_cp, _ = sha256_witness.push_checkpoint(
        ca_id, 1, new_size, cp_new.root_hash, cproof, cp_new.ca_signature, now + k, now + k
    )
    assert ok_cp, msg_cp

    # Consistency-only SHA-256 witness verifies [k, k+1) using interior nodes only.
    st_cproof = log1.tree.consistency_proof(new_size, k, k + 1)
    ok_st, msg_st, w_sig = sha256_witness.cosign_subtree(
        ca_id, 1, k, k + 1, l_k_alt, st_cproof
    )
    assert ok_st and w_sig is not None, msg_st
    ca_sig = ca.cosigner.sign_subtree(log1.log_id, k, k + 1, l_k_alt, timestamp=0)

    # Standalone cert uses [k, k+1) with EMPTY inclusion_proof (0 interior hashes).
    proof = MTCProof.build(start=k, end=k + 1, inclusion_proof=[], signatures=[ca_sig, w_sig])
    assert len(proof.inclusion_proof) == 0
    cert_der = evil_tpl.encode_x509_certificate((1 << 48) | k, proof.encode())

    # Negative 1a: Alternate-hash RP accepts the SHA-256 witness cosignature.
    alt_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_key.id_bytes: (w_key.cosigner_id, w_key.public_key)},
        quorum_threshold=1,
        hash_fn=alt_hash_fn,
    )
    res_alt = alt_rp.verify_certificate(cert_der, now=now + k + 1)
    assert res_alt.ok and res_alt.dns_names == [f"cross-hash-{alt_name}.example"]

    # Negative 1b: SHA-256 RP rejects because its leaf hash differs from l_k_alt.
    sha256_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_key.id_bytes: (w_key.cosigner_id, w_key.public_key)},
        quorum_threshold=1,
        hash_fn=sha256_hash,
    )
    res_sha256 = sha256_rp.verify_certificate(cert_der, now=now + k + 1)
    assert not res_sha256.ok

    # Positive A (Primary WGLC Issue #2 proposal): Explicit uint16 tree_construction field
    # (+ companion canonical binary TrustAnchorID<1..32>) cryptographically separates SHA-256
    # from SHA3-256 / BLAKE2s-256 under identical caID, cosigner_id, key, and "subtree/v1\n\0"
    # label, with 0 bytes added to MTCProof on the TLS wire.
    alt_tc_id = (
        TREE_CONSTRUCTION_SHA3_256_V1
        if alt_name == "sha3-256"
        else TREE_CONSTRUCTION_BLAKE2S_256_V1
    )
    v2_sha256_msg = _signed_subtree_message_v2(
        TREE_CONSTRUCTION_SHA256_V1, w_key.cosigner_id, 0, log1.log_id, k, k + 1, l_k_alt, binary_tai=True
    )
    v2_alt_msg = _signed_subtree_message_v2(
        alt_tc_id, w_key.cosigner_id, 0, log1.log_id, k, k + 1, l_k_alt, binary_tai=True
    )
    v2_w_sig_bytes = w_key.keypair.sign(v2_sha256_msg)
    v2_sha256_accepts = ed25519_verify(w_key.public_key, v2_sha256_msg, v2_w_sig_bytes)
    v2_alt_rejects = not ed25519_verify(w_key.public_key, v2_alt_msg, v2_w_sig_bytes)
    assert v2_sha256_accepts is True
    assert v2_alt_rejects is True

    # Confirm 0 bytes TLS wire overhead: MTCProof encodes identical length with v2 cosignatures.
    from mtc09 import Cosignature
    v2_proof = MTCProof.build(
        start=k,
        end=k + 1,
        inclusion_proof=[],
        signatures=[ca_sig, Cosignature(w_key.id_bytes, v2_w_sig_bytes)],
    )
    assert len(v2_proof.encode()) == len(proof.encode())

    # Positive B: Distinct 12-byte signed label also separates transcripts (comparison baseline).
    assert len(alt_label) == 12 and alt_label[0] != 0x30
    alt_msg = _signed_subtree_message(
        alt_label, w_key.cosigner_id, 0, log1.log_id, k, k + 1, l_k_alt
    )
    distinct_label_rejects = not ed25519_verify(w_key.public_key, alt_msg, w_sig.signature)
    assert distinct_label_rejects is True

    # Honest SHA-256 CosignedSubtree verification still succeeds under "subtree/v1\n\0".
    sha256_msg = CosignedSubtree(
        w_key.cosigner_id, 0, log1.log_id, k, k + 1, l_k_alt
    ).encode()
    assert ed25519_verify(w_key.public_key, sha256_msg, w_sig.signature) is True

    return {
        "index": k,
        "inclusion_proof_hashes": len(proof.inclusion_proof),
        "sha256_witness_cosigned": ok_st,
        "alt_rp_accepts": res_alt.ok,
        "sha256_rp_rejects": not res_sha256.ok,
        "uint16_tree_construction_blocks_reuse": v2_sha256_accepts and v2_alt_rejects,
        "mtcproof_wire_overhead_bytes": len(v2_proof.encode()) - len(proof.encode()),
        "distinct_label_blocks": distinct_label_rejects,
    }


def prove_cross_hash_witness_confusion() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.201")
    w_id = TrustAnchorID.parse("32473.202")
    ca_kp = Ed25519KeyPair.deterministic("issue02-ca")
    w_kp = Ed25519KeyPair.deterministic("issue02-w")

    ca = LocalCA(ca_id, ca_kp, hash_fn=sha256_hash)
    w_key = CosignerKey(w_id, w_kp, role="witness")
    sha256_witness = LocalPushWitness(
        w_key, {ca_id.to_bytes(): ca_kp.public_key}, hash_fn=sha256_hash
    )

    for i in range(4):
        tpl = LeafCertTemplate(
            ca_id.to_bytes(),
            Ed25519KeyPair.deterministic(f"issue02-init-{i}").public_key,
            [f"normal-{i}.example"],
            now - 60,
            now + 7 * 86_400,
        )
        ca.append_leaf_cert(tpl)
    cp4 = ca.sign_checkpoint(now)
    ok_init, msg_init, _ = sha256_witness.push_checkpoint(
        ca_id, 1, 4, cp4.root_hash, [], cp4.ca_signature, now, now
    )
    assert ok_init, msg_init

    blake2s_res = _run_cross_hash_attack(
        ca,
        sha256_witness,
        ca_id,
        ca_kp,
        w_key,
        alt_name="blake2s256",
        alt_hash_fn=blake2s_256_hash,
        alt_label=b"sub-b2s/v1\n\x00",
        now=now,
    )
    sha3_res = _run_cross_hash_attack(
        ca,
        sha256_witness,
        ca_id,
        ca_kp,
        w_key,
        alt_name="sha3-256",
        alt_hash_fn=sha3_256_hash,
        alt_label=b"sub-sh3/v1\n\x00",
        now=now,
    )

    # Contrast: a 2-leaf subtree [4, 6) forces a non-empty inclusion proof (1 interior
    # node), which fails on the alternate-hash RP because H_sha256(0x01||L||R) != H_alt(0x01||L||R).
    log1 = ca.get_log(1)
    sub_4_6 = log1.tree.subtree_hash(4, 6)
    st_cproof_4_6 = log1.tree.consistency_proof(6, 4, 6)
    ok_4_6, _, w_sig_4_6 = sha256_witness.cosign_subtree(
        ca_id, 1, 4, 6, sub_4_6, st_cproof_4_6
    )
    assert ok_4_6 and w_sig_4_6 is not None
    ca_sig_4_6 = ca.cosigner.sign_subtree(log1.log_id, 4, 6, sub_4_6, timestamp=0)
    inc_4_in_4_6 = log1.tree.inclusion_proof(4, 6, 4)
    assert len(inc_4_in_4_6) == 1

    evil_tpl_4 = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("evil-blake2s256").public_key,
        ["cross-hash-blake2s256.example"],
        now - 60,
        now + 7 * 86_400,
    )
    proof_4_6 = MTCProof.build(
        start=4, end=6, inclusion_proof=inc_4_in_4_6, signatures=[ca_sig_4_6, w_sig_4_6]
    )
    cert_4_6 = evil_tpl_4.encode_x509_certificate((1 << 48) | 4, proof_4_6.encode())
    blake2s_rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_key.id_bytes: (w_key.cosigner_id, w_key.public_key)},
        quorum_threshold=1,
        hash_fn=blake2s_256_hash,
    )
    non_empty_proof_rejected = not blake2s_rp.verify_certificate(cert_4_6, now=now + 5).ok
    assert non_empty_proof_rejected is True

    return {
        "blake2s256": blake2s_res,
        "sha3_256": sha3_res,
        "non_empty_2leaf_subtree_4_6_rejected_by_alt_rp": non_empty_proof_rejected,
    }


# ---------------------------------------------------------------------------
# Negative 2 & Positive 2: 24-bit Merkle-Damgard chosen-prefix collision
# ---------------------------------------------------------------------------

MD24_IV = b"\x6a\x09\xe6"  # 24-bit chaining state
MD24_BLOCK_SIZE = 16


def md24_compress(state: bytes, block16: bytes) -> bytes:
    assert len(state) == 3 and len(block16) == MD24_BLOCK_SIZE
    return hashlib.sha256(b"MD24|" + state + block16).digest()[:3]


def md24_hash(msg: bytes) -> bytes:
    """Toy 24-bit Merkle-Damgard hash with 16-byte blocks and length padding."""
    padded = msg + b"\x80"
    while (len(padded) + 8) % MD24_BLOCK_SIZE != 0:
        padded += b"\x00"
    padded += struct.pack(">Q", len(msg))
    state = MD24_IV
    for i in range(0, len(padded), MD24_BLOCK_SIZE):
        state = md24_compress(state, padded[i : i + MD24_BLOCK_SIZE])
    return state


def find_md24_chosen_prefix_collision(p1: bytes, p2: bytes) -> tuple[bytes, bytes, int]:
    """Find 16-byte blocks s1, s2 such that MD24(p1 || s1) == MD24(p2 || s2)."""
    assert len(p1) % MD24_BLOCK_SIZE == 0 and len(p2) % MD24_BLOCK_SIZE == 0
    st1 = MD24_IV
    for i in range(0, len(p1), MD24_BLOCK_SIZE):
        st1 = md24_compress(st1, p1[i : i + MD24_BLOCK_SIZE])
    st2 = MD24_IV
    for i in range(0, len(p2), MD24_BLOCK_SIZE):
        st2 = md24_compress(st2, p2[i : i + MD24_BLOCK_SIZE])

    seen1: dict[bytes, bytes] = {}
    evals = 0
    for c in range(1 << 16):
        s1 = f"A{c:015d}".encode("ascii")
        out1 = md24_compress(st1, s1)
        seen1[out1] = s1
        evals += 1
        s2 = f"B{c:015d}".encode("ascii")
        out2 = md24_compress(st2, s2)
        evals += 1
        if out2 in seen1:
            return seen1[out2], s2, evals
    raise RuntimeError("no 24-bit collision found")


def _build_aligned_tbs_template(
    ca_id: TrustAnchorID,
    pubkey: bytes,
    dns_name: str,
    now: int,
    payload16: bytes,
    trailing_ext: bytes | None = None,
) -> LeafCertTemplate:
    """Build a LeafCertTemplate whose 0x00 || MTCLogEntry prefix before payload16 is 16B-aligned.

    Note: md24_hash includes standard Merkle-Damgard length strengthening, so colliding
    benign/victim fixtures must share equal total entry byte lengths (unequal lengths
    require an explicit length-equalizing block before colliding).
    """
    assert len(payload16) == MD24_BLOCK_SIZE
    dummy_ext = der_seq(der_oid((1, 3, 6, 1, 4, 1, 32473, 99)), der_octet_string(payload16))
    extra_exts = [dummy_ext] if trailing_ext is None else [dummy_ext, trailing_ext]
    trailing_len = 0 if trailing_ext is None else len(trailing_ext)

    # Adjust common_name length so (1 + len(MTCLogEntry_prefix_before_payload16)) % 16 == 0.
    base_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        pubkey,
        [dns_name],
        now,
        now + 7 * 86_400,
        common_name="pad00",
        extra_extensions=extra_exts,
    )
    base_entry = MTCLogEntry.tbs_cert_entry(
        base_tpl.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    prefix_len = (1 + len(base_entry)) - MD24_BLOCK_SIZE - trailing_len
    pad_needed = (-prefix_len) % MD24_BLOCK_SIZE
    # Keep common_name length safely inside 1-byte DER PrintableString/UTF8String (< 127).
    cn = "p" * (5 + pad_needed)
    tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        pubkey,
        [dns_name],
        now,
        now + 7 * 86_400,
        common_name=cn,
        extra_extensions=extra_exts,
    )
    entry = MTCLogEntry.tbs_cert_entry(tpl.encode_tbs_log_entry_contents(md24_hash)).encode()
    tail_slice = entry[len(entry) - MD24_BLOCK_SIZE - trailing_len : len(entry) - trailing_len]
    assert tail_slice == payload16
    if trailing_ext is not None:
        assert entry.endswith(trailing_ext)
    assert ((1 + len(entry)) - MD24_BLOCK_SIZE - trailing_len) % MD24_BLOCK_SIZE == 0
    return tpl


def prove_offline_chosen_prefix_collision() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.203")
    w_id = TrustAnchorID.parse("32473.204")
    ca_kp = Ed25519KeyPair.deterministic("issue02-cpc-ca")
    w_kp = Ed25519KeyPair.deterministic("issue02-cpc-w")
    kp_benign = Ed25519KeyPair.deterministic("issue02-benign-subj")
    kp_victim = Ed25519KeyPair.deterministic("issue02-victim-subj")
    placeholder = b"0" * MD24_BLOCK_SIZE

    tpl_benign_pre = _build_aligned_tbs_template(
        ca_id, kp_benign.public_key, "benign.attacker.example", now, placeholder
    )
    tpl_victim_pre = _build_aligned_tbs_template(
        ca_id, kp_victim.public_key, "bank-victim.example", now, placeholder
    )

    entry_benign_pre = MTCLogEntry.tbs_cert_entry(
        tpl_benign_pre.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    entry_victim_pre = MTCLogEntry.tbs_cert_entry(
        tpl_victim_pre.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    assert len(entry_benign_pre) == len(entry_victim_pre)

    # Exact prefix bytes entering md24_hash(0x00 || MTCLogEntry) before the final 16-byte block:
    p_benign = b"\x00" + entry_benign_pre[:-MD24_BLOCK_SIZE]
    p_victim = b"\x00" + entry_victim_pre[:-MD24_BLOCK_SIZE]
    assert len(p_benign) % MD24_BLOCK_SIZE == 0
    assert len(p_victim) % MD24_BLOCK_SIZE == 0

    # Subscriber searches 100% offline because TBSCertificateLogEntry has zero CA random serialNumber.
    s1, s2, evals = find_md24_chosen_prefix_collision(p_benign, p_victim)

    tpl_benign = _build_aligned_tbs_template(
        ca_id, kp_benign.public_key, "benign.attacker.example", now, s1
    )
    tpl_victim = _build_aligned_tbs_template(
        ca_id, kp_victim.public_key, "bank-victim.example", now, s2
    )
    entry_benign = MTCLogEntry.tbs_cert_entry(
        tpl_benign.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    entry_victim = MTCLogEntry.tbs_cert_entry(
        tpl_victim.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    assert len(entry_benign) == len(entry_victim) == 207

    leaf_hash_benign = hash_leaf(entry_benign, hash_fn=md24_hash)
    leaf_hash_victim = hash_leaf(entry_victim, hash_fn=md24_hash)
    offline_collision_succeeds = leaf_hash_benign == leaf_hash_victim
    assert offline_collision_succeeds is True

    # End-to-end verification on swapped victim X.509 certificate via LocalRelyingParty:
    ca_md24 = LocalCA(ca_id, ca_kp, hash_fn=md24_hash)
    w_key = CosignerKey(w_id, w_kp, role="witness")
    witness_md24 = LocalPushWitness(
        w_key, {ca_id.to_bytes(): ca_kp.public_key}, hash_fn=md24_hash
    )
    seed_tpl = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("issue02-cpc-seed").public_key,
        ["seed.example"],
        now,
        now + 7 * 86_400,
    )
    ca_md24.append_leaf_cert(seed_tpl)
    _, idx_benign, _ = ca_md24.append_leaf_cert(tpl_benign)
    log_md24 = ca_md24.get_log(1)
    cp_md24 = ca_md24.sign_checkpoint(now)
    ok_cp, msg_cp, _ = witness_md24.push_checkpoint(
        ca_id, 1, log_md24.size, cp_md24.root_hash, [], cp_md24.ca_signature, now, now
    )
    assert ok_cp, msg_cp
    subtree_hash = log_md24.tree.subtree_hash(0, 2)
    ok_st, msg_st, w_sig = witness_md24.cosign_subtree(ca_id, 1, 0, 2, subtree_hash, [])
    assert ok_st and w_sig is not None, msg_st
    ca_sig = ca_md24.cosigner.sign_subtree(log_md24.log_id, 0, 2, subtree_hash, timestamp=0)
    cert_benign_der = ca_md24.build_certificate(
        tpl_benign, 1, idx_benign, 0, 2, cosignatures=[ca_sig, w_sig]
    )
    # Swap in tpl_victim using the exact serial and MTCProof issued for tpl_benign.
    benign_proof_bytes = parse_x509_certificate(cert_benign_der).signature_value
    cert_victim_swapped = tpl_victim.encode_x509_certificate(
        (1 << 48) | idx_benign, benign_proof_bytes
    )
    rp_md24 = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {w_key.id_bytes: (w_id, w_key.public_key)},
        quorum_threshold=1,
        hash_fn=md24_hash,
    )
    res_victim_swapped = rp_md24.verify_certificate(cert_victim_swapped, now=now + 1)
    assert res_victim_swapped.ok and res_victim_swapped.dns_names == ["bank-victim.example"]

    # Negative 2b: Trailing CA nonce AFTER tbs_cert_entry_data fails to break MD collisions
    # because the internal chaining state already collided prior to the suffix.
    ca_nonce = hashlib.sha256(b"ca-csprng-nonce-16b").digest()[:16]
    trailing_nonce_still_collides = (
        md24_hash(b"\x00" + entry_benign + ca_nonce)
        == md24_hash(b"\x00" + entry_victim + ca_nonce)
    )
    assert trailing_nonce_still_collides is True

    # Negative 2c: A fixed-size trailing X.509 extension preserves the same equal-length
    # collision because outer DER lengths are fixed before the colliding block.
    def _trailing_nonce_ext(nonce16: bytes) -> bytes:
        return der_seq(der_oid((1, 3, 6, 1, 4, 1, 32473, 100)), der_octet_string(nonce16))

    tr_placeholder_ext = _trailing_nonce_ext(placeholder)
    tpl_b_tr_pre = _build_aligned_tbs_template(
        ca_id, kp_benign.public_key, "benign.attacker.example", now, placeholder, tr_placeholder_ext
    )
    tpl_v_tr_pre = _build_aligned_tbs_template(
        ca_id, kp_victim.public_key, "bank-victim.example", now, placeholder, tr_placeholder_ext
    )
    eb_tr_pre = MTCLogEntry.tbs_cert_entry(
        tpl_b_tr_pre.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    ev_tr_pre = MTCLogEntry.tbs_cert_entry(
        tpl_v_tr_pre.encode_tbs_log_entry_contents(md24_hash)
    ).encode()
    assert len(eb_tr_pre) == len(ev_tr_pre)
    p_b_tr = b"\x00" + eb_tr_pre[: -MD24_BLOCK_SIZE - len(tr_placeholder_ext)]
    p_v_tr = b"\x00" + ev_tr_pre[: -MD24_BLOCK_SIZE - len(tr_placeholder_ext)]
    s1_tr, s2_tr, _ = find_md24_chosen_prefix_collision(p_b_tr, p_v_tr)

    tr_real_ext = _trailing_nonce_ext(ca_nonce)
    tpl_b_tr = _build_aligned_tbs_template(
        ca_id, kp_benign.public_key, "benign.attacker.example", now, s1_tr, tr_real_ext
    )
    tpl_v_tr = _build_aligned_tbs_template(
        ca_id, kp_victim.public_key, "bank-victim.example", now, s2_tr, tr_real_ext
    )
    trailing_x509_ext_still_collides = (
        hash_leaf(
            MTCLogEntry.tbs_cert_entry(tpl_b_tr.encode_tbs_log_entry_contents(md24_hash)).encode(),
            hash_fn=md24_hash,
        )
        == hash_leaf(
            MTCLogEntry.tbs_cert_entry(tpl_v_tr.encode_tbs_log_entry_contents(md24_hash)).encode(),
            hash_fn=md24_hash,
        )
    )
    assert trailing_x509_ext_still_collides is True

    # Positive 2: Leading CA nonce placed in MTCLogEntryExtension BEFORE tbs_cert_entry_data.
    # In draft-09 Section 5.2.1, MTCLogEntry = extensions || entry_type || tbs_cert_entry_data,
    # so the extension sits directly after 0x00 and randomizes the Merkle-Damgard chaining state.
    nonce_ext = MTCLogEntryExtension(extension_type=0xFF01, extension_data=ca_nonce)
    entry_benign_ext = MTCLogEntry.tbs_cert_entry(
        tpl_benign.encode_tbs_log_entry_contents(md24_hash),
        extensions=[nonce_ext],
    ).encode()
    entry_victim_ext = MTCLogEntry.tbs_cert_entry(
        tpl_victim.encode_tbs_log_entry_contents(md24_hash),
        extensions=[nonce_ext],
    ).encode()
    lh_benign_ext = hash_leaf(entry_benign_ext, hash_fn=md24_hash)
    lh_victim_ext = hash_leaf(entry_victim_ext, hash_fn=md24_hash)
    leading_ext_breaks_collision = lh_benign_ext != lh_victim_ext
    assert leading_ext_breaks_collision is True

    # Verify RFC 9162 / Section 7.2 single-pass equivalence and end-to-end RP rejection:
    _, idx_ext, _ = ca_md24.append_leaf_cert(tpl_benign, extensions=[nonce_ext])
    cp_md24_ext = ca_md24.sign_checkpoint(now + 1)
    cproof_ext = log_md24.tree.consistency_proof(log_md24.size, 0, 2)
    ok_cp2, _, _ = witness_md24.push_checkpoint(
        ca_id, 1, log_md24.size, cp_md24_ext.root_hash, cproof_ext, cp_md24_ext.ca_signature, now + 1, now + 1
    )
    assert ok_cp2
    sub_ext = log_md24.tree.subtree_hash(2, 3)
    st_cp_ext = log_md24.tree.consistency_proof(log_md24.size, 2, 3)
    ok_st2, _, w_sig_ext = witness_md24.cosign_subtree(ca_id, 1, 2, 3, sub_ext, st_cp_ext)
    assert ok_st2 and w_sig_ext is not None
    ca_sig_ext = ca_md24.cosigner.sign_subtree(log_md24.log_id, 2, 3, sub_ext, timestamp=0)

    cert_benign_ext = ca_md24.build_certificate(
        tpl_benign, 1, idx_ext, 2, 3, cosignatures=[ca_sig_ext, w_sig_ext], extensions=[nonce_ext]
    )
    assert rp_md24.verify_certificate(cert_benign_ext, now=now + 2).ok is True

    proof_ext_bytes = parse_x509_certificate(cert_benign_ext).signature_value
    cert_victim_ext_swapped = tpl_victim.encode_x509_certificate(
        (1 << 48) | idx_ext, proof_ext_bytes
    )
    rp_rejects_swapped_with_leading_ext = (
        not rp_md24.verify_certificate(cert_victim_ext_swapped, now=now + 2).ok
    )
    assert rp_rejects_swapped_with_leading_ext is True

    parsed_ext = parse_x509_certificate(cert_benign_ext)
    proof_ext = MTCProof.decode(proof_ext_bytes, hash_size=3)
    single_pass_hash = compute_entry_hash_single_pass(
        parsed_ext, proof_ext.extensions_raw, hash_fn=md24_hash
    )
    assert single_pass_hash == lh_benign_ext

    return {
        "offline_collision_evals": evals,
        "offline_cpc_succeeds_without_ca_serial": offline_collision_succeeds,
        "rp_accepts_swapped_victim_cert": res_victim_swapped.ok,
        "trailing_ca_nonce_still_collides": trailing_nonce_still_collides,
        "trailing_x509_ext_still_collides": trailing_x509_ext_still_collides,
        "leading_mtc_extension_nonce_breaks_collision": leading_ext_breaks_collision,
        "rp_rejects_swapped_with_leading_ext": rp_rejects_swapped_with_leading_ext,
        "single_pass_verifier_matches_leading_ext": single_pass_hash == lh_benign_ext,
    }


def prove_binary_tai_and_oid_component_limits() -> dict:
    """Companion cleanup in Issue #2: binary TrustAnchorID<1..32> removes ASCII OID-component limits.

    Even when TrustAnchorID is tightened to <=32 binary bytes (matching Sec 7.1 and
    draft-ietf-tls-trust-anchor-ids-08 Sec 4), a single DER RELATIVE-OID component in 32 bytes
    can encode a 224-bit integer. Under draft-09 Sec 5.3.1, implementations MAY cap OID component
    sizes (e.g., uint64) and MUST fail verification when exceeded, causing interop splits.
    Using canonical binary TrustAnchorID<1..32> directly in CosignedSubtree eliminates both
    OID-to-ASCII conversion and implementation-defined component bounds at 0 bytes TLS overhead.
    """
    big_arc = (1 << 223) + 32473
    tai_big_arc = TrustAnchorID((big_arc,))
    raw_tai = tai_big_arc.to_bytes()
    assert len(raw_tai) == 32  # Valid 32-byte TrustAnchorID<1..32>

    ca_id = TrustAnchorID.parse("32473.201")
    log_id = ca_id.log_id(1)
    st_hash = sha256_hash(b"binary-tai-test-leaf")
    w_kp = Ed25519KeyPair.deterministic("issue02-binary-tai-w")

    # Under draft-09 Sec 5.3.1 ASCII formatting: a uint64-capped verifier rejects this valid 32B TAI,
    # whereas an arbitrary-precision verifier accepts it (interop split).
    def format_ascii_with_cap(tai: TrustAnchorID, max_arc: int | None) -> str:
        if max_arc is not None and any(a > max_arc for a in tai.arcs):
            raise ValueError("OID component exceeds implementation limit (Sec 5.3.1)")
        return tai.to_origin()

    unbounded_origin = format_ascii_with_cap(tai_big_arc, max_arc=None)
    assert len(unbounded_origin.encode("ascii")) <= 255  # Fits in 255B ASCII, yet still splits on uint64!

    uint64_verifier_rejected = False
    try:
        format_ascii_with_cap(tai_big_arc, max_arc=(1 << 64) - 1)
    except ValueError:
        uint64_verifier_rejected = True
    assert uint64_verifier_rejected is True

    # Under companion binary TrustAnchorID<1..32> in CosignedSubtree: no base-128 decimal decoding,
    # no uint64/bigint component-size split, identical verification everywhere.
    v2_bin_msg = _signed_subtree_message_v2(
        TREE_CONSTRUCTION_SHA256_V1, tai_big_arc, 0, log_id, 0, 1, st_hash, binary_tai=True
    )
    v2_bin_sig = w_kp.sign(v2_bin_msg)
    binary_tai_verifies = ed25519_verify(w_kp.public_key, v2_bin_msg, v2_bin_sig)
    assert binary_tai_verifies is True

    return {
        "valid_32b_tai_single_arc_bits": big_arc.bit_length(),
        "raw_tai_bytes": len(raw_tai),
        "ascii_origin_bytes": len(unbounded_origin.encode("ascii")),
        "sec531_uint64_verifier_rejected_valid_32b_tai": uint64_verifier_rejected,
        "binary_tai_cosigned_subtree_verifies_without_ascii": binary_tai_verifies,
    }


def run() -> dict:
    res_cross = prove_cross_hash_witness_confusion()
    res_binary_tai = prove_binary_tai_and_oid_component_limits()
    res_cpc = prove_offline_chosen_prefix_collision()
    return {
        "cross_hash_witness_confusion": res_cross,
        "binary_tai_and_oid_component_limits": res_binary_tai,
        "offline_chosen_prefix_collision": res_cpc,
    }


def main() -> int:
    res = run()
    print("[PASS] WGLC Issue #2: Hash agility, [k, k+1) witness confusion, and offline CPC")
    for section, vals in res.items():
        print(f"  [{section}]")
        for k, v in vals.items():
            print(f"    {k}: {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
