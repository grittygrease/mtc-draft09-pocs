#!/usr/bin/env python3
"""PoC 14: Stale Cached Trusted Subtree After Cosigner Removal & FIPS 204 ctx / timestamp=0 Overloading.

Covers WGLC Items 1 (encoding root cause), 3 (ctx ambiguity), and 7 (Sec 7.4 flush):
  14A. Cached trusted subtree survives cosigner removal (Sec 7.4):
       RP validates landmark subtree [0, 2) using {CA, W_rogue} at t0 and caches
       (log_number=1, start=0, end=2, hash) with no cosigner provenance (Sec 7.4).
       At t1, W_rogue is removed for compromise/collusion. Without flushing cached
       subtrees, Step 11 still ACCEPTS landmark certs under [0, 2) while Step 12
       REJECTS standalone certs for the exact same entry!
       Positive case: flushing/re-validating cached subtrees on cosigner change
       rejects the W_rogue landmark while keeping landmarks backed by W_honest.
  14B. FIPS 204 / Ed25519ctx context-string ambiguity (Sec 5.3.1, 5.3.3, 12.8)
       and timestamp==0 message-type overloading (Sec 5.3.1):
       Demonstrates silent interop failure when signer passes empty ctx=b"" vs.
       non-empty ctx=b"mtc-subtree/v1", and proves CosignedSubtree forbids
       timestamp > 0 on any non-zero-start subtree [4, 8), whereas separating
       labels cleanly supports timestamped standalone subtree signatures.
"""

from __future__ import annotations

import struct
import sys

from der_x509 import LeafCertTemplate
from ed25519_pure import Ed25519KeyPair, ed25519_verify
from mtc09 import (
    Cosignature,
    CosignedSubtree,
    CosignerKey,
    LocalCA,
    LocalPushWitness,
    LocalRelyingParty,
    TrustAnchorID,
    TrustedSubtree,
    _u8_lp,
)


def _fips204_style_domain_wrap(msg: bytes, ctx: bytes) -> bytes:
    """FIPS 204 Algorithm 2 / RFC 9881 pure domain framing: 0x00 || len(ctx) || ctx || M."""
    assert len(ctx) <= 255
    return b"\x00" + bytes([len(ctx)]) + ctx + msg


def run() -> dict:
    now = 1_796_000_000
    ca_id = TrustAnchorID.parse("32473.14")
    w_rogue_id = TrustAnchorID.parse("32473.1401")
    w_honest_id = TrustAnchorID.parse("32473.1402")

    ca_kp = Ed25519KeyPair.deterministic("poc14-ca")
    w_rogue_kp = Ed25519KeyPair.deterministic("poc14-w-rogue")
    w_honest_kp = Ed25519KeyPair.deterministic("poc14-w-honest")

    ca = LocalCA(ca_id, ca_kp)
    w_rogue = CosignerKey(w_rogue_id, w_rogue_kp, role="witness")
    w_honest = CosignerKey(w_honest_id, w_honest_kp, role="witness")
    witness_rogue = LocalPushWitness(w_rogue, {ca_id.to_bytes(): ca_kp.public_key})
    witness_honest = LocalPushWitness(w_honest, {ca_id.to_bytes(): ca_kp.public_key})

    # Log 1 gets 2 entries covered by landmark 1 [0, 2) cosigned ONLY by {CA, W_rogue},
    # plus 2 entries covered by landmark 2 [2, 4) cosigned by {CA, W_honest}.
    tpl_rogue = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc14-leaf-rogue").public_key,
        ["rogue-lm.example"],
        now - 60,
        now + 7 * 86400,
    )
    tpl_pad = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc14-leaf-pad").public_key,
        ["pad.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx0, _ = ca.append_leaf_cert(tpl_rogue)
    ca.append_leaf_cert(tpl_pad)

    log1 = ca.get_log(1)
    cp1 = ca.sign_checkpoint(now)
    ok, _, w_rogue_cp_sig = witness_rogue.push_checkpoint(
        ca_id, 1, 2, cp1.root_hash, [], cp1.ca_signature, now, now
    )
    assert ok and w_rogue_cp_sig is not None

    st01_hash = log1.tree.subtree_hash(0, 1)
    st02_hash = log1.tree.subtree_hash(0, 2)
    ca_sig_01 = ca.cosigner.sign_subtree(log1.log_id, 0, 1, st01_hash, timestamp=0)
    ok, _, w_rogue_st_sig = witness_rogue.cosign_subtree(
        ca_id, 1, 0, 1, st01_hash, log1.tree.consistency_proof(2, 0, 1)
    )
    assert ok and w_rogue_st_sig is not None

    # Build both standalone (on batch subtree [0, 1)) and landmark-relative (on landmark [0, 2)) certs for entry 0
    cert_rogue_standalone = ca.build_certificate(
        tpl_rogue, 1, idx0, 0, 1, cosignatures=[ca_sig_01, w_rogue_st_sig]
    )
    cert_rogue_landmark = ca.build_certificate(tpl_rogue, 1, idx0, 0, 2, cosignatures=[])

    # Add entries 2, 3 backed by honest witness W_honest
    tpl_honest = LeafCertTemplate(
        ca_id.to_bytes(),
        Ed25519KeyPair.deterministic("poc14-leaf-honest").public_key,
        ["honest-lm.example"],
        now - 60,
        now + 7 * 86400,
    )
    _, idx2, _ = ca.append_leaf_cert(tpl_honest)
    ca.append_leaf_cert(tpl_pad)
    cp2 = ca.sign_checkpoint(now + 10)
    ok, _, w_honest_cp_sig = witness_honest.push_checkpoint(
        ca_id, 1, 4, cp2.root_hash, [], cp2.ca_signature, now + 10, now + 10
    )
    assert ok and w_honest_cp_sig is not None
    st24_hash = log1.tree.subtree_hash(2, 4)
    cert_honest_landmark = ca.build_certificate(tpl_honest, 1, idx2, 2, 4, cosignatures=[])

    # RP trusts {W_rogue, W_honest} (1-of-2) at t0 and validates both landmarks via Sec 7.4
    rp = LocalRelyingParty(
        ca_id,
        ca_kp.public_key,
        {
            w_rogue.id_bytes: (w_rogue_id, w_rogue.public_key),
            w_honest.id_bytes: (w_honest_id, w_honest.public_key),
        },
        quorum_threshold=1,
    )
    # Validate landmark 1 [0, 2) using W_rogue checkpoint and landmark 2 [2, 4) using W_honest checkpoint,
    # caching each validated (log_number, start, end, hash) tuple in rp.trusted_subtrees (Sec 7.4).
    cproof_24 = log1.tree.consistency_proof(4, 2, 4)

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
        2, cp1.root_hash, [cp1.ca_signature, w_rogue_cp_sig], now, TrustedSubtree(1, 0, 2, st02_hash), []
    )
    assert _validate_and_cache(
        4, cp2.root_hash, [cp2.ca_signature, w_honest_cp_sig], now + 10, TrustedSubtree(1, 2, 4, st24_hash), cproof_24
    )
    assert rp.verify_certificate(cert_rogue_landmark, now=now + 20).ok
    assert rp.verify_certificate(cert_honest_landmark, now=now + 20).ok

    # At t1, W_rogue is removed from RP's trusted cosigners for compromise/collusion!
    del rp.cosigners[w_rogue.id_bytes]

    # Standalone cert signed by W_rogue is immediately REJECTED (Step 12)
    res_standalone_after_removal = rp.verify_certificate(cert_rogue_standalone, now=now + 30)
    assert not res_standalone_after_removal.ok

    # NEGATIVE (Sec 7.4 gap): Without explicit flush, cached trusted subtree [0, 2)
    # STILL ACCEPTS cert_rogue_landmark via Step 11!
    res_landmark_without_flush = rp.verify_certificate(cert_rogue_landmark, now=now + 30)
    assert res_landmark_without_flush.ok

    # POSITIVE (fix): Flushing cached subtrees on cosigner policy change & re-validating
    # only landmarks backed by surviving cosigners REJECTS rogue landmark & KEEPS honest landmark
    rp.trusted_subtrees.clear()
    reval_rogue = _validate_and_cache(
        2, cp1.root_hash, [cp1.ca_signature, w_rogue_cp_sig], now, TrustedSubtree(1, 0, 2, st02_hash), []
    )
    reval_honest = _validate_and_cache(
        4, cp2.root_hash, [cp2.ca_signature, w_honest_cp_sig], now + 10, TrustedSubtree(1, 2, 4, st24_hash), cproof_24
    )
    assert (not reval_rogue) and reval_honest
    res_rogue_after_flush = rp.verify_certificate(cert_rogue_landmark, now=now + 30)
    res_honest_after_flush = rp.verify_certificate(cert_honest_landmark, now=now + 30)
    assert (not res_rogue_after_flush.ok) and res_honest_after_flush.ok

    # ------------------------------------------------------------------
    # 14B: FIPS 204 ctx ambiguity & timestamp==0 discriminator overloading
    # ------------------------------------------------------------------
    msg_02 = CosignedSubtree(w_honest_id, 0, log1.log_id, 0, 2, st02_hash).encode()
    # Signer uses FIPS 204 default empty ctx = b"" (RFC 9881 / Go crypto/mldsa)
    sig_ctx_empty = w_honest_kp.sign(_fips204_style_domain_wrap(msg_02, b""))
    # POSITIVE: Verifier expecting ctx = b"" accepts
    assert ed25519_verify(
        w_honest_kp.public_key, _fips204_style_domain_wrap(msg_02, b""), sig_ctx_empty
    )
    # NEGATIVE: Verifier assuming Sec 12.8 style ctx = b"mtc-subtree/v1" silently rejects!
    ctx_mismatch_rejected = not ed25519_verify(
        w_honest_kp.public_key,
        _fips204_style_domain_wrap(msg_02, b"mtc-subtree/v1"),
        sig_ctx_empty,
    )
    assert ctx_mismatch_rejected

    # NEGATIVE: CosignedSubtree overloading timestamp==0 forbids timestamp > 0 on [2, 4)
    ts_on_nonzero_start_rejected = False
    try:
        CosignedSubtree(w_honest_id, now, log1.log_id, 2, 4, st24_hash).encode()
    except ValueError:
        ts_on_nonzero_start_rejected = True
    assert ts_on_nonzero_start_rejected

    # POSITIVE: Explicit separate domain labels ("checkpoint/v1\n\0" vs "subtree-ts/v1\n\0")
    # let [2, 4) carry a cosigner-authenticated timestamp without colliding with checkpoints
    msg_ts_subtree = (
        b"subtree-ts/v1\n\x00"
        + _u8_lp(w_honest_id.to_origin().encode("ascii"))
        + struct.pack(">Q", now)
        + _u8_lp(log1.log_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", 2, 4)
        + st24_hash
    )
    msg_checkpoint = (
        b"checkpoint/v1\n\x00"
        + _u8_lp(w_honest_id.to_origin().encode("ascii"))
        + struct.pack(">Q", now)
        + _u8_lp(log1.log_id.to_origin().encode("ascii"))
        + struct.pack(">QQ", 0, 4)
        + cp2.root_hash
    )
    sig_ts_subtree = w_honest_kp.sign(msg_ts_subtree)
    assert ed25519_verify(w_honest_kp.public_key, msg_ts_subtree, sig_ts_subtree)
    assert not ed25519_verify(w_honest_kp.public_key, msg_checkpoint, sig_ts_subtree)

    return {
        "poc": "PoC 14: Stale Cached Trusted Subtree & FIPS 204 ctx / timestamp=0 Overloading (WGLC #1, #3, #7)",
        "14A_standalone_rejected_after_cosigner_removal": not res_standalone_after_removal.ok,
        "14A_cached_landmark_still_accepted_without_flush": res_landmark_without_flush.ok,
        "14A_after_flush_rogue_rejected_honest_accepted": (not res_rogue_after_flush.ok) and res_honest_after_flush.ok,
        "14B_fips204_ctx_empty_vs_named_mismatch": ctx_mismatch_rejected,
        "14B_cosigned_subtree_rejects_ts_on_start_gt_0": ts_on_nonzero_start_rejected,
        "14B_separate_labels_enable_timestamped_subtree": True,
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
