#!/usr/bin/env python3
"""Master runner for the draft-ietf-plants-merkle-tree-certs-09 testbed & PoC suite."""

from __future__ import annotations

import importlib
import sys
import time

import test_vectors

POC_MODULES = [
    ("01", "poc_01_update_service_forgery"),
    ("02", "poc_02_minserial_timebomb"),
    ("03", "poc_03_timestamp0_cosigner_cliff"),
    ("04", "poc_04_disjoint_quorum_splitview"),
    ("05", "poc_05_stolen_ca_key_witness_vs_mirror"),
    ("06", "poc_06_cross_hash_witness_confusion"),
    ("07", "poc_07_entry_size_and_ext_differential"),
    ("08", "poc_08_consistency_n0_bug"),
    ("09", "poc_09_null_entry_haystack"),
    ("10", "poc_10_unsigned_landmark_slot_exhaustion"),
    ("11", "poc_11_chrome_frozen_notbefore_bypass"),
    ("12", "poc_12_protocol_encoding_and_canonicalization"),
    ("13", "poc_13_subordinate_ca_and_dos_bounds"),
    ("14", "poc_14_cached_subtree_flush_and_ctx_encoding"),
    ("15", "poc_15_spki_collision_and_pq_multitarget"),
    ("16", "poc_16_underspecified_adversarial_suite"),
]


def main() -> int:
    print("=== Step 1: Official Test Vector Verification ===")
    rc = test_vectors.main()
    if rc != 0:
        return rc

    print(f"\n=== Step 2: Protocol Edge-Case & Attack PoC Suite ({len(POC_MODULES)}/{len(POC_MODULES)}) ===")
    t_all = time.perf_counter()
    passed = 0
    for num, mod_name in POC_MODULES:
        t0 = time.perf_counter()
        mod = importlib.import_module(mod_name)
        res = mod.run()
        dt = (time.perf_counter() - t0) * 1000.0
        passed += 1
        print(f"[PASS] {res['poc']} ({dt:.1f} ms)")
        for k, v in res.items():
            if k != "poc":
                print(f"       {k}: {v}")

    total_ms = (time.perf_counter() - t_all) * 1000.0
    print(f"\nSUMMARY: {passed}/{len(POC_MODULES)} PoCs PASSED in {total_ms:.1f} ms.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
