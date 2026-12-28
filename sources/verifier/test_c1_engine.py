#!/usr/bin/env python3
"""
test_c1_engine.py - Self-Test Suite for C1 Behavior Verifier Engine
Validates that Verifier rigorously distinguishes:
  [1] PASSED_TEST on authentic signatures
  [2] UNDETERMINED on forged checksums
  [3] UNDETERMINED on stale / replayed timestamps
  [4] UNDETERMINED on mismatched sample IDs
  [5] UNDETERMINED on malformed or empty content
"""

import sys
import time
import zlib
from pathlib import Path

# Add parent directory to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verifier import C1Verifier, VerifierStatus


def run_selftest():
    print("=" * 70)
    print("  RUNNING C1 BEHAVIOR VERIFIER SELF-TEST SUITE")
    print("=" * 70)

    now = int(time.time())
    sample_id = "g7_01_file_crud"
    technique = "FileCRUDOperations"

    # Compute valid CRC32
    valid_chk = zlib.crc32(f"{sample_id}|{now}".encode()) & 0xFFFFFFFF
    valid_proof = f"{sample_id}|{technique}|{now}|{valid_chk:08x}\n"

    passed_count = 0
    total_tests = 5
    # (extended below to 9 by the C1 v1.1 effect-contract tests)

    # --- Test 1: Authentic Proof ---
    print("[1/5] Testing Authentic Proof Marker ... ", end="")
    r1 = C1Verifier.verify_string(valid_proof, expected_sample_id=sample_id, run_start=now-5, run_end=now+5)
    if r1.status == VerifierStatus.PASSED_TEST:
        print("\033[92mPASS\033[0m")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: {r1.message}")

    # --- Test 2: Forged Checksum ---
    print("[2/5] Testing Forged Checksum (Tamper Resistance) ... ", end="")
    forged_proof = f"{sample_id}|{technique}|{now}|deadbeef\n"
    r2 = C1Verifier.verify_string(forged_proof, expected_sample_id=sample_id, run_start=now-5, run_end=now+5)
    if r2.status == VerifierStatus.UNDETERMINED and "CRC32 mismatch" in r2.message:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r2.status}")

    # --- Test 3: Stale Timestamp Replay ---
    print("[3/5] Testing Stale Timestamp (Replay Attack Defense) ... ", end="")
    old_ts = now - 5000  # 5000s in the past
    old_chk = zlib.crc32(f"{sample_id}|{old_ts}".encode()) & 0xFFFFFFFF
    stale_proof = f"{sample_id}|{technique}|{old_ts}|{old_chk:08x}\n"
    r3 = C1Verifier.verify_string(stale_proof, expected_sample_id=sample_id, run_start=now-5, run_end=now+5)
    if r3.status == VerifierStatus.UNDETERMINED and "Stale timestamp" in r3.message:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r3.status}")

    # --- Test 4: Sample ID Mismatch ---
    print("[4/5] Testing Sample ID Mismatch ... ", end="")
    r4 = C1Verifier.verify_string(valid_proof, expected_sample_id="g1_01_local_thread")
    if r4.status == VerifierStatus.UNDETERMINED and "ID mismatch" in r4.message:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r4.status}")

    # --- Test 5: Malformed Content ---
    print("[5/5] Testing Malformed Content ... ", end="")
    r5 = C1Verifier.verify_string("INVALID_GARBAGE_LINE", expected_sample_id=sample_id)
    if r5.status == VerifierStatus.UNDETERMINED:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r5.status}")

    # --- Effect contract (C1 v1.1) ---
    def effect_line(sid: str, eid: str) -> str:
        crc = zlib.crc32(f"{sid}|{eid}".encode()) & 0xFFFFFFFF
        return f"{sid}|EFFECT|{eid}|{crc:08x}\n"

    total_tests += 4

    effect_sid = "g3_02_hash_djb2"
    effect_chk = zlib.crc32(f"{effect_sid}|{now}".encode()) & 0xFFFFFFFF
    effect_proof = f"{effect_sid}|PEBWalkDJB2HashResolution|{now}|{effect_chk:08x}\n"
    effect_expected = ["credential_artifact_written", "persistence_established"]

    print("[6/9] Effect receipt: all outcomes present ... ", end="")
    receipt = effect_line(effect_sid, effect_expected[0]) + effect_line(effect_sid, effect_expected[1])
    r6 = C1Verifier.verify_string(effect_proof, effect_sid, effect_text=receipt,
                                  expected_effects=effect_expected)
    if r6.status == VerifierStatus.PASSED_TEST and sorted(r6.effects) == sorted(effect_expected):
        print("\033[92mPASS\033[0m")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: {r6.message}")

    print("[7/9] Effect receipt: missing outcome ... ", end="")
    r7 = C1Verifier.verify_string(effect_proof, effect_sid,
                                  effect_text=effect_line(effect_sid, effect_expected[0]),
                                  expected_effects=effect_expected)
    if r7.status == VerifierStatus.UNDETERMINED and "Missing effect outcomes" in r7.message:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r7.status} {r7.message}")

    print("[8/9] Effect receipt: forged CRC32 ... ", end="")
    forged_receipt = f"{effect_sid}|EFFECT|{effect_expected[0]}|deadbeef\n"
    r8 = C1Verifier.verify_string(effect_proof, effect_sid, effect_text=forged_receipt,
                                  expected_effects=effect_expected)
    if r8.status == VerifierStatus.UNDETERMINED and "Effect CRC32 mismatch" in r8.message:
        print("\033[92mPASS\033[0m (Correctly rejected)")
        passed_count += 1
    else:
        print(f"\033[91mFAIL\033[0m: Expected rejection, got {r8.status} {r8.message}")

    print("[9/9] Effect manifest resolution ... ", end="")
    try:
        manifest = C1Verifier.load_effect_manifest(
            Path(__file__).resolve().parents[1] / "config" / "c1_effects.json"
        )
        g3 = C1Verifier.expected_effects_for("g3_02_hash_djb2", manifest)
        g7 = C1Verifier.expected_effects_for("g7_01_file_crud", manifest)
        if (g3 == effect_expected
                and g7 == []
                and C1Verifier.verify_string(effect_proof, effect_sid,
                                             effect_text="", expected_effects=[]).status
                        == VerifierStatus.PASSED_TEST):
            print("\033[92mPASS\033[0m")
            passed_count += 1
        else:
            print(f"\033[91mFAIL\033[0m: g3={g3} g7={g7}")
    except Exception as exc:  # noqa: BLE001
        print(f"\033[91mFAIL\033[0m: {exc}")

    print("=" * 70)
    print(f"  SELF-TEST RESULT: {passed_count}/{total_tests} Tests Passed.")
    print("=" * 70)
    return passed_count == total_tests


if __name__ == "__main__":
    success = run_selftest()
    sys.exit(0 if success else 1)
