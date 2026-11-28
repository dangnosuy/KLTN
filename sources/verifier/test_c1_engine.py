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

    print("=" * 70)
    print(f"  SELF-TEST RESULT: {passed_count}/{total_tests} Tests Passed.")
    print("=" * 70)
    return passed_count == total_tests


if __name__ == "__main__":
    success = run_selftest()
    sys.exit(0 if success else 1)
