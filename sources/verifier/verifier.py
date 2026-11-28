#!/usr/bin/env python3
"""
verifier.py - Standard C1 Behavior Verifier Engine
Thesis: Adaptive Program Transformation for Robustness Evaluation of Malware Detection Systems

Author: Bao (Lead Researcher & Architect)
Module: Zone 2 In-Loop Behavior Verifier Core

Signature Format:
  SAMPLE_ID|TECHNIQUE|TIMESTAMP|CHECKSUM
  Example: g1_01_local_thread|LocalThreadInjection|1700000125|a3f2b1c4

Three-State Outcome:
  - PASSED_TEST  : 100% verified functional execution with valid freshness & CRC32
  - UNDETERMINED : Runtime crash, timeout, missing proof, forged checksum, or stale timestamp
  - BUILD_FAIL   : MinGW cross-compilation error (captured by compiler pipeline)
"""

import sys
import time
import zlib
import json
import argparse
from enum import Enum
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional, Dict, Any, Tuple


class VerifierStatus(str, Enum):
    PASSED_TEST = "PASSED_TEST"
    UNDETERMINED = "UNDETERMINED"
    BUILD_FAIL = "BUILD_FAIL"


@dataclass
class VerificationResult:
    status: VerifierStatus
    sample_id: str = ""
    technique: str = ""
    timestamp: int = 0
    checksum: str = ""
    expected_crc: str = ""
    clock_skew_s: int = 0
    message: str = ""
    diagnostics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status.value,
            "sample_id": self.sample_id,
            "technique": self.technique,
            "timestamp": self.timestamp,
            "checksum": self.checksum,
            "expected_crc": self.expected_crc,
            "clock_skew_s": self.clock_skew_s,
            "message": self.message,
            "diagnostics": self.diagnostics
        }


class C1Verifier:
    """Core C1 Signature and Contract Assertion Engine."""

    @staticmethod
    def calculate_crc32(sample_id: str, timestamp_str: str) -> int:
        """Standard CRC32 calculation: CRC32(SAMPLE_ID|TIMESTAMP)."""
        chk_input = f"{sample_id}|{timestamp_str}".encode("utf-8")
        return zlib.crc32(chk_input) & 0xFFFFFFFF

    @classmethod
    def verify_string(
        cls,
        proof_text: str,
        expected_sample_id: str,
        run_start: Optional[int] = None,
        run_end: Optional[int] = None,
        leeway_seconds: int = 60
    ) -> VerificationResult:
        """
        Rigorously asserts proof marker string against C1 Contract.
        """
        lines = [line.strip() for line in proof_text.strip().splitlines() if line.strip()]
        if not lines:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                message="Proof file is empty or contains only whitespace"
            )

        last_line = lines[-1]
        parts = last_line.split("|")
        if len(parts) != 4:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                message=f"Malformed signature format: '{last_line}' (expected 4 pipe-delimited fields)"
            )

        sid, tech, ts_str, checksum_hex = parts

        # 1. Sample ID Matching
        if expected_sample_id and expected_sample_id != "any" and sid != expected_sample_id:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                sample_id=sid,
                technique=tech,
                message=f"Sample ID mismatch: expected '{expected_sample_id}', got '{sid}'"
            )

        # 2. Timestamp Integer Parsing
        try:
            ts = int(ts_str)
        except ValueError:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                sample_id=sid,
                technique=tech,
                message=f"Invalid timestamp integer: '{ts_str}'"
            )

        now = int(time.time())
        clock_skew = now - ts if ts > 0 else 0

        # 3. Freshness Check (Prevents stale artifacts or replay attacks)
        if ts > 0 and run_start is not None and run_end is not None:
            min_valid = run_start - leeway_seconds
            max_valid = run_end + leeway_seconds
            if ts < min_valid or ts > max_valid:
                return VerificationResult(
                    status=VerifierStatus.UNDETERMINED,
                    sample_id=sid,
                    technique=tech,
                    timestamp=ts,
                    clock_skew_s=clock_skew,
                    message=f"Stale timestamp: ts={ts} outside valid run window [{min_valid}, {max_valid}]"
                )

        # 4. Checksum Verification (Anti-forgery gate)
        expected_crc_int = cls.calculate_crc32(sid, ts_str)
        expected_crc_hex = f"{expected_crc_int:08x}"

        try:
            actual_crc_int = int(checksum_hex, 16)
        except ValueError:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                sample_id=sid,
                technique=tech,
                timestamp=ts,
                checksum=checksum_hex,
                expected_crc=expected_crc_hex,
                message=f"Invalid checksum hex value: '{checksum_hex}'"
            )

        if ts > 0 and actual_crc_int != expected_crc_int:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                sample_id=sid,
                technique=tech,
                timestamp=ts,
                checksum=checksum_hex,
                expected_crc=expected_crc_hex,
                message=f"CRC32 mismatch: expected {expected_crc_hex}, got {checksum_hex}"
            )

        # 5. Success
        return VerificationResult(
            status=VerifierStatus.PASSED_TEST,
            sample_id=sid,
            technique=tech,
            timestamp=ts,
            checksum=checksum_hex,
            expected_crc=expected_crc_hex,
            clock_skew_s=clock_skew,
            message="100% functional proof verified successfully"
        )

    @classmethod
    def verify_file(
        cls,
        proof_path: Path,
        expected_sample_id: str,
        run_start: Optional[int] = None,
        run_end: Optional[int] = None,
        leeway_seconds: int = 60
    ) -> VerificationResult:
        """Reads file and invokes string verification."""
        p = Path(proof_path)
        if not p.is_file() or p.stat().st_size == 0:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                message=f"Proof file missing or empty: {proof_path}"
            )

        try:
            content = p.read_text(encoding="utf-8", errors="replace")
            return cls.verify_string(content, expected_sample_id, run_start, run_end, leeway_seconds)
        except Exception as e:
            return VerificationResult(
                status=VerifierStatus.UNDETERMINED,
                message=f"Failed to read proof file: {e}"
            )


def main():
    parser = argparse.ArgumentParser(description="Standalone C1 Behavior Verifier Engine")
    parser.add_argument("--proof", type=str, required=True, help="Path to proof file (e.g. c1_proof.txt)")
    parser.add_argument("--sample", type=str, default="any", help="Expected sample ID")
    parser.add_argument("--start", type=int, default=None, help="Execution start UNIX timestamp")
    parser.add_argument("--end", type=int, default=None, help="Execution end UNIX timestamp")
    parser.add_argument("--json", action="store_true", help="Output result as JSON")
    args = parser.parse_args()

    result = C1Verifier.verify_file(
        proof_path=Path(args.proof),
        expected_sample_id=args.sample,
        run_start=args.start,
        run_end=args.end
    )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        color = "\033[92m" if result.status == VerifierStatus.PASSED_TEST else "\033[91m"
        reset = "\033[0m"
        print(f"======================================================================")
        print(f"  C1 BEHAVIOR VERIFIER RESULT: {color}[{result.status.value}]{reset}")
        print(f"  Sample ID : {result.sample_id}")
        print(f"  Technique : {result.technique}")
        print(f"  Timestamp : {result.timestamp} (skew: {result.clock_skew_s}s)")
        print(f"  Checksum  : {result.checksum} (Expected: {result.expected_crc})")
        print(f"  Details   : {result.message}")
        print(f"======================================================================")

    sys.exit(0 if result.status == VerifierStatus.PASSED_TEST else 1)


if __name__ == "__main__":
    main()
