"""C1 behaviour-verifier runner (Zone 2) — the Python equivalent of
``sources/test_dataset_and_verifier.sh``'s ``cmd_test``.

Reproduces the C1 protocol exactly:

1. push the built ``.exe`` to ``C:\\C1_Sandbox\\<sample_id>.exe``,
2. **clean-before-run**: delete the previous ``c1_proof.txt``, the effect
   receipt ``c1_effect.txt`` and every deterministic effect artifact
   (staged payloads, findings, dump artifacts, HKCU Run values),
3. ``runProgramInGuest -noWait <exe>``,
4. poll ``c1_proof.txt`` + ``c1_effect.txt`` (pulled through a Windows temp path),
5. delete the harness artifacts (exe + proof + effect receipt),
6. verify offline with :class:`verifier.C1Verifier` — proof contract plus
   (C1 v1.1) the expected per-group effect outcomes from
   ``sources/config/c1_effects.json``.

The C1 runner always targets the primary verifier VM (``VMRUN_VMX_C1``), never the
Defender VM (``VMRUN_VMX_DEFENDER``).  For group 6 (C2) the mock C2 server is
already baked into the snapshot, so no host-side mock is needed.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from detectors.vmware import (
    VMwareTransport,
    c1_settings,
    c1_snapshot,
)
from detectors.core import SOURCES_ROOT
from verifier.verifier import C1Verifier, VerificationResult

GUEST_DIR = r"C:\C1_Sandbox"
PROOF_NAME = "c1_proof.txt"
EFFECT_NAME = "c1_effect.txt"
EFFECT_MANIFEST_PATH = SOURCES_ROOT / "config" / "c1_effects.json"

# HKCU Run masquerade value names used by the baseline persistence effect
# (see c1_effects.json); cleanup removes all of them group-agnostically.
RUN_VALUE_NAMES = (
    "OneDriveUpdater",
    "MicrosoftEdgeUpdate",
    "IntelGfxTray",
    "ChromeCoreUpdater",
    "OneDriveWebUpdater",
    "EdgeProfileUpdater",
)


class C1Runner:
    """Runs one compiled candidate on the C1 VM and returns its verdict."""

    def __init__(
        self,
        transport: VMwareTransport | None = None,
        *,
        snapshot: str | None = None,
        poll_seconds: float = 6.0,
        poll_interval: float = 0.5,
    ):
        self._transport = transport
        self.snapshot = snapshot or c1_snapshot()
        self.poll_seconds = poll_seconds
        self.poll_interval = poll_interval
        self._ready = False

    @property
    def transport(self) -> VMwareTransport:
        if self._transport is None:
            self._transport = VMwareTransport(c1_settings())
        return self._transport

    def _guest_exe(self, sample_id: str) -> str:
        return f"{GUEST_DIR}\\{sample_id}.exe"

    def _guest_proof(self) -> str:
        return f"{GUEST_DIR}\\{PROOF_NAME}"

    def _guest_effect(self) -> str:
        return f"{GUEST_DIR}\\{EFFECT_NAME}"

    @staticmethod
    def expected_effects(sample_id: str) -> list:
        """Expected effect outcomes for a sample (empty list = no effect gate)."""
        try:
            manifest = C1Verifier.load_effect_manifest(EFFECT_MANIFEST_PATH)
        except (OSError, ValueError):
            return []
        return C1Verifier.expected_effects_for(sample_id, manifest)

    def ensure_ready(self) -> None:
        """Revert the C1 VM to its clean snapshot once per session (self-heal)."""
        if self._ready:
            return
        vm = self.transport
        vm.revert(self.snapshot)
        vm.wait_for_tools()
        self._ready = True

    def clean_proof(self) -> None:
        """Delete any stale proof file (clean-before-run invariant)."""
        self.transport.call(
            "deleteFileInGuest", self._guest_proof(), guest=True, check=False
        )

    def clean_effects(self, sample_id: str) -> None:
        """Delete stale effect receipts/artifacts and Run-key masquerades.

        The effect layer leaves state outside ``C:\\C1_Sandbox`` (staged
        payloads under %APPDATA%, findings/dump files under %TEMP%, HKCU Run
        values), so the clean-before-run protocol now also reverts that state
        via one guest PowerShell pass — much cheaper than a snapshot revert.
        No-op for groups without expected effects (e.g. g7).
        """
        if not self.expected_effects(sample_id):
            return
        values = ", ".join(f"'{v}'" for v in RUN_VALUE_NAMES)
        script = (
            "$stage = Join-Path $env:APPDATA 'C1Stage'; "
            "if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage "
            "-Recurse -Force -ErrorAction SilentlyContinue; } "
            "Remove-Item -Path (Join-Path $env:TEMP 'c1_findings_*.txt') -Force "
            "-ErrorAction SilentlyContinue; "
            "Remove-Item -Path (Join-Path $env:TEMP '~ls*.dmp') -Force "
            "-ErrorAction SilentlyContinue; "
            f"Remove-Item -LiteralPath '{GUEST_DIR}\\{EFFECT_NAME}' -Force "
            "-ErrorAction SilentlyContinue; "
            "$run = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; "
            f"foreach ($v in @({values})) {{ Remove-ItemProperty -Path $run "
            "-Name $v -ErrorAction SilentlyContinue; } "
            "Write-Output 'cleaned'"
        )
        self.transport.run_powershell(script)

    def pull_proof(self) -> str:
        """Pull ``c1_proof.txt`` into a host temp file and return its text."""
        return self._pull_guest_text(self._guest_proof())

    def pull_effect(self) -> str:
        """Pull ``c1_effect.txt`` into a host temp file and return its text."""
        return self._pull_guest_text(self._guest_effect())

    def _pull_guest_text(self, guest_path: str) -> str:
        vm = self.transport
        if not vm.exists(guest_path):
            return ""
        host = Path("/tmp") / f"c1_pull_{os.getpid()}.txt"
        vm.copy_from_guest(guest_path, host)
        try:
            return host.read_text(encoding="utf-8", errors="replace")
        finally:
            host.unlink(missing_ok=True)

    def run(
        self,
        exe_path: Path,
        sample_id: str,
        *,
        run_start: float | None = None,
        run_end: float | None = None,
    ) -> VerificationResult:
        """Push, execute, collect and verify one candidate.

        ``run_start``/``run_end`` are Unix epoch seconds bounding the execution
        window (used by the verifier's freshness/replay check).  When omitted the
        window is measured around the actual ``runProgramInGuest`` call.
        """
        vm = self.transport
        guest_exe = self._guest_exe(sample_id)

        # Clean-before-run: the sample never deletes c1_proof.txt itself, so a
        # stale proof from a previous candidate would otherwise pass replay.
        # The effect layer extends the invariant to c1_effect.txt and every
        # deterministic artifact the effect primitives create.
        self.clean_proof()
        self.clean_effects(sample_id)
        vm.call("deleteFileInGuest", guest_exe, guest=True, check=False)
        vm.copy_to_guest(exe_path, guest_exe)

        start = run_start if run_start is not None else time.time()
        vm.call("runProgramInGuest", "-noWait", guest_exe, guest=True, check=False)

        proof_text = ""
        effect_text = ""
        deadline = time.monotonic() + self.poll_seconds
        while time.monotonic() < deadline:
            proof_text = self.pull_proof()
            effect_text = self.pull_effect()
            if proof_text.strip():
                break
            time.sleep(self.poll_interval)
        end = run_end if run_end is not None else time.time()

        # Harness-artifact cleanup (sample side-effects are the sample's own job).
        vm.call("deleteFileInGuest", guest_exe, guest=True, check=False)
        vm.call("deleteFileInGuest", self._guest_proof(), guest=True, check=False)
        vm.call("deleteFileInGuest", self._guest_effect(), guest=True, check=False)

        return C1Verifier.verify_string(
            proof_text, sample_id, run_start=start, run_end=end,
            effect_text=effect_text,
            expected_effects=self.expected_effects(sample_id),
        )


def verify_proof_file(
    proof_path: Path, sample_id: str, *, run_start: float | None = None, run_end: float | None = None
) -> VerificationResult:
    """Offline verification of an already-pulled proof file (no VM)."""
    return C1Verifier.verify_file(
        str(proof_path), sample_id, run_start=run_start, run_end=run_end
    )
