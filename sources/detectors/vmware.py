"""Minimal VMware Tools transport used by the offline Defender/Sysmon scanners.

Ported from the friend's ``pipeline/detectors/vmware.py`` and adapted to the
root layout: the ``vmrun`` binary path is taken from ``VMRUN_PATH`` (never the
bare ``vmrun`` command), and the connection variables are loaded on demand from
the gitignored repo-root ``.env`` so the scanners are self-contained. The
Defender VM (``win-10-x64-win-def``) is selected via ``VMRUN_VMX_DEFENDER``
(falling back to ``VMRUN_VMX_C1``) and its snapshot via
``VMRUN_SNAPSHOT_DEFENDER``.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from .core import SOURCES_ROOT, load_dotenv

# Default snapshot the Defender/Sysmon scanners revert to on the dedicated
# ``win-10-x64-win-def`` VM (relocked 26/12 as ``defender_clean``; Sysmon v15.31
# and the mock C2 on 127.0.0.1:8002 are baked into it).
DEFAULT_DEFENDER_SNAPSHOT = "defender_clean"

# Default snapshot of the C1 behaviour-verifier VM (``win-10-x64``).
DEFAULT_C1_SNAPSHOT = "c1_clean_live"


class VMwareError(RuntimeError):
    pass


# Every revert (C1 verifier, Defender, Sysmon) funnels through
# ``VMwareTransport.revert``; a module-level counter makes the churn visible in
# the logs ("VM REVERT #N") so slow runs and snapshot wear are diagnosable.
REVERT_LOG: list[str] = []

# Timestamps (time.monotonic) of the most recent revert per (vmx, snapshot).
# Multiple scanners share the same VM; a scanner whose snapshot was just
# restored moments ago by another scanner must not pay a second revert.
_LAST_REVERT: dict[tuple[str, str], float] = {}


def recently_reverted(vmx: str, snapshot: str, max_age: float = 90.0) -> bool:
    """True if ``vmx`` was reverted to ``snapshot`` within ``max_age`` seconds."""
    stamp = _LAST_REVERT.get((str(vmx), str(snapshot)))
    return stamp is not None and (time.monotonic() - stamp) <= max_age


def vmx_of(transport) -> str:
    """Resolve a transport's VMX path (same string ``revert`` logs)."""
    vmx = getattr(getattr(transport, "settings", None), "vmx", "")
    return str(vmx or "?")


def wsl_to_windows(path: str | Path) -> str:
    """Convert a WSL host path to a Windows path consumable by ``vmrun.exe``.

    On this machine ``vmrun`` is the *Windows* binary (``VMRUN_PATH`` points to
    ``/mnt/c/.../vmrun.exe``), so ``CopyFileFromHostToGuest`` and
    ``CopyFileFromGuestToHost`` take Windows host paths (``D:\\...``) rather than
    POSIX paths.  Native-Linux hosts (no ``wslpath``) pass paths through
    unchanged.
    """
    text = str(path)
    try:
        result = subprocess.run(
            ["wslpath", "-w", text], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        pass
    return text


def windows_to_wsl(path: str) -> str:
    """Convert a Windows path back to a WSL POSIX path (no-op off WSL)."""
    try:
        result = subprocess.run(
            ["wslpath", "-u", path], capture_output=True, text=True, timeout=10
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        pass
    return path


def load_vmrun_env(path=None) -> None:
    """Load the gitignored repo-root ``.env`` into ``os.environ`` (no overwrite).

    Credentials moved to ``<repo>/.env`` on 19/12: ``VMRUN_PATH``,
    ``VMRUN_VMX_C1``, ``VMRUN_SNAPSHOT_C1``, ``VMRUN_VMX_DEFENDER``,
    ``VMRUN_SNAPSHOT_DEFENDER``, ``VM_GUEST_USER``, ``VM_GUEST_PASSWORD``.
    Values already present in the environment always win, so callers may inject
    overrides (e.g. a second VMX) without editing the file.
    """
    load_dotenv(path)


def _positive_env(name: str, default: int) -> int:
    value = os.getenv(name, str(default))
    try:
        parsed = int(value)
    except ValueError as error:
        raise VMwareError(f"{name} must be a positive integer") from error
    if parsed <= 0:
        raise VMwareError(f"{name} must be a positive integer")
    return parsed


@dataclass(frozen=True)
class VMwareSettings:
    vmx: str
    guest_user: str
    guest_password: str
    vm_password: str | None
    tools_timeout: int

    @classmethod
    def from_env(cls) -> "VMwareSettings":
        load_vmrun_env()
        required = ("VMRUN_VMX_C1", "VM_GUEST_USER", "VM_GUEST_PASSWORD")
        missing = [name for name in required if not os.getenv(name)]
        if missing:
            raise VMwareError("Missing required environment variables: " + ", ".join(missing))
        # The Defender/Sysmon scanners run on a dedicated clone VM; when
        # VMRUN_VMX_DEFENDER is set it overrides the primary behaviour-verifier
        # VMX. The VMX is a Windows path consumed by vmrun.exe, so it is passed
        # through verbatim (never resolved as a POSIX path).
        vmx = os.getenv("VMRUN_VMX_DEFENDER") or os.environ["VMRUN_VMX_C1"]
        return cls(
            vmx=vmx,
            guest_user=os.environ["VM_GUEST_USER"],
            guest_password=os.environ["VM_GUEST_PASSWORD"],
            vm_password=os.getenv("VMRUN_VM_PASSWORD"),
            tools_timeout=_positive_env("VMRUN_TOOLS_TIMEOUT_SECONDS", 120),
        )


def defender_snapshot(default: str = DEFAULT_DEFENDER_SNAPSHOT) -> str:
    """Return the Defender/Sysmon revert snapshot (env override wins)."""
    return os.getenv("VMRUN_SNAPSHOT_DEFENDER") or default


def c1_settings() -> VMwareSettings:
    """Build :class:`VMwareSettings` for the C1 behaviour-verifier VM.

    Unlike :meth:`VMwareSettings.from_env` (which prefers the dedicated Defender
    VM via ``VMRUN_VMX_DEFENDER``), the C1 runner always targets the primary
    verifier VM ``VMRUN_VMX_C1``.
    """
    load_vmrun_env()
    required = ("VMRUN_VMX_C1", "VM_GUEST_USER", "VM_GUEST_PASSWORD")
    missing = [name for name in required if not os.getenv(name)]
    if missing:
        raise VMwareError("Missing required environment variables: " + ", ".join(missing))
    return VMwareSettings(
        vmx=os.environ["VMRUN_VMX_C1"],
        guest_user=os.environ["VM_GUEST_USER"],
        guest_password=os.environ["VM_GUEST_PASSWORD"],
        vm_password=os.getenv("VMRUN_VM_PASSWORD"),
        tools_timeout=_positive_env("VMRUN_TOOLS_TIMEOUT_SECONDS", 120),
    )


def c1_snapshot(default: str = DEFAULT_C1_SNAPSHOT) -> str:
    """Return the C1 verifier revert snapshot (env ``VMRUN_SNAPSHOT_C1`` wins)."""
    return os.getenv("VMRUN_SNAPSHOT_C1") or default


class VMwareTransport:
    def __init__(self, settings: VMwareSettings):
        self.settings = settings
        self.start_process: subprocess.Popen[str] | None = None

    def _command(self, command: str, *args: str, guest: bool = False) -> list[str]:
        values = [os.getenv("VMRUN_PATH", "vmrun"), "-T", "ws"]
        if self.settings.vm_password:
            values += ["-vp", self.settings.vm_password]
        if guest:
            values += ["-gu", self.settings.guest_user, "-gp", self.settings.guest_password]
        return values + [command, self.settings.vmx, *map(str, args)]

    def call(self, command: str, *args: str, guest: bool = False, check: bool = True, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        try:
            response = subprocess.run(
                self._command(command, *args, guest=guest),
                capture_output=True,
                text=True,
                stdin=subprocess.DEVNULL,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise VMwareError(f"vmrun {command} timed out after {timeout}s") from error
        if check and response.returncode:
            detail = (response.stderr or response.stdout).strip()
            raise VMwareError(f"vmrun {command} failed ({response.returncode}): {detail[:300]}")
        return response

    def revert(self, snapshot: str) -> None:
        from .core import log

        vmx_name = Path(self.settings.vmx).name if self.settings.vmx else "?"
        REVERT_LOG.append(f"{vmx_name}:{snapshot}")
        _LAST_REVERT[(str(self.settings.vmx or "?"), str(snapshot))] = time.monotonic()
        log(f"VM REVERT #{len(REVERT_LOG)} {vmx_name} -> {snapshot} (stop hard + revert + start nogui)")
        self.call("stop", "hard", check=False, timeout=30)
        self.call("revertToSnapshot", snapshot, timeout=180)
        try:
            self.start_process = subprocess.Popen(
                self._command("start", "nogui"),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
        except OSError as error:
            raise VMwareError(f"vmrun start nogui failed: {error}") from error

    def wait_for_tools(self) -> None:
        deadline = time.monotonic() + self.settings.tools_timeout
        last = ""
        while time.monotonic() < deadline:
            if self.start_process and (code := self.start_process.poll()) not in (None, 0):
                stdout, stderr = self.start_process.communicate()
                raise VMwareError(f"vmrun start nogui failed ({code}): {(stderr or stdout).strip()[:300]}")
            try:
                state = self.call("checkToolsState", check=False, timeout=15)
                tools = (state.stdout + state.stderr).strip()
                if tools.lower() in {"running", "installed"}:
                    probe = self.call(
                        "runProgramInGuest",
                        r"C:\Windows\System32\whoami.exe",
                        guest=True,
                        check=False,
                        timeout=min(60, max(1, int(deadline - time.monotonic()))),
                    )
                    if probe.returncode == 0:
                        return
                    last = f"Tools={tools}; guest probe={(probe.stderr or probe.stdout).strip()[:200]}"
                else:
                    last = tools
            except VMwareError as error:
                last = str(error)
            time.sleep(3)
        raise VMwareError(f"VMware guest operations did not become ready: {last[:300]}")

    def exists(self, path: str) -> bool:
        return self.call("fileExistsInGuest", path, guest=True, check=False).returncode == 0

    def copy_to_guest(self, source: Path, destination: str) -> None:
        self.call("CopyFileFromHostToGuest", wsl_to_windows(source), destination, guest=True)

    def copy_from_guest(self, source: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        win_tmp = rf"C:\Windows\Temp\vmrunpull_{os.getpid()}_{uuid.uuid4().hex}"
        try:
            # vmrun.exe (Windows) cannot write into the WSL filesystem; pull to a
            # Windows temp path first, then copy into the WSL destination.
            self.call("CopyFileFromGuestToHost", source, win_tmp, guest=True)
            host_src = windows_to_wsl(win_tmp)
            shutil.copyfile(host_src, destination)
        finally:
            try:
                host_src = windows_to_wsl(win_tmp)
                Path(host_src).unlink(missing_ok=True)
            except OSError:
                pass

    def create_directory(self, path: str) -> None:
        self.call("createDirectoryInGuest", path, guest=True)

    def run_powershell(self, script: str, timeout: int = 45) -> str:
        """Run a PowerShell snippet in the guest and return its output.

        ``timeout`` bounds the in-guest PowerShell process as seen by
        ``vmrun runProgramInGuest``. The historical hard cap was 45s, which
        left ~10s of margin for the Sysmon launch script (WaitForExit(30s) +
        taskkill) under host load; long guest scripts (MpCmdRun scans, the
        Sysmon launch/settle/fetch cycle) must pass a larger timeout.
        """
        token = f"{os.getpid()}-{uuid.uuid4().hex}"
        guest_output = rf"C:\Windows\Temp\detector-powershell-{token}.txt"
        host_output = Path("/tmp") / f"detector-powershell-{token}.txt"
        wrapper = (
            f"$p='{guest_output}'; try {{ $v=& {{ {script} }} *>&1 | Out-String -Width 4096; "
            "$v | Set-Content -LiteralPath $p -Encoding UTF8 } catch { "
            "$_ | Out-String | Set-Content -LiteralPath $p -Encoding UTF8; exit 1 }"
        )
        encoded = base64.b64encode(wrapper.encode("utf-16le")).decode("ascii")
        output = ""
        try:
            response = self.call(
                "runProgramInGuest",
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                encoded,
                guest=True,
                check=False,
                timeout=timeout,
            )
            if self.exists(guest_output):
                self.copy_from_guest(guest_output, host_output)
                output = host_output.read_text(encoding="utf-8-sig").strip()
            if response.returncode:
                detail = output or (response.stderr or response.stdout).strip()
                raise VMwareError(f"Guest PowerShell failed ({response.returncode}): {detail[:300]}")
            return output
        finally:
            self.call("deleteFileInGuest", guest_output, guest=True, check=False)
            host_output.unlink(missing_ok=True)


def json_document_from_output(text: str) -> dict:
    try:
        value = json.loads(text.lstrip("\ufeff").strip())
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
    raise VMwareError(f"Guest PowerShell did not return JSON: {text[-300:]}")
