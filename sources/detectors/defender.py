"""Windows Defender CLI scanner (offline, on-demand, VM-backed).

Ported from the friend's ``pipeline/detectors/defender.py`` and adapted to the
root layout: the revert snapshot defaults to ``normal_real_sysmon`` (overridable
via ``VMRUN_SNAPSHOT_DEFENDER``), the staging directory stays ``C:\\DetectorScans``,
and the scan runs the versioned ``MpCmdRun.exe`` found in the guest with
``-Scan -ScanType 3 -File <path> -DisableRemediation``.
"""

from __future__ import annotations

import re
import subprocess
import time
import uuid
from pathlib import Path

from .core import failed, log, result
from .vmware import (
    VMwareSettings,
    VMwareTransport,
    defender_snapshot,
    json_document_from_output,
    recently_reverted,
    vmx_of,
)


def ps_quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def parse_scan(code, stdout, stderr=""):
    text = stdout + "\n" + stderr
    threats = re.findall(r"(?im)^\s*Threat(?:\s+Name)?\s*:\s*(.+?)\s*$", text)
    scan_error = re.search(r"(?im)(scan failed|scanning failed|error\s*[:=]|0x[89a-f][0-9a-f]{7})", text)
    if code not in (0, 2) or scan_error:
        return failed(f"Defender scan failed ({code}); inspect raw CLI output", "INFRA_FAILURE")
    if threats:
        return result(True, threat_names=threats, returncode=code)
    if code == 0 and re.search(r"(?i)found no threats", text):
        return result(False, threat_names=[], returncode=code)
    return failed(f"Ambiguous Defender output ({code}); not treated as a clean scan", "INFRA_FAILURE")


def validate_health(health, staging_dir):
    if not health.get("service_enabled") or not health.get("antivirus_enabled") or not health.get("scanner"):
        raise RuntimeError("Defender scanner/service is unavailable")
    if health.get("maps_reporting") != 0 or health.get("sample_consent") != 2 or health.get("block_at_first_seen_disabled") is not True:
        raise RuntimeError("Defender must be offline: MAPSReporting=0, SubmitSamplesConsent=2, DisableBlockAtFirstSeen=true")
    exclusions = health.get("exclusions") or []
    if isinstance(exclusions, str):
        exclusions = [exclusions]
    if staging_dir.rstrip("\\").casefold() not in {str(path).rstrip("\\").casefold() for path in exclusions}:
        raise RuntimeError("Dedicated Defender staging directory must be excluded from on-access scanning before transport")
    if not health.get("signature_version") or not health.get("engine_version"):
        raise RuntimeError("Missing Defender engine/signature version")
    return {key: health[key] for key in ("engine_version", "signature_version", "platform_version", "scanner")}


class DefenderScanner:
    # Right after ``vmrun revertToSnapshot`` the guest OS comes back, but WMI/CIM
    # (root\\Microsoft\\Windows\\Defender, used by Get-MpPreference) can serve a
    # stale cached document for several seconds. Reverting restores the offline
    # preferences, so a settle delay before re-reading health avoids deciding on
    # stale data.
    SETTLE_SECONDS = 0.0  # deprecated: replaced by HEALTH_PROBE_SCHEDULE probing
    HEALTH_PROBE_SCHEDULE = (0.0, 3.0, 6.0, 12.0)

    def __init__(self, config):
        self.config = config["defender"]
        self.vm = None
        self.ready = False
        self.poisoned = False

    def snapshot(self) -> str:
        return defender_snapshot(self.config["snapshot"])

    def transport(self):
        if self.vm is None:
            self.vm = VMwareTransport(VMwareSettings.from_env())
        return self.vm

    def health(self):
        vm = self.transport()
        output = vm.run_powershell(r"""
$ErrorActionPreference='Stop'
$s=Get-MpComputerStatus; $p=Get-MpPreference
$exe=Get-ChildItem 'C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe' -ErrorAction SilentlyContinue |
  Where-Object {$_.Directory.Name -match '^\d+(\.\d+){3}'} |
  Sort-Object {[version]$_.Directory.Name.Split('-')[0]} -Descending | Select-Object -First 1 -ExpandProperty FullName
if(-not $exe){$exe='C:\Program Files\Windows Defender\MpCmdRun.exe'}
if(-not (Test-Path -LiteralPath $exe)){$exe=$null}
[PSCustomObject]@{service_enabled=$s.AMServiceEnabled;antivirus_enabled=$s.AntivirusEnabled;
 scanner=$exe;maps_reporting=[int]$p.MAPSReporting;sample_consent=[int]$p.SubmitSamplesConsent;
 block_at_first_seen_disabled=[bool]$p.DisableBlockAtFirstSeen;exclusions=@($p.ExclusionPath);
 engine_version=$s.AMEngineVersion;signature_version=$s.AntivirusSignatureVersion;platform_version=$s.AMProductVersion} |
 ConvertTo-Json -Compress
""")
        health = json_document_from_output(output)
        version = validate_health(health, self.config["staging_dir"])
        return health, version

    def doctor(self):
        _, version = self.health()
        return {"version": version, "offline": True, "snapshot": self.snapshot(), "note": "Current guest inspected; snapshot is validated again after revert during run"}

    def _revert_and_wait(self, snapshot):
        """Revert, then validate health with an adaptive probe (no blind wait).

        The old fixed ``SETTLE_SECONDS`` sleep cost ~12s on every revert, but
        WMI/CIM is usually fresh as soon as tools are up.  Probe at
        ``HEALTH_PROBE_SCHEDULE`` offsets and exit on the first success; only
        a genuinely stale cache pays the full schedule.
        """
        vm = self.transport()
        vm.revert(snapshot)
        self.ready = True
        self._wait_and_probe()

    def _wait_and_probe(self):
        vm = self.transport()
        vm.wait_for_tools()
        clock = time.monotonic()
        last_error: Exception | None = None
        for offset in self.HEALTH_PROBE_SCHEDULE:
            wait = offset - (time.monotonic() - clock)
            if wait > 0:
                time.sleep(wait)
            try:
                self.health()
                if offset:
                    log(f"DEFENDER healthy after {time.monotonic() - clock:.1f}s probe")
                return
            except Exception as error:
                last_error = error
                log(f"DEFENDER health probe at {offset:.0f}s failed ({error}); retrying")
        raise RuntimeError(f"Defender health unstable after revert: {last_error}")

    def _health_or_revert(self, snapshot):
        """Return current health, reverting to ``snapshot`` once if it is dirty."""
        try:
            return self.health()
        except Exception as error:
            log(f"DEFENDER health check failed ({error}); reverting to {snapshot} before retry")
            self._revert_and_wait(snapshot)
            return self.health()

    def scan(self, artifact):
        if self.poisoned:
            return failed("Defender VM session is unsafe after an earlier scan/cleanup failure; start a new invocation", "INFRA_FAILURE")
        try:
            return self._scan_once(artifact)
        except Exception as error:
            # A single failed scan (transient health hiccup, staging race, CLI
            # error) must not cascade into every later sample. Revert to a clean
            # snapshot and retry once before declaring the session unsafe.
            log(f"DEFENDER scan failed ({error}); retrying once after full revert")
            self.ready = False
            try:
                return self._scan_once(artifact)
            except Exception:
                self.poisoned = True
                raise

    def _kill_staged_process(self, vm, root):
        """Best-effort tree-kill of the guest PowerShell that ran MpCmdRun.

        The scan script writes its own ``$PID`` to ``root\\pid.txt`` before
        doing anything else, so if the host-side ``vmrun`` call times out or
        dies, the still-running guest process tree can be killed via the pid
        file before staging cleanup.
        """
        pid_file = root + "\\pid.txt"
        try:
            info = json_document_from_output(vm.run_powershell(
                f"if(Test-Path -LiteralPath {ps_quote(pid_file)}){{"
                f"@{{pid=[int](Get-Content -LiteralPath {ps_quote(pid_file)} -Raw)}}"
                "|ConvertTo-Json -Compress}"
            ))
            stale = int(info.get("pid") or 0)
            if stale:
                vm.run_powershell(f"& taskkill.exe /PID {stale} /T /F | Out-Null")
        except Exception:
            pass

    def _scan_once(self, artifact):
        vm = self.transport()
        snapshot = self.snapshot()
        if not self.ready:
            if recently_reverted(vmx_of(vm), snapshot):
                # Shared-VM guard: another scanner (e.g. Sysmon) just restored
                # this exact VM+snapshot; a second revert wastes ~20s. Health
                # validation below still runs.
                log(f"DEFENDER reusing recent revert of {snapshot} (shared VM guard)")
                self.ready = True
                vm.wait_for_tools()
            else:
                log(f"DEFENDER reverting to {snapshot} (static scan only)")
                self._revert_and_wait(snapshot)
        health, version = self._health_or_revert(snapshot)
        root = self.config["staging_dir"] + "\\" + uuid.uuid4().hex
        source = root + "\\input\\" + artifact["name"]
        pid_file = root + "\\pid.txt"
        response = None
        try:
            vm.create_directory(root)
            vm.create_directory(root + "\\input")
            vm.copy_to_guest(Path(artifact["path"]), source)
            # Single synchronous guest script: record $PID (for timeout
            # tree-kill), verify the staging hash, then run MpCmdRun inline.
            # One vmrun round trip replaces the old Start-Process launch +
            # 2s Get-Content poll loop (which burned 4 vmrun calls per poll).
            # A hash mismatch is reported as returncode -2 (INFRA_FAILURE)
            # instead of raising, so a transient staging problem does not
            # poison the whole session.
            script = (
                "$ErrorActionPreference='Stop'; $result=try { "
                f"$PID | Set-Content -LiteralPath {ps_quote(pid_file)} -Encoding ASCII; "
                f"$hash=(Get-FileHash -LiteralPath {ps_quote(source)} -Algorithm SHA256).Hash; "
                f"if($hash.ToLower() -ne '{artifact['sha256'].lower()}')"
                "{throw 'staging hash mismatch or file quarantined before CLI scan'}; "
                f"$output=& {ps_quote(health['scanner'])} -Scan -ScanType 3 -File {ps_quote(source)} -DisableRemediation 2>&1; "
                "$code=$LASTEXITCODE; $text=$output | Out-String -Width 4096; "
                "@{returncode=$code;stdout=$text;stderr=''} | ConvertTo-Json -Compress "
                "} catch { @{returncode=-1;stdout='';stderr=($_|Out-String)} | ConvertTo-Json -Compress }; "
                "$result"
            )
            # Only this trusted helper and MpCmdRun are started; source is always a -File argument.
            state = json_document_from_output(vm.run_powershell(
                script, timeout=int(self.config["timeout"])
            ))
            response = parse_scan(state["returncode"], state["stdout"], state.get("stderr", ""))
            response.update(stdout=state["stdout"], stderr=state.get("stderr", ""), version=version, offline=True, stage="STATIC")
            _, after = self.health()
            if after != version:
                raise RuntimeError("Defender version changed during scan")
            return response
        finally:
            try:
                if response is None:
                    self._kill_staged_process(vm, root)
                output = vm.run_powershell(
                    f"$ErrorActionPreference='Stop'; Remove-Item -LiteralPath {ps_quote(root)} -Recurse -Force -ErrorAction SilentlyContinue; "
                    f"if(Test-Path -LiteralPath {ps_quote(root)}){{throw 'Defender staging cleanup failed'}}; 'removed'"
                )
                if output.strip() != "removed":
                    raise RuntimeError("Defender staging cleanup could not be verified")
            except Exception as error:
                raise RuntimeError("Defender staging cleanup failed; VM session stopped") from error

    def close(self):
        if self.vm and self.ready:
            log("DEFENDER stopping scan VM before exit")
            # check=False: the sibling scanner on this shared VM may have
            # already powered it off; that is a valid terminal state.
            self.vm.call("stop", "hard", check=False, timeout=30)
            self.ready = False
        if self.vm and self.vm.start_process:
            process = self.vm.start_process
            try:
                process.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                process.terminate()
                process.communicate(timeout=10)
