"""Sysmon dynamic detector (replaces CAPE).

Executes the sample on the Defender VM (snapshot ``normal_real_sysmon``) and
scores its behaviour from the Sysmon ``Microsoft-Windows-Sysmon/Operational``
event log, mapping Event IDs to MITRE ATT&CK techniques. CAPEv2 was dropped
(KVM unavailable under WSL2/Hyper-V); Sysmon telemetry provides the dynamic
counterpoint to the static detectors. Staging stays ``C:\\DetectorScans``.
"""

from __future__ import annotations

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


# Receipt line format (written by dataset/shared/effect.h):
#   SAMPLE_ID|EFFECT|<outcome_id>|CRC32(SAMPLE_ID|outcome_id)
def parse_effect_receipt(text: str) -> list:
    """Return the ordered outcome IDs from an ``c1_effect.txt`` receipt."""
    outcomes = []
    for line in (text or "").splitlines():
        parts = line.strip().split("|")
        if len(parts) >= 4 and parts[1] == "EFFECT" and parts[2]:
            if parts[2] not in outcomes:
                outcomes.append(parts[2])
    return outcomes


# Severity weight per distinct Sysmon Event ID (locked 18/12); score is the sum
# over distinct observed IDs, capped at 10.
EVENT_WEIGHTS = {
    1: 1,    # ProcessCreate
    3: 2,    # NetworkConnect
    5: 2,    # ProcessTerminate
    7: 2,    # ImageLoad
    8: 3,    # CreateRemoteThread
    10: 3,   # ProcessAccess
    11: 1,   # FileCreate
    12: 2,   # RegistryEvent (object create/delete)
    13: 2,   # RegistryEvent (value set)
    14: 2,   # RegistryEvent (key/value rename)
    22: 2,   # DNSQuery
}

# Event ID -> MITRE ATT&CK technique (approximate, for evidence only).
EVENT_TECHNIQUES = {
    1: "T1059",   # Command and Scripting Interpreter
    3: "T1071",   # Application Layer Protocol
    5: "T1489",   # Service Stop
    7: "T1574",   # DLL Side-Loading / Hijack
    8: "T1055",   # Process Injection
    10: "T1055",  # Process Injection
    11: "T1074",  # Data Staged
    12: "T1112",  # Modify Registry
    13: "T1112",  # Modify Registry
    14: "T1112",  # Modify Registry
    22: "T1071",  # Application Layer Protocol (DNS)
}


def score_events(event_ids):
    distinct = sorted({int(e) for e in (event_ids or []) if int(e) in EVENT_WEIGHTS})
    score = min(float(sum(EVENT_WEIGHTS[e] for e in distinct)), 10.0)
    techniques = sorted({EVENT_TECHNIQUES[e] for e in distinct})
    if score >= 7:
        verdict = "HIGH_RISK"
    elif score >= 4:
        verdict = "SUSPICIOUS"
    else:
        verdict = "OBSERVED"
    return {"score": score, "verdict": verdict, "event_ids": distinct, "techniques": techniques}


class SysmonScanner:
    def __init__(self, config):
        self.config = config["sysmon"]
        self.vm = None
        self.ready = False
        self.poisoned = False
        # Give the Sysmon service time to flush asynchronous events after the
        # sample exits; a slow flush under host load was observed dropping the
        # final registry events (12/13) from the fetched log.
        self.SETTLE_AFTER_EXIT_SECONDS = 4.0
        self.SETTLE_REFETCH_SECONDS = 2.0

    def _kill_staged_process(self, vm, pid_file):
        """Best-effort tree-kill of the sample via the pid file written by the
        combined run script (used only when the host-side vmrun call failed
        before returning, so the guest process may still be alive)."""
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

    def snapshot(self):
        return defender_snapshot(self.config["snapshot"])

    def transport(self):
        if self.vm is None:
            self.vm = VMwareTransport(VMwareSettings.from_env())
        return self.vm

    def doctor(self):
        vm = self.transport()
        output = vm.run_powershell(
            "$s=Get-Service Sysmon64 -ErrorAction SilentlyContinue; "
            "@{running=($s.Status -eq 'Running'); status=[string]$s.Status} | ConvertTo-Json -Compress"
        )
        health = json_document_from_output(output)
        if not health.get("running"):
            raise RuntimeError("Sysmon64 service is not running on the Defender VM")
        return {"service": "Sysmon64", "snapshot": self.snapshot()}

    def scan(self, artifact):
        if self.poisoned:
            return failed("Sysmon VM session is unsafe after an earlier run; start a new invocation", "INFRA_FAILURE")
        vm = self.transport()
        snapshot = self.snapshot()
        if not self.ready:
            if recently_reverted(vmx_of(vm), snapshot):
                # Shared-VM guard: Defender just restored this exact VM+snapshot;
                # a second revert wastes ~20s. C1_Sandbox prep still runs below.
                log(f"SYSMON reusing recent revert of {snapshot} (shared VM guard)")
                self.ready = True
                vm.wait_for_tools()
            else:
                log(f"SYSMON reverting to {snapshot} (dynamic execution)")
                vm.revert(snapshot)
                self.ready = True
                vm.wait_for_tools()
            # Dataset samples write their C1 proof under C:\C1_Sandbox; the
            # Defender VM snapshot does not carry that directory, and a failed
            # proof write aborts the sample before its effect layer runs.
            vm.run_powershell(
                "New-Item -ItemType Directory -Force -Path 'C:\\C1_Sandbox' | Out-Null; 'ok'"
            )
        root = self.config["staging_dir"] + "\\" + uuid.uuid4().hex
        source = root + "\\input\\" + artifact["name"]
        pid_file = root + "\\pid.txt"
        try:
            vm.create_directory(root)
            vm.create_directory(root + "\\input")
            vm.copy_to_guest(Path(artifact["path"]), source)
            # Clean the previous candidate's proof/effect state (same protocol
            # as C1Runner.clean_effects) so each dynamic run starts isolated,
            # then clear the Sysmon log immediately before execution so only
            # this sample's telemetry is observed.
            vm.run_powershell(
                "$stage = Join-Path $env:APPDATA 'C1Stage'; "
                "if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage "
                "-Recurse -Force -ErrorAction SilentlyContinue; } "
                "Remove-Item -Path (Join-Path $env:TEMP 'c1_findings_*.txt') -Force "
                "-ErrorAction SilentlyContinue; "
                "Remove-Item -Path (Join-Path $env:TEMP '~ls*.dmp') -Force "
                "-ErrorAction SilentlyContinue; "
                "Remove-Item -LiteralPath 'C:\\C1_Sandbox\\c1_proof.txt' -Force "
                "-ErrorAction SilentlyContinue; "
                "Remove-Item -LiteralPath 'C:\\C1_Sandbox\\c1_effect.txt' -Force "
                "-ErrorAction SilentlyContinue; "
                "$run = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run'; "
                "foreach ($v in @('OneDriveUpdater','MicrosoftEdgeUpdate',"
                "'IntelGfxTray','ChromeCoreUpdater','OneDriveWebUpdater',"
                "'EdgeProfileUpdater')) { Remove-ItemProperty -Path $run "
                "-Name $v -ErrorAction SilentlyContinue; } "
                "wevtutil cl Microsoft-Windows-Sysmon/Operational | Out-Null; 'cleaned'"
            )
            # One synchronous guest script replaces the old launch + settle +
            # fetch + refetch + receipt-copy sequence (4 PowerShell round trips
            # = 16 vmrun calls + 6s of host-side idle sleeps). The settle
            # sleeps now run inside the guest; the host vmrun timeout uses the
            # sysmon ``timeout`` config (180s), removing the old 45s cap that
            # left only ~10s of margin under host load. Note: $PID is a
            # read-only automatic variable in PowerShell, hence $procId.
            run_ms = int(self.config["run_timeout"]) * 1000
            combined = (
                "$ErrorActionPreference='Stop'; "
                f"$p=Start-Process -FilePath {ps_quote(source)} -PassThru -WindowStyle Hidden; "
                "$procId=$p.Id; "
                f"Set-Content -LiteralPath {ps_quote(pid_file)} -Value $procId -Encoding ASCII; "
                f"if(-not $p.WaitForExit({run_ms})){{ & taskkill.exe /PID $procId /T /F | Out-Null; $timedout=$true }} else {{ $timedout=$false }}; "
                f"Start-Sleep -Seconds {int(self.SETTLE_AFTER_EXIT_SECONDS)}; "
                "$ids1=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); "
                f"Start-Sleep -Seconds {int(self.SETTLE_REFETCH_SECONDS)}; "
                "$ids2=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'} -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id); "
                "$receipt=''; "
                "if(Test-Path -LiteralPath 'C:\\C1_Sandbox\\c1_effect.txt'){$receipt=[string]("
                "Get-Content -LiteralPath 'C:\\C1_Sandbox\\c1_effect.txt' -Raw -ErrorAction SilentlyContinue)}; "
                "$all=@($ids1) + @($ids2) | Sort-Object -Unique; "
                "@{pid=$procId;timedout=$timedout;event_ids=@($all);receipt=$receipt} | ConvertTo-Json -Compress"
            )
            run_doc = json_document_from_output(vm.run_powershell(
                combined, timeout=int(self.config["timeout"])
            ))
            pid = int(run_doc.get("pid") or 0)
            merged_ids = sorted(set(run_doc.get("event_ids", [])))
            receipt_outcomes = parse_effect_receipt(run_doc.get("receipt") or "")
            scored = score_events(merged_ids)
            response = result(
                scored["score"] >= self.config["threshold"],
                score=scored["score"],
                threshold=self.config["threshold"],
                behavior_verdict=scored["verdict"],
                event_ids=scored["event_ids"],
                techniques=scored["techniques"],
                timedout=bool(run_doc.get("timedout")),
                receipt_outcomes=receipt_outcomes,
                stage="DYNAMIC",
            )
            return response
        except Exception:
            self.poisoned = True
            self._kill_staged_process(vm, pid_file)
            raise
        finally:
            try:
                output = vm.run_powershell(
                    "$ErrorActionPreference='Stop'; "
                    f"Remove-Item -LiteralPath {ps_quote(root)} -Recurse -Force -ErrorAction SilentlyContinue; "
                    f"if(Test-Path -LiteralPath {ps_quote(root)}){{throw 'Sysmon staging cleanup failed'}}; 'removed'"
                )
                if output.strip() != "removed":
                    raise RuntimeError("Sysmon staging cleanup could not be verified")
            except Exception as error:
                self.poisoned = True
                raise RuntimeError("Sysmon staging cleanup failed; VM session stopped") from error

    def close(self):
        if self.vm and self.ready:
            log("SYSMON stopping scan VM before exit")
            # check=False: the sibling scanner on this shared VM may have
            # already powered it off; that is a valid terminal state.
            self.vm.call("stop", "hard", check=False, timeout=30)
            self.ready = False
        if self.vm and self.vm.start_process:
            process = self.vm.start_process
            try:
                process.communicate(timeout=10)
            except Exception:
                process.terminate()
                process.communicate(timeout=10)
