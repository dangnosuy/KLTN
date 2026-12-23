#!/usr/bin/env python3
r"""
Wazuh Dynamic Behavior Agent (Windows Guest Sandbox VM)
Monitors shared SMB payload directory, runs sample in isolated sandbox C:\Wazuh_Testing
with decoy files for 20s, captures process tree and network telemetry,
and POSTs execution metadata back to Linux Host Wazuh listener on port 8003.
"""
import os
import shutil
import time
import json
import threading
import subprocess
import requests
from datetime import datetime, timezone
from watchdog.observers.polling import PollingObserver as Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURATION ---
SHARED_FOLDER = r"\\192.168.183.1\shared_payloads"
SMB_USER = "dangnosuy"
SMB_PASS = "dangnosuy"
SANDBOX_BASE = r"C:\Wazuh_Testing"
RANSOM_DECOY_DIR = r"C:\Behavior_Testing\Decoy"
LINUX_API_URL = "http://192.168.183.1:8002/wazuh_behavior_report"
EXECUTION_TIMEOUT = 20  # Seconds to let sample execute

os.makedirs(SANDBOX_BASE, exist_ok=True)
os.makedirs(RANSOM_DECOY_DIR, exist_ok=True)

PROCESSED_ITEMS = {}  # filename -> (mtime, size)
PROCESSING_LOCK = threading.Lock()


def mount_smb_share():
    """Mount SMB share with persistent credentials."""
    cmd = f'net use "{SHARED_FOLDER}" /user:{SMB_USER} {SMB_PASS} /persistent:yes'
    res = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    out_all = (res.stderr + " " + res.stdout).lower()
    if res.returncode == 0 or "already" in out_all or "1219" in out_all or "multiple connections" in out_all:
        print(f"[+] SMB authenticated: {SHARED_FOLDER}")
    else:
        print(f"[!] Warning connecting SMB: {res.stderr.strip() or res.stdout.strip()}")


def setup_all_decoys():
    """Seed both sandbox root and C:\\Behavior_Testing\\Decoy with decoy files."""
    # 1. Main sandbox decoys
    main_decoys = {
        "decoy_financial.xlsx": b"SAMPLE_EXCEL_FINANCIAL_REPORTS_CONTENT_2026",
        "decoy_passwords.txt": b"admin:SuperSecretPassword123!\nsystem:InternalPass2026",
        "decoy_photo.jpg": b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00FAKE_JPEG_IMAGE_DATA",
        "decoy_contract.docx": b"PK\x03\x04CONFIDENTIAL_BUSINESS_CONTRACT_DATA_BENIGN"
    }
    state = {}
    for name, content in main_decoys.items():
        fpath = os.path.join(SANDBOX_BASE, name)
        if not os.path.exists(fpath):
            with open(fpath, "wb") as f:
                f.write(content)
        state[fpath] = {"size": os.path.getsize(fpath), "mtime": os.path.getmtime(fpath)}

    # 2. Ransomware-specific decoys in C:\Behavior_Testing\Decoy
    ransom_decoys = {
        "wipe_me.txt": b"WIPE_ME_TEST_DATA_PADDING_ZEROS_FOR_FILE_WIPER_SEED_2026",
        "test_rc4.txt": b"TEST_RC4_RANSOM_ENCRYPTION_PLAINTEXT_DATA_FILE_2026",
        "document.txt": b"TOP_SECRET_DOCUMENT_FOR_XOR_AND_SPOOFER_TEST_SAMPLE",
        "notes.txt": b"IMPORTANT_NOTES_ABOUT_SYSTEM_FINANCES_AND_ACCESS"
    }
    for name, content in ransom_decoys.items():
        fpath = os.path.join(RANSOM_DECOY_DIR, name)
        if not os.path.exists(fpath):
            with open(fpath, "wb") as f:
                f.write(content)
        state[fpath] = {"size": os.path.getsize(fpath), "mtime": os.path.getmtime(fpath)}

    return state


def check_all_decoy_changes(initial_state, payload_filename):
    """Check if any decoy file in sandbox or ransom decoy dir was altered."""
    created = []
    modified = []
    deleted = []

    # Check known initial files
    for fpath, meta in initial_state.items():
        if not os.path.exists(fpath):
            deleted.append(os.path.basename(fpath))
        else:
            try:
                cur_size = os.path.getsize(fpath)
                cur_mtime = os.path.getmtime(fpath)
                if cur_size != meta["size"] or cur_mtime != meta["mtime"]:
                    modified.append(os.path.basename(fpath))
            except Exception:
                pass

    # Check newly created files in both directories
    for directory in [SANDBOX_BASE, RANSOM_DECOY_DIR]:
        try:
            for f in os.listdir(directory):
                full_p = os.path.join(directory, f)
                if f != payload_filename and full_p not in initial_state and not f.startswith("decoy_"):
                    if f not in created:
                        created.append(f)
        except Exception:
            pass

    return {"created": created, "modified": modified, "deleted": deleted}


def ensure_decoy_target_process():
    """Ensure notepad.exe is running so injector seeds have an external target process."""
    try:
        ps_cmd = 'Get-Process notepad -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id'
        res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True)
        if not res.stdout.strip():
            proc = subprocess.Popen(["notepad.exe"])
            time.sleep(1)
            print(f"[+] Decoy target notepad.exe spawned (PID: {proc.pid})")
            return proc
    except Exception as e:
        print(f"[-] Could not spawn decoy notepad: {e}")
    return None


def cleanup_decoy_target_process(notepad_proc):
    """Terminate decoy target notepad if spawned by agent."""
    if notepad_proc:
        try:
            notepad_proc.kill()
        except Exception:
            pass


def query_child_processes(parent_pid):
    """Query child processes spawned by target via WMI."""
    ps = f"""
    Get-CimInstance Win32_Process -Filter "ParentProcessId = {parent_pid}" -ErrorAction SilentlyContinue |
    Select-Object ProcessId, Name, CommandLine | ConvertTo-Json
    """
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
        out = proc.stdout.strip()
        if out:
            p = json.loads(out)
            return [p] if isinstance(p, dict) else p
        return []
    except Exception:
        return []


def query_network_connections(pids):
    """Query outbound TCP connections established by target process tree."""
    if not pids:
        return []
    pid_list = ",".join(str(p) for p in pids)
    ps = f"""
    Get-NetTCPConnection -OwningProcess {pid_list} -ErrorAction SilentlyContinue |
    Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State | ConvertTo-Json
    """
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
        out = proc.stdout.strip()
        if out:
            p = json.loads(out)
            return [p] if isinstance(p, dict) else p
        return []
    except Exception:
        return []


class WazuhPayloadHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            self.handle_payload(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.handle_payload(event.src_path)

    def handle_payload(self, source_path):
        if not os.path.exists(source_path):
            return

        filename = os.path.basename(source_path)
        if filename.startswith("~") or filename.endswith(".tmp"):
            return

        with PROCESSING_LOCK:
            try:
                mtime = os.path.getmtime(source_path)
                size = os.path.getsize(source_path)
            except Exception:
                return

            prev = PROCESSED_ITEMS.get(filename)
            if prev and prev == (mtime, size):
                return

            # Mark processed immediately inside lock to avoid race conditions
            PROCESSED_ITEMS[filename] = (mtime, size)

            time.sleep(1)
            try:
                cur_size = os.path.getsize(source_path)
                cur_mtime = os.path.getmtime(source_path)
                PROCESSED_ITEMS[filename] = (cur_mtime, cur_size)
            except Exception:
                return

            print("\n" + "=" * 70)
            print(f"[*] NEW FILE DETECTED IN SHARE: {filename} ({cur_size} bytes)")
            print("=" * 70)

            target_local_path = os.path.join(SANDBOX_BASE, filename)

            try:
                shutil.copy2(source_path, target_local_path)
                print(f"[+] Staged to: {target_local_path}")
            except Exception as e:
                print(f"[-] Staging error: {e}")
                return

            # If incoming file is a supporting asset (.bin, .dll, .enc, etc.), do not execute directly
            if not filename.lower().endswith(".exe"):
                print(f"[*] '{filename}' is supporting asset (non-exe). Ready in sandbox.")
                return

            decoy_state = setup_all_decoys()
            notepad_proc = ensure_decoy_target_process()

            exec_start_iso = datetime.now(timezone.utc).isoformat()
            print(f"[*] Launching target ({EXECUTION_TIMEOUT}s timeout, start: {exec_start_iso})...")

            start_time = time.time()
            child_procs = []
            net_conns = []
            all_monitored_pids = set()
            proc = None

            try:
                proc = subprocess.Popen(
                    [target_local_path],
                    cwd=SANDBOX_BASE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE
                )
                all_monitored_pids.add(proc.pid)
                print(f"[+] Process started with PID: {proc.pid}")
            except Exception as e:
                print(f"[-] Execution error: {e}")

            exec_status = "UNKNOWN"

            if proc:
                while time.time() - start_time < EXECUTION_TIMEOUT:
                    ret = proc.poll()
                    if ret is not None:
                        if ret == 0:
                            exec_status = "EXITED_NORMAL (Code: 0)"
                        elif ret in (-1073741819, 3221225477):
                            exec_status = "CRASHED_OR_BLOCKED (Access Violation)"
                        elif ret == 3221226505:
                            exec_status = "CRASHED (Stack Buffer Overrun / FastFail)"
                        else:
                            exec_status = f"TERMINATED (Exit code: {ret})"
                        print(f"[*] Process terminated: {exec_status}")
                        break

                    cps = query_child_processes(proc.pid)
                    if cps:
                        for cp in cps:
                            child_procs.append(cp)
                            all_monitored_pids.add(cp.get("ProcessId"))

                    ncs = query_network_connections(list(all_monitored_pids))
                    if ncs:
                        for nc in ncs:
                            if nc not in net_conns:
                                net_conns.append(nc)

                    time.sleep(1)

                if proc.poll() is None:
                    exec_status = f"SURVIVED_TIMEOUT ({EXECUTION_TIMEOUT}s)"
                    print(f"[*] Sample survived {EXECUTION_TIMEOUT}s window.")

                # Kill process tree
                try:
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
                except Exception:
                    pass

            cleanup_decoy_target_process(notepad_proc)
            exec_end_iso = datetime.now(timezone.utc).isoformat()
            file_mods = check_all_decoy_changes(decoy_state, filename)

            payload = {
                "filename": filename,
                "execution_status": exec_status,
                "exec_start_iso": exec_start_iso,
                "exec_end_iso": exec_end_iso,
                "main_pid": proc.pid if proc else None,
                "child_processes": child_procs,
                "network_connections": net_conns,
                "decoy_file_modifications": file_mods,
                "observation_timeout_sec": EXECUTION_TIMEOUT
            }

            try:
                res = requests.post(LINUX_API_URL, json=payload, timeout=10)
                print(f"[+] Reported telemetry to Linux Wazuh listener: HTTP {res.status_code}")
            except Exception as e:
                print(f"[-] Failed to report to Linux Wazuh listener: {e}")


if __name__ == "__main__":
    print(f"[*] Wazuh Behavior Agent monitoring: {SHARED_FOLDER}")
    print(f"[*] Sandbox directory: {SANDBOX_BASE}")
    print(f"[*] Ransom decoy directory: {RANSOM_DECOY_DIR}")
    print(f"[*] Observation timeout: {EXECUTION_TIMEOUT}s")
    print(f"[*] Reporting URL: {LINUX_API_URL}")

    mount_smb_share()

    event_handler = WazuhPayloadHandler()
    observer = Observer()
    observer.schedule(event_handler, SHARED_FOLDER, recursive=False)
    observer.start()

    try:
        while True:
            # Active polling fallback: check shared folder directly every 2s
            try:
                if os.path.exists(SHARED_FOLDER):
                    for fname in os.listdir(SHARED_FOLDER):
                        fpath = os.path.join(SHARED_FOLDER, fname)
                        if os.path.isfile(fpath):
                            event_handler.handle_payload(fpath)
            except Exception:
                pass
            time.sleep(2)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
