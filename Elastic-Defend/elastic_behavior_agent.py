import os
import shutil
import time
import subprocess
import requests
from datetime import datetime, timezone
from watchdog.observers.polling import PollingObserver as Observer
from watchdog.events import FileSystemEventHandler

# --- CONFIGURATION ---
SHARED_FOLDER = r"\\192.168.183.1\shared_payloads"
SANDBOX_BASE = r"C:\Elastic_Testing"
LINUX_API_URL = "http://192.168.183.1:8002/elastic_behavior_report"
EXECUTION_TIMEOUT = 20  # Seconds to let the malware run

os.makedirs(SANDBOX_BASE, exist_ok=True)
PROCESSED_RECENT = {}


def setup_decoy_files(sandbox_path):
    """Seed sandbox root with decoy files to detect ransomware/wiper behavior."""
    decoys = {
        "decoy_financial.xlsx": b"SAMPLE_EXCEL_FINANCIAL_REPORTS_CONTENT_2026",
        "decoy_passwords.txt": b"admin:SuperSecretPassword123!\nsystem:InternalPass2026",
        "decoy_photo.jpg": b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01\x01\x01\x00H\x00H\x00\x00FAKE_JPEG_IMAGE_DATA",
        "decoy_contract.docx": b"PK\x03\x04CONFIDENTIAL_BUSINESS_CONTRACT_DATA_BENIGN"
    }
    initial_state = {}
    for name, content in decoys.items():
        fpath = os.path.join(sandbox_path, name)
        if not os.path.exists(fpath):
            with open(fpath, "wb") as f:
                f.write(content)
        initial_state[name] = {"size": os.path.getsize(fpath), "mtime": os.path.getmtime(fpath)}
    return initial_state


def check_decoy_changes(sandbox_path, initial_state, payload_filename):
    """Check if decoy files were modified, encrypted, renamed, or deleted."""
    created = []
    modified = []
    deleted = []

    try:
        current_files = set(os.listdir(sandbox_path))
    except Exception:
        current_files = set()
    initial_files = set(initial_state.keys())

    for orig in initial_files:
        if orig not in current_files:
            deleted.append(orig)
        else:
            orig_path = os.path.join(sandbox_path, orig)
            try:
                cur_size = os.path.getsize(orig_path)
                cur_mtime = os.path.getmtime(orig_path)
                if cur_size != initial_state[orig]["size"] or cur_mtime != initial_state[orig]["mtime"]:
                    modified.append(orig)
            except Exception:
                pass

    for f in current_files:
        if f != payload_filename and f not in initial_files:
            created.append(f)

    return {"created": created, "modified": modified, "deleted": deleted}


def query_child_processes(parent_pid):
    """Query child processes spawned by target."""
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
    """Query outbound network connections established by monitored processes."""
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


class ElasticPayloadHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return

        source_path = event.src_path
        filename = os.path.basename(source_path)

        if filename.startswith("~") or filename.endswith(".tmp"):
            return

        now = time.time()
        if filename in PROCESSED_RECENT and (now - PROCESSED_RECENT[filename]) < 10:
            return
        PROCESSED_RECENT[filename] = now

        print("\n" + "=" * 70)
        print(f"[*] NEW FILE DETECTED IN SHARE: {filename}")
        print("=" * 70)
        time.sleep(1)

        # Copy straight into C:\Elastic_Testing (no subfolders)
        target_local_path = os.path.join(SANDBOX_BASE, filename)

        try:
            shutil.copy2(source_path, target_local_path)
            print(f"[+] Staged directly to: {target_local_path}")
        except Exception as e:
            print(f"[-] Staging error: {e}")
            return

        # If incoming file is a supporting file (.bin, .dll, .txt, .json, etc.), skip execution
        if not filename.lower().endswith(".exe"):
            print(f"[*] '{filename}' is a supporting asset (non-exe). Staged and ready for loader.")
            return

        decoy_state = setup_decoy_files(SANDBOX_BASE)
        print(f"[+] Decoy files ready in {SANDBOX_BASE}.")

        # Exact UTC execution window for SIEM correlation
        exec_start_iso = datetime.now(timezone.utc).isoformat()
        print(f"[*] Launching target ({EXECUTION_TIMEOUT}s timeout, window start: {exec_start_iso})...")

        start_time = time.time()
        child_procs = []
        net_conns = []
        all_monitored_pids = set()
        proc = None

        try:
            # Working directory is C:\Elastic_Testing so relative DLL/bin loads resolve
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
                    print(f"[*] Process terminated early: {exec_status}")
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
                print(f"[*] Sample survived {EXECUTION_TIMEOUT}s observation window.")

            # Kill process tree after observation
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
            except Exception:
                pass

        exec_end_iso = datetime.now(timezone.utc).isoformat()
        file_mods = check_decoy_changes(SANDBOX_BASE, decoy_state, filename)

        # Dispatch metadata to Linux Host listener (Port 8002)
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
            print(f"[+] Reported execution metadata to Linux listener: HTTP {res.status_code}")
        except Exception as e:
            print(f"[-] Failed to report to Linux listener: {e}")

        # NO AUTO-CLEANUP: Files are retained in C:\Elastic_Testing for user manual inspection


if __name__ == "__main__":
    print(f"[*] Elastic Behavior Watcher monitoring: {SHARED_FOLDER}")
    print(f"[*] Target Directory (Flat, no subfolders): {SANDBOX_BASE}")
    print(f"[*] Observation timeout: {EXECUTION_TIMEOUT}s")
    print(f"[*] Retention: Auto-cleanup disabled (Manual cleanup by user)")
    print(f"[*] Reporting endpoint: {LINUX_API_URL}")

    event_handler = ElasticPayloadHandler()
    observer = Observer()
    observer.schedule(event_handler, SHARED_FOLDER, recursive=False)
    observer.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
