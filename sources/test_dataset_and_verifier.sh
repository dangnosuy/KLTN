#!/usr/bin/env bash

set -eo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Credentials moved to the gitignored repo-root `.env` on 19/12/2026
# (VT_API_KEY, VMRUN_PATH, VMRUN_VMX_C1, VMRUN_SNAPSHOT_C1, VMRUN_VMX_DEFENDER,
#  VMRUN_SNAPSHOT_DEFENDER, VM_GUEST_USER, VM_GUEST_PASSWORD).
if [ -f "$SCRIPT_DIR/.env" ]; then
    ENV_FILE="$SCRIPT_DIR/.env"
    DATASET_DIR="$SCRIPT_DIR/sources/dataset"
    SHARED_INC="$SCRIPT_DIR/sources/dataset/shared"
    VERIFIER_PY="$SCRIPT_DIR/sources/verifier/verifier.py"
else
    ENV_FILE="$SCRIPT_DIR/../.env"
    DATASET_DIR="$SCRIPT_DIR/dataset"
    SHARED_INC="$SCRIPT_DIR/dataset/shared"
    VERIFIER_PY="$SCRIPT_DIR/verifier/verifier.py"
fi

BUILD_DIR="$SCRIPT_DIR/build"
STAGING_DIR="$BUILD_DIR/_staging"

mkdir -p "$BUILD_DIR" "$STAGING_DIR"

# ------------------------------------------------------------------------------
# 1. Configuration & Utilities
# ------------------------------------------------------------------------------

# Safe loggers using printf %s: strictly prevents bash escape mangling on Windows paths
# (e.g. \temp.exe becoming a TAB character, \new.exe becoming a newline, etc.)
log_info()    { printf "\033[94m[*] %s\033[0m\n" "$*"; }
log_success() { printf "\033[92m[+] %s\033[0m\n" "$*"; }
log_warn()    { printf "\033[93m[!] %s\033[0m\n" "$*"; }
log_error()   { printf "\033[91m[-] %s\033[0m\n" "$*"; }

if [ ! -f "$ENV_FILE" ]; then
    log_error "Error: Environment config file not found at $ENV_FILE"
    exit 1
fi

# Extract variables from .env file
VMRUN_PATH=$(grep '^VMRUN_PATH=' "$ENV_FILE" | cut -d'=' -f2- | tr -d '"' | tr -d "'")
VMRUN_VMX_C1=$(grep '^VMRUN_VMX_C1=' "$ENV_FILE" | cut -d'=' -f2- | tr -d '"' | tr -d "'")
VM_GUEST_USER=$(grep '^VM_GUEST_USER=' "$ENV_FILE" | cut -d'=' -f2- | tr -d '"' | tr -d "'")
VM_GUEST_PASSWORD=$(grep '^VM_GUEST_PASSWORD=' "$ENV_FILE" | cut -d'=' -f2- | tr -d '"' | tr -d "'")
VMRUN_SNAPSHOT_C1=$(grep '^VMRUN_SNAPSHOT_C1=' "$ENV_FILE" | cut -d'=' -f2- | tr -d '"' | tr -d "'")

# Convert WSL paths to Windows paths safely (handles WSL virtual fs like /tmp)
stage_for_vmrun() {
    local src="$1"
    if [ ! -e "$src" ]; then
        log_error "Host path does not exist: $src" >&2
        return 1
    fi
    local abs_src
    abs_src=$(readlink -f "$src")

    # If already on a Windows-mounted partition (/mnt/c, /mnt/d, etc.)
    if [[ "$abs_src" == /mnt/* ]]; then
        wslpath -w "$abs_src"
    else
        # WSL-internal filesystem (/tmp, /home, etc.): Stage to BUILD_DIR on drive D:
        local base
        base=$(basename "$abs_src")
        local staged="$STAGING_DIR/staged_${base}"
        cp -f "$abs_src" "$staged"
        wslpath -w "$staged"
    fi
}

vmrun_cmd() {
    local cmd="$1"
    shift
    "$VMRUN_PATH" -T ws -gu "$VM_GUEST_USER" -gp "$VM_GUEST_PASSWORD" "$cmd" "$VMRUN_VMX_C1" "$@"
}

# Local headers actually included by the source. Shared headers carry API
# names (wininet/advapi32/…) that drive library auto-detection, so the
# detection pass must see their text too, not just the .c file.
local_includes() {
    local src="$1"
    local inc inc_path dir
    [ -f "$src" ] || return 0
    dir=$(dirname "$src")
    grep -oE '^[[:space:]]*#[[:space:]]*include[[:space:]]*"[^"]+"' "$src" 2>/dev/null \
        | sed 's/.*"\(.*\)"/\1/' | sort -u | while read -r inc; do
            inc_path=""
            if [ -f "$dir/$inc" ]; then
                inc_path="$dir/$inc"
            elif [ -f "$SHARED_INC/$inc" ]; then
                inc_path="$SHARED_INC/$inc"
            fi
            [ -n "$inc_path" ] && echo "$inc_path"
        done
}

# Auto-detect required libraries based on source content (+ local headers)
detect_libraries() {
    local src="$1"
    local libs="-lkernel32"
    local content incfile

    content=$(cat "$src" 2>/dev/null)
    for incfile in $(local_includes "$src"); do
        content="$content
$(cat "$incfile")"
    done

    if [ -n "$content" ]; then
        if echo "$content" | grep -qE "InternetOpen|wininet\.h"; then libs="$libs -lwininet"; fi
        if echo "$content" | grep -qE "WinHttpOpen|winhttp\.h"; then libs="$libs -lwinhttp"; fi
        if echo "$content" | grep -qE "WSAStartup|socket\(|winsock2\.h"; then libs="$libs -lws2_32"; fi
        if echo "$content" | grep -qE "GetAdaptersInfo|iphlpapi\.h"; then libs="$libs -liphlpapi"; fi
        if echo "$content" | grep -qE "EnumProcesses|psapi\.h"; then libs="$libs -lpsapi"; fi
        if echo "$content" | grep -qE "NetUserEnum|NetLocalGroup|lm\.h"; then libs="$libs -lnetapi32"; fi
        if echo "$content" | grep -qE "CryptAcquireContext|RegOpenKey|RegCreateKey|RegSetValue|advapi32"; then libs="$libs -ladvapi32"; fi
        if echo "$content" | grep -qE "CoCreateInstance|CLSID"; then libs="$libs -lole32 -loleaut32"; fi
        if echo "$content" | grep -qE "ShellExecute"; then libs="$libs -lshell32"; fi
    else
        case "$src" in
            *g5_*) libs="-lkernel32 -lpsapi -liphlpapi -lnetapi32 -ladvapi32" ;;
            *g6_01*|*g6_02*) libs="-lwininet" ;;
            *g6_03*) libs="-lwinhttp" ;;
            *g6_04*|*g6_12*) libs="-lws2_32" ;;
            *g7_04*) libs="-ladvapi32" ;;
            *g2_*) libs="-lkernel32 -ladvapi32 -lole32 -lshell32" ;;
            *) libs="-lkernel32" ;;
        esac
    fi
    echo "$libs"
}

# Extract standardized sample ID (handles multi-file directories like g2_02_dll_search_order)
get_sample_id() {
    local file_path="$1"
    local fname
    fname=$(basename "$file_path" .c)
    if [ "$fname" = "injector" ] || [ "$fname" = "main" ]; then
        local pdir
        pdir=$(basename "$(dirname "$file_path")")
        if [[ "$pdir" == g*_* ]]; then
            echo "$pdir"
            return 0
        fi
    fi
    echo "$fname"
}

# Retrieve all executable sample C files in a group directory (including multi-file subdirs)
get_group_samples() {
    local grp_dir="$1"
    local -a samples=()

    # 1. Direct .c files (excluding companion files like evil.c)
    for f in "$grp_dir"/*.c; do
        [ -f "$f" ] || continue
        [[ "$(basename "$f")" == "evil.c" ]] && continue
        samples+=("$f")
    done

    # 2. Subdirectories containing injector.c or main.c
    for d in "$grp_dir"/*/; do
        [ -d "$d" ] || continue
        d="${d%/}"
        if [ -f "$d/injector.c" ]; then
            samples+=("$d/injector.c")
        elif [ -f "$d/main.c" ]; then
            samples+=("$d/main.c")
        fi
    done

    # Output sorted list
    if [ ${#samples[@]} -gt 0 ]; then
        printf '%s\n' "${samples[@]}" | sort
    fi
}

# Find C file by name, path, or directory
resolve_source_file() {
    local target="$1"
    target="${target%/}"

    # 1. Direct directory path: check for multi-file entrypoints
    if [ -d "$target" ]; then
        if [ -f "$target/injector.c" ]; then
            echo "$target/injector.c"
            return 0
        elif [ -f "$target/main.c" ]; then
            echo "$target/main.c"
            return 0
        else
            local any_c
            any_c=$(find "$target" -maxdepth 1 -type f -name "*.c" ! -name "evil.c" 2>/dev/null | head -n 1)
            if [ -n "$any_c" ]; then
                echo "$any_c"
                return 0
            fi
        fi
    fi

    # 2. Direct file path
    if [ -f "$target" ]; then
        echo "$target"
        return 0
    fi

    # 3. Match multi-file sample directory by name or pattern inside dataset dirs
    local dir_found
    dir_found=$(find "$DATASET_DIR" sources/dataset dataset -maxdepth 2 -type d -name "${target}" 2>/dev/null | head -n 1)
    if [ -z "$dir_found" ]; then
        dir_found=$(find "$DATASET_DIR" sources/dataset dataset -maxdepth 2 -type d -name "*${target}*" 2>/dev/null | head -n 1)
    fi

    if [ -n "$dir_found" ] && [ -d "$dir_found" ]; then
        if [ -f "$dir_found/injector.c" ]; then
            echo "$dir_found/injector.c"
            return 0
        elif [ -f "$dir_found/main.c" ]; then
            echo "$dir_found/main.c"
            return 0
        fi
    fi

    # 4. Search in dataset directories for .c file
    local found
    found=$(find "$DATASET_DIR" sources/dataset dataset -type f -name "${target}" 2>/dev/null | head -n 1)
    if [ -n "$found" ]; then
        echo "$found"
        return 0
    fi
    found=$(find "$DATASET_DIR" sources/dataset dataset -type f -name "${target}.c" 2>/dev/null | head -n 1)
    if [ -n "$found" ]; then
        echo "$found"
        return 0
    fi
    found=$(find "$DATASET_DIR" sources/dataset dataset -type f -name "*${target}*.c" ! -name "evil.c" 2>/dev/null | head -n 1)
    if [ -n "$found" ]; then
        echo "$found"
        return 0
    fi

    return 1
}

# Normalize guest path: prepend C:\C1_Sandbox\ if bare filename
normalize_guest_path() {
    local p="$1"
    # Convert any forward slashes to backslashes for Windows guest
    p="${p//\//\\}"
    if [[ "$p" == *':'* ]] || [[ "$p" == \\* ]]; then
        printf '%s\n' "$p"
    else
        printf 'C:\\C1_Sandbox\\%s\n' "$p"
    fi
}

# ------------------------------------------------------------------------------
# 2. Subcommands
# ------------------------------------------------------------------------------

# --- Action: Compile ---
cmd_compile() {
    local target="${1:-}"
    local custom_out="${2:-}"
    local extra_flags=""
    # Only shift and collect extra_flags if more than 2 args were provided.
    # Using `shift 2 || true` is unsafe: when $# < 2, bash does NOT shift but
    # `|| true` swallows the error, leaving $* intact and polluting extra_flags.
    if [ "$#" -gt 2 ]; then
        shift 2
        extra_flags="$*"
    fi

    if [ -z "$target" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh compile <source_c_path_or_sample_name> [output_exe_path] [extra_flags]"
        exit 1
    fi

    local c_file
    c_file=$(resolve_source_file "$target") || {
        log_error "Source file not found for: '$target'"
        exit 1
    }

    local sid
    sid=$(get_sample_id "$c_file")
    local out_exe
    if [ -n "$custom_out" ]; then
        out_exe="$custom_out"
    else
        out_exe="$BUILD_DIR/${sid}.exe"
    fi
    mkdir -p "$(dirname "$out_exe")"

    local auto_libs
    auto_libs=$(detect_libraries "$c_file")

    log_info "Compiling $c_file -> $out_exe"
    printf "    Libs: %s %s\n" "$auto_libs" "$extra_flags"

    local t0
    t0=$(date +%s%N)

    if x86_64-w64-mingw32-gcc -O2 -I "$SHARED_INC" "$c_file" -o "$out_exe" $auto_libs -s -Wl,--strip-all -Wl,--no-insert-timestamp $extra_flags; then
        local t1
        t1=$(date +%s%N)
        local ms=$(( (t1 - t0) / 1000000 ))
        log_success "Compilation succeeded in ${ms}ms: $out_exe"
        echo "$out_exe"
        return 0
    else
        log_error "Compilation FAILED for $c_file"
        return 1
    fi
}

# --- Action: Push (Host -> Guest) ---
cmd_push() {
    local host_src="$1"
    local guest_dst="$2"

    if [ -z "$host_src" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh push <host_file_path> [guest_file_path]"
        return 1
    fi

    if [ -z "$guest_dst" ]; then
        guest_dst="C:\\C1_Sandbox\\$(basename "$host_src")"
    else
        guest_dst=$(normalize_guest_path "$guest_dst")
    fi

    local win_host_src
    win_host_src=$(stage_for_vmrun "$host_src")

    log_info "Copying Host [$host_src] -> Guest [$guest_dst]..."
    vmrun_cmd deleteFileInGuest "$guest_dst" >/dev/null 2>&1 || true
    if vmrun_cmd CopyFileFromHostToGuest "$win_host_src" "$guest_dst"; then
        log_success "Push successful: $guest_dst"
        return 0
    else
        log_error "Push FAILED"
        return 1
    fi
}

# --- Action: Pull (Guest -> Host) ---
cmd_pull() {
    local guest_src="$1"
    local host_dst="$2"

    if [ -z "$guest_src" ] || [ "$guest_src" = "proof" ]; then
        guest_src="C:\\C1_Sandbox\\c1_proof.txt"
    else
        guest_src=$(normalize_guest_path "$guest_src")
    fi

    # Extract filename from Windows path: take everything after the last backslash.
    # Cannot use bash `basename` here because bash treats '/' not '\' as separator.
    local guest_filename="${guest_src##*\\}"

    if [ -z "$host_dst" ]; then
        host_dst="$BUILD_DIR/$guest_filename"
    fi

    mkdir -p "$(dirname "$host_dst")"

    # vmrun.exe is a Windows PE binary. It can READ from \\wsl$\... (WSL internal FS)
    # but CANNOT WRITE to it. So we must stage the pulled file into a real Windows path
    # (C:\Windows\Temp) which vmrun.exe always has write access to, then cp it via WSL.
    local win_temp="C:\\Windows\\Temp\\vmrunpull_${guest_filename}"
    local wsl_temp
    wsl_temp=$(wslpath -u "$win_temp")
    rm -f "$wsl_temp"

    log_info "Copying Guest [$guest_src] -> Host [$host_dst]..."
    if vmrun_cmd CopyFileFromGuestToHost "$guest_src" "$win_temp"; then
        cp -f "$wsl_temp" "$host_dst"
        rm -f "$wsl_temp"
        log_success "Pull successful: $host_dst"
        if [ -s "$host_dst" ]; then
            printf "[+] Content: \033[96m%s\033[0m\n" "$(tr -d '\r' < "$host_dst")"
        fi
    else
        log_error "Pull FAILED (File may not exist in Guest: $guest_src)"
        return 1
    fi
}

# --- Action: Delete in Guest ---
cmd_del() {
    local guest_file="$1"
    if [ -z "$guest_file" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh del <guest_file_path_or_name>"
        return 1
    fi
    guest_file=$(normalize_guest_path "$guest_file")
    log_info "Deleting in Guest: $guest_file..."
    if vmrun_cmd deleteFileInGuest "$guest_file"; then
        log_success "Deleted successfully."
    else
        log_warn "Delete command returned non-zero (file may not exist)"
    fi
}

# --- Action: Run in Guest ---
cmd_run() {
    local guest_exe="$1"
    shift || true
    local args="$*"

    if [ -z "$guest_exe" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh run <guest_exe_name_or_path> [args...]"
        return 1
    fi
    guest_exe=$(normalize_guest_path "$guest_exe")

    log_info "Executing in Guest: $guest_exe $args"
    if vmrun_cmd runProgramInGuest -noWait "$guest_exe" $args; then
        log_success "Process triggered in Guest VM."
    else
        log_error "Failed to execute program in Guest."
        return 1
    fi
}

# --- Clean effect-layer artifacts in the guest (clean-before-run) ---
# Effect primitives leave state outside C:\C1_Sandbox (staged payloads under
# %APPDATA%, findings/dump files under %TEMP%, HKCU Run masquerades). vmrun
# runs as the guest user, so cmd.exe expands %APPDATA%/%TEMP% correctly.
clean_effect_artifacts() {
    local cmd_line
    cmd_line='del /f /q "%APPDATA%\C1Stage\*.*" & rmdir /q "%APPDATA%\C1Stage" & del /f /q "%TEMP%\c1_findings_*.txt" "%TEMP%\~ls*.dmp" "C:\C1_Sandbox\c1_effect.txt" & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v OneDriveUpdater /f & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v MicrosoftEdgeUpdate /f & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v IntelGfxTray /f & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v ChromeCoreUpdater /f & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v OneDriveWebUpdater /f & reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v EdgeProfileUpdater /f & exit 0'
    vmrun_cmd runProgramInGuest -noWait "C:\\Windows\\System32\\cmd.exe" "/c $cmd_line" >/dev/null 2>&1 || true
}

# --- Action: Verify Proof ---
cmd_verify() {
    local expected_id="$1"
    local proof_file="$2"
    local effect_file="$3"

    if [ -z "$expected_id" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh verify <expected_sample_id> [proof_file_path] [effect_file_path]"
        return 1
    fi

    # If no proof file specified, pull directly from VM
    if [ -z "$proof_file" ]; then
        proof_file="$BUILD_DIR/c1_proof.txt"
        log_info "Pulling fresh proof from Guest VM..."
        cmd_pull "C:\\C1_Sandbox\\c1_proof.txt" "$proof_file" >/dev/null || {
            log_error "UNDETERMINED: Could not retrieve proof from Guest VM."
            return 1
        }
    fi

    if [ ! -s "$proof_file" ]; then
        log_error "UNDETERMINED: Proof file is missing or empty ($proof_file)"
        return 1
    fi

    if [ -f "$VERIFIER_PY" ]; then
        local manifest="$SCRIPT_DIR/config/c1_effects.json"
        local verify_args=(--proof "$proof_file" --sample "$expected_id")
        if [ -f "$manifest" ]; then
            # The per-group effect gate is always active when a manifest exists;
            # a missing receipt for a g1–g6 sample then yields UNDETERMINED.
            verify_args+=(--manifest "$manifest")
            if [ -n "$effect_file" ] && [ -f "$effect_file" ]; then
                verify_args+=(--effects "$effect_file")
            fi
        fi
        python3 "$VERIFIER_PY" "${verify_args[@]}"
        return $?
    fi

    local raw_line
    raw_line=$(tr -d '\r' < "$proof_file" | grep -v '^[[:space:]]*$' | tail -n 1)

    python3 - << EOF
import sys, zlib, time

line = """$raw_line""".strip()
parts = line.split("|")
if len(parts) != 4:
    print(f"\033[91m[!] Format error: '{line}' does not have 4 pipe-delimited fields\033[0m")
    sys.exit(1)

sid, tech, ts_str, chk_hex = parts
expected_id = "$expected_id"

if sid != expected_id and expected_id != "any":
    print(f"\033[91m[!] ID Mismatch: expected '{expected_id}', got '{sid}'\033[0m")
    sys.exit(1)

try:
    ts = int(ts_str)
except ValueError:
    print(f"\033[91m[!] Invalid timestamp integer: {ts_str}\033[0m")
    sys.exit(1)

# Verify CRC32
chk_input = f"{sid}|{ts_str}".encode("utf-8")
expected_crc = zlib.crc32(chk_input) & 0xFFFFFFFF
try:
    actual_crc = int(chk_hex, 16)
except ValueError:
    print(f"\033[91m[!] Invalid checksum hex: {chk_hex}\033[0m")
    sys.exit(1)

if ts != 0 and actual_crc != expected_crc:
    print(f"\033[91m[!] CRC32 Mismatch: expected {expected_crc:08x}, got {chk_hex}\033[0m")
    sys.exit(1)

now = int(time.time())
print("\033[92m======================================================================\033[0m")
print("  [PASSED_TEST] C1 Behavior Proof Verified Successfully!")
print(f"  Sample ID : {sid}")
print(f"  Technique : {tech}")
print(f"  Timestamp : {ts} (age: {now - ts}s)")
print(f"  Checksum  : {chk_hex} (CRC32 Validated)")
print("\033[92m======================================================================\033[0m")
sys.exit(0)
EOF
}

# --- Action: Test Single File End-to-End ---
cmd_test() {
    local target="$1"
    local custom_out="$2"

    if [ -z "$target" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh test <source_c_path_or_sample_name> [custom_output_exe]"
        exit 1
    fi

    local c_file
    c_file=$(resolve_source_file "$target") || {
        log_error "Source file not found for: '$target'"
        exit 1
    }

    local sid
    sid=$(get_sample_id "$c_file")
    local out_exe
    if [ -n "$custom_out" ]; then
        out_exe="$custom_out"
    else
        out_exe="$BUILD_DIR/${sid}.exe"
    fi
    local local_proof="$BUILD_DIR/${sid}_proof.txt"
    local local_effect="$BUILD_DIR/${sid}_effect.txt"

    printf "\033[1;36m>>> [TESTING SAMPLE] %s (%s) <<<\033[0m\n" "$sid" "$c_file"

    # 1. Compile
    log_info "[1/6] Compiling..."
    if ! cmd_compile "$c_file" "$out_exe" >/dev/null; then
        log_error "BUILD_FAIL: Compilation failed for $c_file"
        return 1
    fi

    # 2. Push
    log_info "[2/6] Deploying to Guest VM..."
    if ! cmd_push "$out_exe" "C:\\C1_Sandbox\\${sid}.exe" >/dev/null; then
        log_error "UNDETERMINED: Deploy to Guest VM failed"
        return 1
    fi

    # 3. Clean old proof + effect-layer artifacts in guest
    cmd_del "C:\\C1_Sandbox\\c1_proof.txt" >/dev/null 2>&1 || true
    clean_effect_artifacts

    # 4. Run
    log_info "[3/6] Executing inside Guest VM..."
    if ! cmd_run "C:\\C1_Sandbox\\${sid}.exe" >/dev/null; then
        log_error "UNDETERMINED: Failed to trigger execution in Guest VM"
        return 1
    fi

    # 5. Poll proof (then give the effect receipt a short grace period)
    log_info "[4/6] Polling proof marker..."
    rm -f "$local_proof" "$local_effect"
    local ready=0
    for _ in {1..10}; do
        sleep 0.5
        if cmd_pull "C:\\C1_Sandbox\\c1_proof.txt" "$local_proof" >/dev/null 2>&1; then
            if [ -s "$local_proof" ]; then
                ready=1
                break
            fi
        fi
    done

    if [ "$ready" -eq 1 ]; then
        # The effect receipt is flushed right after the proof; retry briefly.
        for _ in {1..4}; do
            if cmd_pull "C:\\C1_Sandbox\\c1_effect.txt" "$local_effect" >/dev/null 2>&1 && [ -s "$local_effect" ]; then
                break
            fi
            sleep 0.5
        done
    fi

    # Cleanup in Guest
    cmd_del "C:\\C1_Sandbox\\${sid}.exe" >/dev/null 2>&1 || true
    cmd_del "C:\\C1_Sandbox\\c1_proof.txt" >/dev/null 2>&1 || true
    cmd_del "C:\\C1_Sandbox\\c1_effect.txt" >/dev/null 2>&1 || true

    # 6. Verify
    log_info "[5/6] Asserting Proof..."
    if [ "$ready" -eq 1 ]; then
        cmd_verify "$sid" "$local_proof" "$local_effect"
        return $?
    else
        log_warn "======================================================================"
        log_warn "  [UNDETERMINED] Execution timed out or crashed without generating proof."
        log_warn "======================================================================"
        return 1
    fi
}

# --- Action: Revert VM ---
cmd_revert() {
    local snap="${1:-$VMRUN_SNAPSHOT_C1}"
    log_warn "Reverting VM to live snapshot '$snap'..."
    local t0
    t0=$(date +%s%N)
    "$VMRUN_PATH" -T ws revertToSnapshot "$VMRUN_VMX_C1" "$snap"
    local t1
    t1=$(date +%s%N)
    local ms=$(( (t1 - t0) / 1000000 ))
    log_success "VM reverted successfully in ${ms}ms!"
}

# --- Action: Clean VM Sandbox ---
cmd_clean() {
    log_info "Cleaning C:\\C1_Sandbox\\ inside Guest VM..."
    vmrun_cmd runProgramInGuest -noWait "cmd.exe" "/c del /f /q C:\\C1_Sandbox\\*" >/dev/null 2>&1 || true
    rm -rf "$STAGING_DIR"/*
    log_success "Sandbox and host staging cleaned."
}

# --- Action: Status ---
cmd_status() {
    echo "======================================================================"
    echo "  DATASET & VERIFIER PIPELINE STATUS & ENVIRONMENT"
    echo "======================================================================"
    echo "VMRUN_PATH : $VMRUN_PATH"
    echo "VMX        : $VMRUN_VMX_C1"
    echo "Guest User : $VM_GUEST_USER"
    echo "Snapshot   : $VMRUN_SNAPSHOT_C1"
    echo "Build Dir  : $BUILD_DIR"
    echo "Staging    : $STAGING_DIR"
    echo "----------------------------------------------------------------------"
    echo "[*] Running VMs:"
    "$VMRUN_PATH" -T ws list || true
}

# --- Action: Group / All (Native Batch Runner) ---
cmd_group() {
    local grp="$1"
    if [ -z "$grp" ]; then
        echo "Usage: ./test_dataset_and_verifier.sh group <group_folder_name> (e.g. g7_benign_controls)"
        return 1
    fi

    local target_dir=""
    if [ -d "$DATASET_DIR/$grp" ]; then
        target_dir="$DATASET_DIR/$grp"
    else
        target_dir=$(find "$DATASET_DIR" -maxdepth 1 -type d -name "*${grp}*" 2>/dev/null | head -n 1)
    fi

    if [ -z "$target_dir" ] || [ ! -d "$target_dir" ]; then
        log_error "Group directory not found for: '$grp'"
        return 1
    fi

    local grp_name
    grp_name=$(basename "$target_dir")

    echo "======================================================================"
    printf "\033[1;36m  RUNNING BENCHMARK ON GROUP: %s\033[0m\n" "$grp_name"
    echo "======================================================================"

    local total=0
    local passed=0
    local failed=0
    local -a failed_list=()

    local sample_files=()
    while IFS= read -r item; do
        [ -n "$item" ] && sample_files+=("$item")
    done <<< "$(get_group_samples "$target_dir")"

    for c_file in "${sample_files[@]}"; do
        total=$((total + 1))
        local sid
        sid=$(get_sample_id "$c_file")
        printf "\n----------------------------------------------------------------------\n"
        printf "\033[1;33m[%d] Testing: %s\033[0m\n" "$total" "$sid"
        printf -- "----------------------------------------------------------------------\n"

        if cmd_test "$c_file"; then
            passed=$((passed + 1))
        else
            failed=$((failed + 1))
            failed_list+=("$sid")
        fi
    done

    echo ""
    echo "======================================================================"
    printf "\033[1;36m  GROUP BENCHMARK SUMMARY: %s\033[0m\n" "$grp_name"
    echo "======================================================================"
    printf "  TOTAL TESTED : %d\n" "$total"
    printf "  PASSED       : \033[92m%d\033[0m\n" "$passed"
    printf "  FAILED       : \033[91m%d\033[0m\n" "$failed"
    if [ "$failed" -gt 0 ]; then
        printf "  FAILED SAMPLES: %s\n" "${failed_list[*]}"
    fi
    echo "======================================================================"
    [ "$failed" -eq 0 ]
}

cmd_all() {
    echo "======================================================================"
    printf "\033[1;36m  RUNNING FULL DATASET BENCHMARK (ALL 35 SAMPLES)\033[0m\n"
    echo "======================================================================"

    local grand_total=0
    local grand_passed=0
    local grand_failed=0
    local -a all_failed=()

    for grp_dir in "$DATASET_DIR"/g*; do
        [ -d "$grp_dir" ] || continue
        local grp_name
        grp_name=$(basename "$grp_dir")

        local sample_files=()
        while IFS= read -r item; do
            [ -n "$item" ] && sample_files+=("$item")
        done <<< "$(get_group_samples "$grp_dir")"

        for c_file in "${sample_files[@]}"; do
            grand_total=$((grand_total + 1))
            local sid
            sid=$(get_sample_id "$c_file")
            printf "\n----------------------------------------------------------------------\n"
            printf "\033[1;33m[%d] Group: %s | Sample: %s\033[0m\n" "$grand_total" "$grp_name" "$sid"
            printf -- "----------------------------------------------------------------------\n"

            if cmd_test "$c_file"; then
                grand_passed=$((grand_passed + 1))
            else
                grand_failed=$((grand_failed + 1))
                all_failed+=("$sid")
            fi
        done
    done

    echo ""
    echo "======================================================================"
    printf "\033[1;36m  FULL DATASET BENCHMARK SUMMARY (ALL 35 SAMPLES)\033[0m\n"
    echo "======================================================================"
    printf "  TOTAL SAMPLES: %d\n" "$grand_total"
    printf "  PASSED       : \033[92m%d\033[0m\n" "$grand_passed"
    printf "  FAILED       : \033[91m%d\033[0m\n" "$grand_failed"
    if [ "$grand_failed" -gt 0 ]; then
        printf "  FAILED SAMPLES: %s\n" "${all_failed[*]}"
    fi
    echo "======================================================================"
    [ "$grand_failed" -eq 0 ]
}

# ------------------------------------------------------------------------------
# Dispatcher
# ------------------------------------------------------------------------------
case "$1" in
    test)
        shift
        cmd_test "$@"
        ;;
    compile|build)
        shift
        cmd_compile "$@"
        ;;
    push)
        shift
        cmd_push "$@"
        ;;
    pull)
        shift
        cmd_pull "$@"
        ;;
    del|rm)
        shift
        cmd_del "$@"
        ;;
    run|exec)
        shift
        cmd_run "$@"
        ;;
    verify)
        shift
        cmd_verify "$@"
        ;;
    revert)
        shift
        cmd_revert "$@"
        ;;
    clean)
        cmd_clean
        ;;
    status)
        cmd_status
        ;;
    group)
        shift
        cmd_group "$@"
        ;;
    all)
        cmd_all
        ;;
    help|--help|-h|"")
        cat << 'EOF'
==============================================================================
  test_dataset_and_verifier.sh - Advanced In-Loop Behavior Verifier CLI
==============================================================================
Usage:
  ./test_dataset_and_verifier.sh <command> [arguments...]

Execution & Testing:
  test <sample|file_path> [out_exe]   End-to-end test (compile -> push -> run -> pull -> verify -> clean)
  compile <sample|path> [out_exe]     Cross-compile sample (auto-detects Win32 libs)
  run <exe_name|guest_path> [args]    Run program inside Guest VM (non-blocking)
  verify <sample_id> [proof_file]     Verify C1 Proof marker (CRC32 + Timestamp)

File Operations (Handles /tmp & WSL paths automatically):
  push <host_path> [guest_path]       Copy file from Host (WSL) -> Guest VM
  pull [guest_path] [host_path]       Copy file from Guest VM -> Host (WSL)
  del <guest_path_or_name>            Delete file inside Guest VM

Batch Benchmarking:
  group <group_folder_name>           Run automated benchmark on a group (e.g. g7_benign_controls)
  all                                 Run automated benchmark on all 35 dataset samples

VM Lifecycle:
  revert [snapshot_name]              Fast revert VM to clean live snapshot
  clean                               Purge all files in C:\C1_Sandbox\
  status                              Check vmrun and running VMs status
==============================================================================
Examples:
  ./test_dataset_and_verifier.sh test g7_01_file_crud
  ./test_dataset_and_verifier.sh test sources/dataset/g1_process_injection/g1_01_local_thread.c
  ./test_dataset_and_verifier.sh compile /tmp/my_test.c ./build/my_test.exe
  ./test_dataset_and_verifier.sh push ./build/my_test.exe C:\C1_Sandbox\my_test.exe
  ./test_dataset_and_verifier.sh run my_test.exe
  ./test_dataset_and_verifier.sh pull proof ./build/downloaded_proof.txt
  ./test_dataset_and_verifier.sh verify g7_01_file_crud ./build/downloaded_proof.txt
  ./test_dataset_and_verifier.sh revert
==============================================================================
EOF
        ;;
    *)
        log_error "Unknown command: '$1'"
        echo "Run './test_dataset_and_verifier.sh help' for usage."
        exit 1
        ;;
esac
