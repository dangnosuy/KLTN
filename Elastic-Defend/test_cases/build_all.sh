#!/usr/bin/env bash
set -e

SRC_DIR="/home/dangnosuy/Documents/UIT/KLTN/Elastic-Defend/test_cases/src"
BUILD_DIR="/home/dangnosuy/Documents/UIT/KLTN/Elastic-Defend/test_cases/build"
CC="x86_64-w64-mingw32-gcc"

mkdir -p "$BUILD_DIR"

echo "[*] Compiling Elastic Defend Test Cases Suite..."

# TC01: Classic Remote Process Injection
echo "  [+] Building TC01 (CRT Injection)..."
$CC -O2 "$SRC_DIR/tc01_crt_inject.c" -o "$BUILD_DIR/tc01_crt_inject.exe" -s

# TC02: DLL Injection (Build DLL + Loader)
echo "  [+] Building TC02 (DLL Injection: evil.dll + tc02_dll_inject.exe)..."
$CC -shared -O2 "$SRC_DIR/evil_dll.c" -o "$BUILD_DIR/evil.dll" -s
$CC -O2 "$SRC_DIR/tc02_dll_inject.c" -o "$BUILD_DIR/tc02_dll_inject.exe" -s

# TC03: DLL Side-Loading (Build version.dll + tc03_dll_sideload.exe)
echo "  [+] Building TC03 (DLL Side-Loading: version.dll + tc03_dll_sideload.exe)..."
$CC -shared -O2 "$SRC_DIR/version_sideload.c" -o "$BUILD_DIR/version.dll" -s
$CC -O2 "$SRC_DIR/tc03_dll_sideload.c" -o "$BUILD_DIR/tc03_dll_sideload.exe" -s

# TC04: Early Bird QueueUserAPC Injection
echo "  [+] Building TC04 (Early Bird APC)..."
$CC -O2 "$SRC_DIR/tc04_apc_inject.c" -o "$BUILD_DIR/tc04_apc_inject.exe" -s

# TC05: Module Stomping
echo "  [+] Building TC05 (Module Stomping)..."
$CC -O2 "$SRC_DIR/tc05_module_stomp.c" -o "$BUILD_DIR/tc05_module_stomp.exe" -s

# TC06: In-Memory Ransomware Activity Simulator
echo "  [+] Building TC06 (Ransomware Simulator)..."
$CC -O2 "$SRC_DIR/tc06_ransom_sim.c" -o "$BUILD_DIR/tc06_ransom_sim.exe" -s

echo "[+] All test cases compiled successfully into $BUILD_DIR:"
ls -lh "$BUILD_DIR"
