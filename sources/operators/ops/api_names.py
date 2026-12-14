"""Win32 APIs observed in the 35-sample corpus, grouped by owning DLL.

Generated once from the import tables of the reference build
(``x86_64-w64-mingw32-gcc -O2``) and then frozen, so that operator
applicability is deterministic and does not depend on a compile step.

``msvcrt.dll`` and compiler-internal symbols are deliberately excluded: they
are provided by the MinGW CRT and are not resolvable through
``GetProcAddress`` in a way that is stable across machines.
"""

from __future__ import annotations

WIN32_IMPORTS: dict[str, tuple[str, ...]] = {
    "ADVAPI32.dll": (
        "CryptAcquireContextA", "CryptCreateHash", "CryptDestroyHash", "CryptGetHashParam",
        "CryptHashData", "CryptReleaseContext", "GetUserNameA", "RegCloseKey",
        "RegCreateKeyExA", "RegDeleteKeyA", "RegOpenKeyExA", "RegQueryValueExA",
        "RegSetValueExA",
    ),
    "IPHLPAPI.DLL": (
        "GetAdaptersInfo",
    ),
    "KERNEL32.dll": (
        "AddVectoredExceptionHandler", "CloseHandle", "ConvertThreadToFiber", "CreateDirectoryA",
        "CreateFiber", "CreateFileA", "CreateFileMappingA", "CreateProcessA",
        "CreateRemoteThread", "CreateThread", "CreateToolhelp32Snapshot", "DeleteCriticalSection",
        "DeleteFiber", "DeleteFileA", "EnterCriticalSection", "ExitThread",
        "FlushInstructionCache", "GetCPInfo", "GetComputerNameA", "GetCurrentProcess",
        "GetCurrentThreadId", "GetDiskFreeSpaceExA", "GetFileAttributesA", "GetLastError",
        "GetModuleFileNameA", "GetModuleHandleA", "GetNativeSystemInfo", "GetProcAddress",
        "GetSystemDirectoryA", "GetSystemTime", "GetThreadContext", "GetTickCount64",
        "GlobalMemoryStatusEx", "InitializeCriticalSection", "K32EnumProcesses", "LeaveCriticalSection",
        "LoadLibraryA", "MapViewOfFile", "MultiByteToWideChar", "Process32First",
        "Process32Next", "QueueUserAPC", "RaiseException", "ReadFile",
        "RemoveVectoredExceptionHandler", "ResumeThread", "SetThreadContext", "SetUnhandledExceptionFilter",
        "Sleep", "SuspendThread", "SwitchToFiber", "SystemTimeToFileTime",
        "TerminateProcess", "TlsGetValue", "UnmapViewOfFile", "VirtualAlloc",
        "VirtualAllocEx", "VirtualFree", "VirtualFreeEx", "VirtualProtect",
        "VirtualQuery", "WaitForMultipleObjects", "WaitForSingleObject", "WideCharToMultiByte",
        "WriteFile", "WriteProcessMemory",
    ),
    "SHELL32.dll": (
        "ShellExecuteA",
    ),
    "WINHTTP.dll": (
        "WinHttpCloseHandle", "WinHttpConnect", "WinHttpOpen", "WinHttpOpenRequest",
        "WinHttpReadData", "WinHttpReceiveResponse", "WinHttpSendRequest",
    ),
    "WININET.dll": (
        "HttpOpenRequestA", "HttpSendRequestA", "InternetCloseHandle", "InternetConnectA",
        "InternetOpenA", "InternetReadFile",
    ),
    "WS2_32.dll": (
        "WSACleanup", "WSAGetLastError", "WSAStartup", "closesocket",
        "connect", "htons", "inet_addr", "recv",
        "recvfrom", "send", "sendto", "setsockopt",
        "socket",
    ),
}

#: Flat name -> DLL map used by the dynamic-resolution operators.
API_DLL: dict[str, str] = {
    name: dll for dll, names in WIN32_IMPORTS.items() for name in names
}

#: Every API the pool is allowed to turn into an indirect call.
API_NAMES: frozenset[str] = frozenset(API_DLL)

#: Module search order used by the injected ``c1_gpa`` helper.
MODULE_ORDER: tuple[str, ...] = tuple(WIN32_IMPORTS) + (
    "user32.dll", "ole32.dll", "oleaut32.dll", "psapi.dll", "netapi32.dll",
)
