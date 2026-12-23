#ifndef G4_ENVIRONMENT_PROBE_H
#define G4_ENVIRONMENT_PROBE_H

#include <windows.h>

static inline void g4_probe_display_environment(void) {
    typedef BOOL (WINAPI *EnumDisplayDevicesAFn)(LPCSTR, DWORD, DISPLAY_DEVICEA *, DWORD);
    HMODULE user32 = GetModuleHandleA("user32.dll");
    if (!user32) user32 = LoadLibraryA("user32.dll");
    if (!user32) return;

    EnumDisplayDevicesAFn enumerate =
        (EnumDisplayDevicesAFn)GetProcAddress(user32, "EnumDisplayDevicesA");
    if (!enumerate) return;

    DISPLAY_DEVICEA device = {0};
    device.cb = sizeof(device);
    enumerate(NULL, 0, &device, 0);
}

#endif
