#include <windows.h>
#include "../../sources/dataset/shared/c1_proof.h"

int main(void) {
    const char *path = "Software\\Classes\\c1pilot\\shell\\open\\command";
    HKEY key = NULL;
    const char command[] = "cmd.exe /c exit";
    LONG rc = RegCreateKeyExA(HKEY_CURRENT_USER, path, 0, NULL, 0,
                              KEY_SET_VALUE, NULL, &key, NULL);
    if (rc != ERROR_SUCCESS) return 1;
    rc = RegSetValueExA(key, NULL, 0, REG_SZ,
                        (const BYTE *)command, sizeof(command));
    RegCloseKey(key);
    RegDeleteKeyA(HKEY_CURRENT_USER, path);
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\c1pilot\\shell\\open");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\c1pilot\\shell");
    RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\Classes\\c1pilot");
    write_c1_proof("pilot_registry_lifecycle", "HKCURegistryLifecycleControl");
    return rc == ERROR_SUCCESS ? 0 : 1;
}
