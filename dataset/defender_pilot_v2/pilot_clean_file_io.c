#include <windows.h>
#include "../../sources/dataset/shared/c1_proof.h"

int main(void) {
    const char path[] = "C:\\C1_Sandbox\\defender_pilot_clean.txt";
    const char text[] = "clean negative control";
    HANDLE file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    DWORD written = 0;
    BOOL ok = WriteFile(file, text, sizeof(text) - 1, &written, NULL);
    CloseHandle(file);
    DeleteFileA(path);
    write_c1_proof("pilot_clean_file_io", "CleanFileIONegativeControl");
    return ok && written == sizeof(text) - 1 ? 0 : 1;
}
