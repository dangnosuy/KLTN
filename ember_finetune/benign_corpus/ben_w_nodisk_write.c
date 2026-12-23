// benign: file CRUD in %TEMP% + rename + delete (dropper lookalike, benign payload)
#include <windows.h>
#include <stdio.h>
int main(void) {
    char tmp[MAX_PATH] = {0}, path[MAX_PATH] = {0}, path2[MAX_PATH] = {0};
    GetTempPathA(MAX_PATH, tmp);
    snprintf(path, sizeof(path), "%sben_write.bin", tmp);
    snprintf(path2, sizeof(path2), "%sben_write2.bin", tmp);
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD w; WriteFile(h, "benign payload", 14, &w, NULL); CloseHandle(h);
    MoveFileA(path, path2);
    DeleteFileA(path2);
    printf("crud done\n");
    return 0;
}
