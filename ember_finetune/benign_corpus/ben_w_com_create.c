// benign: CoInitialize + CoCreateInstance (COM hijack lookalike, only shell object)
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#pragma comment(lib, "ole32.lib")

// {DD622659-EDA4-4D45-B364-30CDB4DBEC27} = CLSID_Shell, {00000000-0000-0000-C000-000000000046} = IID_IUnknown
static const CLSID kClsidShell = {0xDD622659, 0xEDA4, 0x4D45, {0xB3,0x64,0x30,0xCD,0xB4,0xDB,0xEC,0x27}};
static const IID kIidUnknown = {0x00000000, 0x0000, 0x0000, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

int main(void) {
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 1;
    IUnknown *unk = NULL;
    hr = CoCreateInstance(&kClsidShell, NULL, CLSCTX_INPROC_SERVER, &kIidUnknown, (void**)&unk);
    if (SUCCEEDED(hr) && unk) unk->lpVtbl->Release(unk);
    CoUninitialize();
    printf("com_hr=0x%08lX\n", (unsigned long)hr);
    return 0;
}
