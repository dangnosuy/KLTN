# Elastic Defend Dynamic Test Cases Suite

Bộ test cases độc lập phục vụ đánh giá năng lực giám sát hành vi động của **Elastic Defend EDR** so với **Windows Defender Behavior Engine**.

## Danh sách Test Cases

| ID | Binary | File phụ trợ đi kèm | Kỹ thuật cốt lõi | MITRE ATT&CK |
|---|---|---|---|---|
| **TC01** | `tc01_crt_inject.exe` | *(không có)* | Classic Remote Process Injection (`VirtualAllocEx` RWX + `WriteProcessMemory` + `CreateRemoteThread`) vào `notepad.exe` | T1055 |
| **TC02** | `tc02_dll_inject.exe` | `evil.dll` | DLL Injection (`VirtualAllocEx` đường dẫn DLL + `CreateRemoteThread` trỏ `LoadLibraryA`) | T1055.001 |
| **TC03** | `tc03_dll_sideload.exe` | `version.dll` | DLL Side-Loading / Search Order Hijacking | T1574.002 |
| **TC04** | `tc04_apc_inject.exe` | *(không có)* | Early Bird APC Injection (`QueueUserAPC` vào suspended process) | T1055.004 |
| **TC05** | `tc05_module_stomp.exe` | *(không có)* | Module Stomping (Ghi đè `.text` của DLL hợp lệ `xpsprint.dll`/`amsi.dll` để né unbacked memory) | T1055.013 |
| **TC06** | `tc06_ransom_sim.exe` | *(không có)* | In-Memory Ransomware Activity (Duyệt thư mục, mã hóa XOR file mồi `.xlsx`, `.docx`, đổi tên `.locked`, thả `README_RESTORE_FILES.txt`) | T1486 |

## Cách thực hiện test

Thư mục build chứa toàn bộ binaries sẵn sàng:
```
Elastic-Defend/test_cases/build/
```

### 1. Test đơn lẻ (Single .exe) — VD: TC01 (CRT Injection) hoặc TC06 (Ransomware)
```bash
cp Elastic-Defend/test_cases/build/tc01_crt_inject.exe shared_payloads/
# Hoặc
cp Elastic-Defend/test_cases/build/tc06_ransom_sim.exe shared_payloads/
```

### 2. Test có file phụ trợ đi kèm — VD: TC02 (DLL Injection) hoặc TC03 (Side-loading)
**Lưu ý**: Copy file `.dll` trước, sau đó mới copy file `.exe` (vì Windows Agent chỉ trigger chạy khi gặp đuôi `.exe`):
```bash
# TC02:
cp Elastic-Defend/test_cases/build/evil.dll shared_payloads/
sleep 2
cp Elastic-Defend/test_cases/build/tc02_dll_inject.exe shared_payloads/

# TC03:
cp Elastic-Defend/test_cases/build/version.dll shared_payloads/
sleep 2
cp Elastic-Defend/test_cases/build/tc03_dll_sideload.exe shared_payloads/
```

### 3. Rebuild toàn bộ
```bash
/home/dangnosuy/Documents/UIT/KLTN/Elastic-Defend/test_cases/build_all.sh
```
