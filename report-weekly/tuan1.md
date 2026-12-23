# Báo cáo tuần 1: Mô hình bộ phận Detector

## 1. Detector dùng để làm gì?

Trong khóa luận, Detector là bộ phận nhận một mẫu PE Windows đã được xây dựng và
trả về kết quả đánh giá từ nhiều hướng độc lập. Mục đích là ghi nhận một cách tái
lập được mẫu có bị phát hiện hay không, bằng chứng nào dẫn đến kết quả đó, và điều
kiện chạy của từng phép đo. Detector **không tự kết luận mẫu đã bypass**: kết quả
không phát hiện chỉ có ý nghĩa trong đúng điều kiện thực nghiệm đã ghi nhận.

Cụm Detector chính hiện gồm năm engine:

| Nhóm | Engine | Mục đích |
|---|---|---|
| Static AV | ClamAV | Quét file và lưu tên mối đe dọa nếu có |
| Static ML | EMBER 2024 | Chấm điểm đặc trưng PE, ngưỡng ban đầu 0.5 |
| Static ML | MalConv | Chấm điểm byte của PE, ngưỡng ban đầu 0.5 |
| Static AV offline | Windows Defender CLI | Quét file qua `MpCmdRun.exe`, không chạy mẫu |
| Behavior | CAPE Sandbox | Chạy mẫu trong sandbox và chấm behavior score, ngưỡng ban đầu 4/10 |

YARA, SOREL, Elastic Defend và Wazuh vẫn được lưu ở các module cũ nhưng không
nằm trong cụm Detector chính của giai đoạn này.

## 2. Sơ đồ luồng toàn bộ tool

```text
Mã nguồn/biến thể C
        |
        v
Build ra EXE hoặc package EXE + DLL
        |
        v
C1 - Kiểm chứng hành vi bên ngoài
        |---- BUILD_FAIL / UNDETERMINED --> loại khỏi phân tích kết quả
        |
        `---- PASS --> đưa package sang Detector
                              |
                              v
                 +---------------------------------------+
                 |          DETECTOR CLUSTER             |
                 | ClamAV | EMBER | MalConv | Defender |  |
                 |                  CAPE                 |
                 +---------------------------------------+
                              |
                              v
             Kết quả chuẩn hóa + raw evidence theo từng engi32ne
                              |
              +---------------+----------------+
              |                                |
              v                                v
    Bảng thống kê thực nghiệm          Feedback có kiểm soát
    theo sample / technique /           cho Random, GA, LLM Coordinator
    detector / C1 status                ở các giai đoạn sau
              |
              v
   Phân tích độ bền detector và đánh giá held-out
```

Về mặt code, Detector vẫn có thể quét một file khi chưa có C1 để chẩn đoán. Tuy
nhiên, trong số liệu khóa luận, chỉ kết quả gắn với C1 `PASS` mới được dùng để bàn
về phát hiện, không phát hiện hoặc tỷ lệ né tránh.

## 3. Input đi vào Detector

```text
Input package
├── loader.exe                  : file PE chính, bắt buộc
├── payload.dll                 : tùy chọn, chỉ có khi manifest khai báo
├── manifest.json               : tên DLL companion và trạng thái benchmark
└── C1 receipt (tùy chọn)       : SHA-256 + PASS/BUILD_FAIL/UNDETERMINED
```

Trước khi quét, hệ thống kiểm tra EXE có phải PE hợp lệ hay không, DLL companion
có tồn tại không và tạo SHA-256 cho từng artifact. Một package có DLL không bị
tách thành hai thí nghiệm rời; EXE là entrypoint, DLL là dependency của cùng mẫu.

## 4. Kết quả của từng detector

| Detector | Nó nhận gì? | Nó trả về gì? | Ý nghĩa chính |
|---|---|---|---|
| ClamAV | EXE và từng DLL | `DETECTED`/`NO_ALERT`, threat name, phiên bản DB | Kết quả quét AV tĩnh |
| EMBER | Đặc trưng PE của EXE/DLL | Score 0-1, ngưỡng 0.5, model hash | Khả năng mẫu bị mô hình PE đánh giá là đáng ngờ |
| MalConv | Byte đầu của EXE/DLL | Score 0-1, ngưỡng 0.5, checkpoint hash | Khả năng mẫu bị mô hình byte đánh giá là đáng ngờ |
| Defender offline | File được copy vào VM scanner, **không thực thi** | `DETECTED`/`NO_ALERT`, threat name, engine/signature version | Kết quả AV local/offline của Windows Defender |
| CAPE | EXE đơn lẻ hoặc ZIP gồm EXE + DLL | Task ID, process tree, API calls, runtime signatures, behavior score 0-10 | Bằng chứng hành vi khi mẫu chạy trong sandbox |

Đối với package nhiều artifact, ba engine static và Defender quét từng artifact.
Package được xem là phát hiện khi ít nhất một artifact bị phát hiện **và** mọi lượt
quét cần thiết đều hoàn tất. Nếu có lỗi scan, kết quả package là lỗi thay vì cố
gắng gọi là clean.

## 5. Output chuẩn của một mẫu

Sau khi năm detector hoàn tất, hệ thống tạo một record chung cho **một package**.
Ví dụ rút gọn:

```json
{
  "sample": {
    "name": "loader.exe",
    "sha256": "ab12...",
    "package_sha256": "cd34...",
    "artifacts": ["loader.exe", "payload.dll"]
  },
  "c1": {
    "status": "PASS"
  },
  "engines": {
    "clamav": {
      "status": "COMPLETED",
      "verdict": "DETECTED",
      "detected": true,
      "threat_names": ["Example.Signature"]
    },
    "ember": {
      "status": "COMPLETED",
      "verdict": "NO_ALERT",
      "detected": false,
      "score": 0.18,
      "threshold": 0.5
    },
    "malconv": {
      "status": "COMPLETED",
      "verdict": "DETECTED",
      "detected": true,
      "score": 0.71,
      "threshold": 0.5
    },
    "defender": {
      "status": "COMPLETED",
      "verdict": "NO_ALERT",
      "detected": false
    },
    "cape": {
      "status": "COMPLETED",
      "verdict": "DETECTED",
      "detected": true,
      "telemetry": "OBSERVED",
      "score": 5.2,
      "threshold": 4,
      "behavior_evidence": ["process_creation", "memory_execution"]
    }
  }
}
```

Đây là ví dụ cấu trúc, không phải kết quả của một mẫu thật cụ thể.

Mỗi engine luôn trả một trong bốn trạng thái:

```text
COMPLETED + DETECTED   : đã chạy xong và báo phát hiện
COMPLETED + NO_ALERT   : đã chạy xong nhưng không báo
ERROR / INFRA_FAILURE  : không có kết luận, detected = null
SKIPPED                : không chạy engine đó, detected = null
```

`ERROR`, `INFRA_FAILURE` và `SKIPPED` không được tính thành `NO_ALERT`. Điểm này
tránh việc lỗi VM, timeout hoặc mất telemetry bị báo cáo nhầm thành bypass.

## 6. Output được dùng ở đâu trong khóa luận?

```text
Output Detector
      |
      +--> Kết quả chính: bảng detection theo sample, technique và engine
      |
      +--> Evidence: giải thích vì sao một engine báo hoặc không báo
      |
      +--> C2 Coordinator: nhận feedback sau khi C1 PASS để đánh giá biến thể
      |
      `--> C3/Held-out: so sánh cùng biến thể trên detector hoặc chương trình mới
```

- **C1:** quyết định mẫu có đủ tư cách đi vào phân tích hay không.
- **Detector:** tạo verdict và bằng chứng cho từng engine.
- **C2 - Coordinator:** về sau dùng kết quả detector hợp lệ làm feedback có chi
  phí; pipeline hiện tại chưa tự sửa source hoặc tự sinh biến thể.
- **C3 - Held-out:** dùng output đã đóng băng để so sánh tính chuyển giao, không
  dùng kết quả lỗi hạ tầng để tính tỷ lệ.

## 7. Trạng thái hiện tại

Đã có kiến trúc 5 detector, chuẩn hóa output, hash input, lưu raw evidence, cơ chế
resume và unit test mock. ClamAV, EMBER và MalConv đã smoke test local. Defender
và CAPE đã có luồng đánh giá/evidence nhưng cần pilot end-to-end trong lab trước
khi số liệu được sử dụng làm kết quả thực nghiệm chính thức.
