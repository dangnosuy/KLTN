# Điều kiện chốt số liệu 28/12

## Phạm vi và mốc quyết định

Ưu tiên số liệu đo detector tĩnh trên tập cố định. Dynamic là phép đánh giá độc lập trên các artifact đã khóa, không dùng để chọn artifact, đổi ngưỡng hoặc sửa kết quả sau khi xem report. Nếu CAPE chưa qua nghiệm thu, nộp số liệu static đã xác minh và ghi rõ dynamic chưa có; không điền số thay thế. Tài liệu bàn giao lab: [CAPEv2](CAPEV2_HANDOFF.md).

## Những gì đã xác nhận

| Vấn đề | Bằng chứng | Quyết định cho report |
|---|---|---|
| Hai binary có thể bị gộp thành một dòng | [Daemon](pipeline/ga_only/full_score_daemon.py#L40) có đường build khác với [static scorer](pipeline/ga_only/static_score.py#L74). Cờ compiler không giống nhau. | Không gộp các kết quả làm cặp nếu thiếu SHA-256 trùng với artifact thực tế của từng engine. |
| Thiếu kết quả có thể biến thành điểm | [Harness cũ](run_advanced_suite.py#L40) mặc định MalConv thiếu thành `0.0`, EMBER thiếu thành `1.0`; phần cache không đối chiếu fingerprint ở [lượt đầu](run_advanced_suite.py#L61). | Không dùng bảng aggregate đó làm nguồn duy nhất. Cần evidence từng engine; dữ liệu thiếu/không khớp để `N/A`. |
| Thang điểm không tương đương | [Detector](pipeline/detectors/core.py#L17) có ngưỡng theo engine; CAPE là rule score 0–10, không phải xác suất. [Scorer cũ](pipeline/ga_only/static_score.py#L156) trộn score đảo chiều và verdict nhị phân. | Công bố raw score và verdict riêng từng engine. Không gọi fitness hoặc trung bình raw score là detection rate. |
| EMBER có dấu hiệu FP phụ thuộc cohort | [Audit cũ](EMBER_FP_AUDIT_REPORT.md) nêu 2/2 benign MinGW và 5/5 g7 tại ngưỡng 0.5, khác ngưỡng 0.9 hiện tại. So sánh MinGW EXE với DLL hệ thống có nhiều yếu tố gây nhiễu; calibration chỉ có 6 mẫu. | Đây là tín hiệu cần kiểm tra, chưa phải ước lượng FP hiện tại hay chứng minh nguyên nhân từ compiler. |
| C1 và detector là hai giao kèo riêng | [Runner detector](pipeline/detectors/runner.py#L162) nhận object có hash; [verifier runner](sources/pipeline/vmrun_verifier.py#L386) xuất mảng không có hash. Self-test parser 5/5; không chứng minh bước lấy proof. | Giữ nguyên verifier. Chỉ nối bằng metadata đã xác nhận artifact; nếu không có proof gắn được với hash thì ghi chưa xác minh. |
| Multi-agent không phải chưa từng có | Git `f85dedf` đã lưu bảng lịch sử báo cáo 35/35; không chứng minh đủ điều kiện cho campaign mới. | Đánh dấu lịch sử. Không gọi kết quả này là replication, hoặc dùng làm baseline cùng bảng chính khi thiếu provenance. |
| Chưa có hai cây nguồn trong workspace | Không thấy `my-friend-source/`; có nhánh `upstream-vast` và commit `480d585` ghi một lần đồng bộ, không đủ để suy ra nó là bản của Đăng. | Cần đường dẫn hoặc ref + commit SHA chính xác trước khi so sánh. Không merge nguyên cây khi worktree đang có thay đổi. |
| CAPE handoff chưa đủ điều kiện vận hành | CAPEv2 có thể tắt status/machine-list/token auth mặc định; rate limit, guest agent, result-server và multitenancy cần cấu hình/kiểm chứng riêng. | Dùng checklist trong [CAPEV2_HANDOFF.md](CAPEV2_HANDOFF.md); không gọi 10 task accepted là 10 task chạy đồng thời nếu chưa quan sát 10 guest đang chạy. |

## Ma trận đánh giá

| Câu hỏi | Dữ liệu cần | Điều kiện dùng chung campaign |
|---|---|---|
| Detector báo bao nhiêu trên từng cohort? | Mẫu có nhãn và provenance; báo cáo verdict từng engine; tách benign, fixture kiểm tra, và tập nghiên cứu được duyệt | Cùng phiên bản, policy và danh sách đầu vào đã khóa |
| EMBER có FP theo compiler không? | Cùng nguồn benign, build bằng toolchain/flags đã định trước; so sánh trong từng source family; nhóm binary hệ thống báo cáo riêng | Calibration và test chia theo nguồn/family trước khi build; không chia ngẫu nhiên các binary cùng nguồn |
| Kết quả có lặp lại trên held-out không? | In-domain và held-out tách theo source family; nếu dùng detector held-out, khai báo đây là trục độc lập và tránh trùng feedback | Có thể dùng cùng cơ sở hạ tầng/lịch chạy, nhưng không gộp hai tập hoặc mở kết quả held-out trước khi khóa cấu hình |
| Có báo cáo static và dynamic cùng artifact được không? | Cặp kết quả trên SHA-256/package hash cố định, kèm task ID, snapshot và scoring policy | Dùng lại static record có hash và phiên bản khớp, thêm CAPE như một phép đo riêng; không tái build để điền cặp còn thiếu |

**Một lần chạy có thể trả lời nhiều RQ** nếu mỗi RQ là một phép tổng hợp đã xác định trước trên các record có sẵn. Nó không thay cho seed độc lập, ablation, detector còn thiếu hay cohort chưa chạy. Nếu RQ1 chỉ gồm một số baseline, cần ghi trước tiêu chí chọn và chúng kiểm soát yếu tố nào. Baseline thiếu giao kèo đo chung chỉ để phụ lục; không loại theo kết quả đẹp/xấu. Tên EoH, Reflexion, NSGA-II trong README hoặc CLI không chứng minh lần chạy đã dùng các thành phần đó; cần artifact cấu hình và trace độc lập, hoặc ghi chưa xác minh. Hiện `hybrid_fixed` nên gọi là **EoH-inspired fixed hybrid**; `--no-llm` là NSGA-II/EA ablation, không phải full proposed có Reflexion; ba implementation `pipeline.proposed`, `proposed_ver3` và `proposed_ver_new` phải được ghi riêng.

## Quy tắc chốt số liệu

1. Khóa manifest trước pilot chính thức: source/family, nhãn và nguồn nhãn, cohort, hash artifact/package, compiler và flags, engine/model/database, threshold/scorer, config fingerprint, ID của run và evidence. Các báo cáo lịch sử chỉ được dùng lại nếu những trường cần cho phép so sánh khớp.
2. Tách positive/negative controls khỏi tập phân tích chính. Giữ các mẫu không kích hoạt detector trong mẫu số nếu lượt đo hợp lệ; không thêm marker chỉ để tăng số dương hoặc chỉnh ngưỡng sau khi xem test. Dữ liệu ít tín hiệu là một giới hạn cần báo cáo, không phải lý do đổi ground truth.
3. Theo từng engine và cohort, báo `DETECTED / COMPLETED`, kèm `COMPLETED / planned` và số `ERROR`, `INFRA_FAILURE`, `SKIPPED`. FPR chỉ dùng benign có ground truth; báo số đếm và khoảng tin cậy. So sánh cặp chỉ trên cặp hợp lệ và công bố số cặp bị loại. Với cohort nhỏ, ghi rõ tính thăm dò. Không dùng z-score benign như xác suất hay verdict.
4. Smoke bằng fixture benign và mock: một lượt `NO_ALERT`, một evidence phát hiện mô phỏng, một lỗi không biến thành clean, một resume không tạo task trùng, và một cặp có hash không khớp bị loại. Kiểm tra table với raw evidence trước khi chạy toàn tập.
5. **23–24/12:** gửi tài liệu CAPE, xin ref nguồn và khóa schema/cohort. **25–26/12:** kiểm tra fixture, đo benign compiler cohort, đối chiếu số liệu tĩnh. **27/12:** khóa tập và đóng băng bảng chính; chỉ thêm dynamic đã qua nghiệm thu và đối chiếu hash. **28/12:** nộp bảng có coverage, limitations và phụ lục provenance. Không mở rộng phạm vi ngày 27 nếu việc đó làm mất khả năng tái lập hoặc trì hoãn report.
