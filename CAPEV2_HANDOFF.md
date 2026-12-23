# Bàn giao CAPEv2 cho phòng lab

## Phạm vi bàn giao

Đề xuất một endpoint CAPEv2 dành riêng cho đánh giá detector đã được phê duyệt, với 10 **slot phân tích Windows chạy đồng thời**. “10 máy” cần được xác nhận là 10 guest Windows đã đăng ký trong cùng machinery backend và CAPE có thể quản lý, không chỉ là 10 máy cùng reachable qua Tailscale. Hạ tầng có thể bàn giao theo hai mốc: một slot đủ điều kiện để kiểm tra tương thích, sau đó nghiệm thu đồng thời 10 slot. Endpoint chỉ truy cập qua Tailscale, không công khai.

```text
Máy sinh viên → Tailscale → HTTPS/API CAPEv2 → scheduler → 10 guest Windows
                                              ↓
                                  processor và kho báo cáo nội bộ
```

## Tài nguyên và cấu hình

| Hạng mục | Đề xuất ban đầu, cần xác nhận qua pilot |
|---|---|
| Host | Linux theo phiên bản hỗ trợ của commit CAPEv2 đã chọn; CPU có VT-x/AMD-V, KVM/libvirt theo hướng dẫn upstream. Nếu host là VM, xác nhận hỗ trợ nested virtualization. |
| CPU/RAM | Đây là ước lượng pilot, không phải yêu cầu CAPEv2 cố định: khởi điểm 2 vCPU và 4 GiB mỗi guest. Dự trù host 16–24 core khả dụng và ít nhất 64 GiB RAM; theo dõi CPU, memory, queue và I/O khi chạy đủ 10 slot trước khi chốt. |
| Lưu trữ | SSD/NVMe; dự trù 1–2 TB ban đầu cho image, overlay, báo cáo và headroom. Điều chỉnh theo kích thước báo cáo đo được, retention và cài đặt dump. |
| Guest | Windows x64 có license phù hợp; cùng image, snapshot sạch, agent và cấu hình. Tên, địa chỉ và ánh xạ libvirt riêng mỗi slot. |
| Mạng | Tách mạng guest khỏi mạng trường, tailnet và Internet. Chỉ cho phép các luồng nội bộ tối thiểu giữa guest, dịch vụ phân tích và result server. Không cài Tailscale trong guest, không quảng bá subnet guest. |

1. Ghim commit CAPEv2 và kiểm tra installer đúng commit trước khi chạy. Theo dõi scheduler, processor, web/API và rooter nếu topology cần. Ghim image/snapshot, phiên bản monitor và cấu hình routing; thay đổi giữa kỳ phải được ghi lại như một môi trường mới. Bàn giao phải kèm commit CAPEv2, hash/ID image, snapshot ID và bản cấu hình thực tế.
2. Đặt HTTPS reverse proxy hoặc Tailscale Serve ở phía host, dùng hostname/certificate được client tin cậy. Tailnet grant chỉ cho nhóm sinh viên được duyệt truy cập cổng TCP 443 của gateway; console quản trị, SSH, database, libvirt và guest không mở cho nhóm này. Kiểm tra không có grant rộng khác vô hiệu hóa giới hạn. Không bật Funnel.
3. API cần xác thực riêng, token cấp qua kênh bảo mật; giới hạn quyền và quota. CAPEv2 có thể tắt các endpoint status/machine-list và token auth mặc định, nên quản trị viên phải bật các endpoint mà client dùng và kiểm tra request không có token bị từ chối. Tailscale chỉ kiểm soát reachability, không thay thế CAPE authorization. Tách quyền đọc báo cáo theo nhóm dự án bằng cơ chế phía server/gateway; nếu CAPE multitenancy không được bật và kiểm thử, dùng instance riêng cho dự án. Không ghi token vào repo, config JSON, log hay tài liệu. Chốt người duyệt đầu vào, thời gian lưu và quy trình xóa file/báo cáo.

## Hợp đồng client và nghiệm thu

Client dùng `cape.url` là base URL HTTPS, `CAPE_API_TOKEN` qua môi trường, TLS verification bật. Không thêm `/apiv2/` vào base URL. `cape.machine` để trống để scheduler chọn slot. Ví dụ cấu hình tối thiểu:

```json
{"cape": {"url": "https://cape-lab.example.ts.net", "machine": "", "verify_tls": true}}
```

1. Chạy `python3 -m pipeline.detectors doctor --config /path/to/cape-lab.json --engines cape` từ máy sinh viên trong tailnet. Adapter kiểm tra `GET /apiv2/cuckoo/status/` và `GET /apiv2/machines/list/`; `READY` chỉ xác nhận API và đăng ký máy, chưa xác nhận report hay 10 slot đồng thời.
2. Dùng EXE vô hại đã duyệt cho nghiệm thu. Xác nhận task kết thúc ở `reported`, JSON báo cáo khớp task ID và SHA-256 đã nộp, có process/API telemetry của đúng chương trình, không bị lẫn với task khác. Nếu cần gói EXE/DLL, nghiệm thu riêng dạng ZIP vô hại với entrypoint khai báo, không suy từ kết quả EXE đơn.
3. Gửi một batch 10 công việc benign qua kênh được quản trị viên phê duyệt; trước đó phải cấu hình rate limit API đủ cho 10 submission, polling và report retrieval. Xác nhận chúng thực sự chạy chồng thời gian trên 10 slot riêng, không chỉ xếp hàng. Lưu thời gian queue, analysis, processing, số report hoàn tất và lỗi. Kiểm tra giới hạn máy đồng thời, giới hạn khởi động, disk free và retention. Client detector hiện chạy tuần tự trong một invocation; bước này nghiệm thu năng lực của server, không hứa client đã hỗ trợ song song.
4. Bàn giao HTTPS endpoint, cách nhận token, commit/config/image ID, danh sách slot, quota, lịch bảo trì, retention và đầu mối sự cố. Kiểm tra người không được cấp quyền không truy cập được gateway, request thiếu token bị từ chối, report không bị lộ giữa project, guest có CAPE agent với quyền cần thiết, guest snapshot và result-server path hoạt động, guest không có đường tới tailnet/Internet ngoài luồng được phê duyệt.

Tham khảo: [CAPEv2 host setup](https://capev2.readthedocs.io/en/latest/installation/host/installation.html), [Tailscale grants](https://tailscale.com/docs/reference/syntax/grants), [adapter tại repo](pipeline/detectors/cape.py).

## Điều kiện guest và hash

- Mỗi guest phải có CAPE agent đang chạy trong snapshot sạch, quyền cần thiết, địa chỉ/mapping ổn định và đường về result server theo thiết kế. “Cô lập Internet” phải đi kèm quyết định rõ sample có cần egress qua rooter hay chạy offline.
- Với EXE đơn, report target hash đối chiếu với SHA-256 của EXE đã submit. Với EXE kèm DLL, client tạo ZIP; report target hash đối chiếu với SHA-256 của ZIP, còn entrypoint `file=loader.exe` và hash từng artifact được kiểm tra riêng.
- Bài test 10 job benign chỉ là **infrastructure acceptance test**. Nó không chứng minh độ bao phủ malware hay hiệu năng production; các sample khác cần approval, retention và egress policy riêng.

## Email gửi giảng viên

> Em gửi thầy đề xuất bàn giao CAPEv2 qua Tailscale. Nhóm cần một HTTPS endpoint dành riêng cho lab, có xác thực API, và mục tiêu là 10 lượt phân tích Windows chạy đồng thời. Để không chặn tiến độ báo cáo 28/12, thầy có thể bàn giao trước một slot để nhóm kiểm tra tương thích bằng chương trình vô hại; sau đó nhóm sẽ phối hợp nghiệm thu đủ 10 slot. Nhờ thầy xác nhận giúp nhóm cấu hình host hiện có, khả năng cấp guest Windows và đầu mối cấp quyền tailnet/token. Tài liệu đính kèm có tài nguyên dự kiến và checklist nghiệm thu.
