# Hướng dẫn triển khai CAPEv2 (Ubuntu 24.04 + VMware Workstation)

Tài liệu này tổng hợp cách một CAPEv2 endpoint đang được cài và vận hành trong lab của
nhóm (đã kiểm chứng chạy được, phục vụ `python3 -m pipeline.detectors --engines cape`),
kèm các bước cài, danh sách file cấu hình, cách kiểm tra sức khoẻ và các lỗi hay gặp.

> Mô hình: **một host Ubuntu chạy CAPEv2 + VMware Workstation cài guest Windows 11**.
> CapEv2 điều khiển VM qua `vmrun`, thu telemetry qua ResultServer, và phục vụ client
> bằng HTTP API (`apiv2`). Toàn bộ nằm trong mạng lab, **không mở ra Internet**.

---

## 1. Yêu cầu hệ thống

| Hạng mục | Đã dùng / tối thiểu |
|---|---|
| OS host | Ubuntu 24.04 LTS (kernel 6.17) |
| CPU | x86_64 có VT-x/AMD-V, bật virtualization trong BIOS (nếu host là VM thì cần nested virtualization) |
| RAM | ≥ 8 GiB cho 1 guest (lab hiện tại 14 GiB, 1 slot Windows 11) |
| Disk | SSD/NVMe, ≥ 100 GiB trống cho image/overlay/báo cáo |
| Virtualization | **VMware Workstation Pro 25.x** (host Linux) — machinery `vmware` |
| Python | Python 3.11+ quản lý bằng **Poetry 2.5** (`/etc/poetry/bin/poetry`) |
| Database | PostgreSQL (mặc định của CAPEv2) |
| Guest | Windows 11 x64, có **CAPE agent** chạy trong snapshot sạch, VMware Tools chạy |
| Mạng | Mạng NAT/vmnet riêng cho guest (ở đây `vmnet8`, gateway host `192.168.183.1`); ResultServer host `192.168.183.1:2042`, guest `192.168.183.136` |

**Quan trọng:** guest Windows phải có **CAPE agent** đang chạy và **VMware Tools** đang chạy
trong snapshot sạch. Thiếu một trong hai thì CAPE không thu được telemetry (task vẫn `reported`
nhưng `processes/physical` rỗng → scorer trả `INFRA_FAILURE`).

---

## 2. Cài đặt CAPEv2

### 2.1 Clone và chọn commit

```bash
sudo git clone https://github.com/kevoreilly/CAPEv2.git /opt/CAPEv2
cd /opt/CAPEv2
# ghim commit (ghi lại commit đã dùng để tái lập):
sudo git rev-parse HEAD
```

### 2.2 Cài tự động (khuyến nghị dùng installer chính thức)

Installer `cape2.sh` lo toàn bộ dependency, systemd, DB, nginx… Tham khảo bản trong repo
(`CapeSandbox/cape2.sh`). Chạy với quyền root và truyền IP của interface lab:

```bash
# NETWORK_IFACE = interface host nối tới mạng guest, IFACE_IP = IP host trên interface đó
sudo NETWORK_IFACE=vmnet8 IFACE_IP=192.168.183.1 bash installer/cape2.sh all | tee cape2.log
```

Các thư mục/venv CAPEv2 dùng trong lab: Poetry ở `/etc/poetry/bin/poetry`, source ở
`/opt/CAPEv2`, chạy dưới user hệ thống `cape`.

Nếu cài tay hoặc muốn hiểu từng bước, các mục installer hỗ trợ lần lượt:
`Base`, `Dependencies`, `PostgreSQL`, `Sandbox`, `Systemd`, `Nginx`, `Suricata`, `Yara`, `Mongo`, `All`.
Có thể chạy từng mục: `sudo bash installer/cape2.sh dependencies` rồi `sandbox` rồi `systemd`.

### 2.3 Systemd services

Sau khi cài, các unit nằm ở `/usr/lib/systemd/system/`, user `cape`:

| Unit | Vai trò | ExecStart |
|---|---|---|
| `cape.service` | Scheduler chính (nhận task, điều khiển VM) | `poetry run python cuckoo.py` |
| `cape-web.service` | Web/API Django (`apiv2`) | `poetry run python manage.py runserver_plus 127.0.0.1:8000` |
| `cape-processor.service` | Xử lý report (`utils/process.py`) | `poetry run python utils/process.py` |
| `cape-rooter.service` | Rooter (tuỳ chọn, cấu hình mạng lab) | — |

```bash
sudo systemctl enable --now cape cape-web cape-processor cape-rooter
```

Lab hiện tại dùng **drop-in** để buộc web chỉ listen `127.0.0.1:8000` (đi qua reverse proxy nếu cần):

```bash
# /etc/systemd/system/cape-web.service.d/local.conf
[Service]
ExecStart=
ExecStart=/etc/poetry/bin/poetry run python manage.py runserver_plus 127.0.0.1:8000 --traceback --keep-meta-shutdown
```

---

## 3. Cấu hình — danh sách file cần sửa

CAPEv2 đọc `conf/*.conf`, và **`custom/conf/*.conf` ghi đè** lên `conf/`. Lab đang dùng
`custom/conf/` cho các khác biệt so với mặc định — nên giữ thay đổi ở đây cho gọn.

### 3.1 `cuckoo.conf` → `custom/conf/cuckoo.conf`

```ini
[cuckoo]
machinery = vmware

[resultserver]
ip = 192.168.183.1      # IP host trên interface lab; guest phải gọi được IP này
```

Các giá trị liên quan trong `conf/cuckoo.conf` (mặc định): resultserver `port = 2042`,
`force_port = yes`, `max_machines_count = 10`, `max_vmstartup_count = 5`.

### 3.2 `vmware.conf` → `custom/conf/vmware.conf`

```ini
[vmware]
mode = nogui
interface = vmnet8
path = /usr/local/bin/cape-vmrun
machines = win11cape

[win11cape]
vmx_path = /home/dangnosuy/vmware/Windows 11 x64/Windows 11 x64.vmx
snapshot = cape2f
platform = windows
ip = 192.168.183.136
arch = x64
tags = x64,windows
```

- `path = /usr/local/bin/cape-vmrun` — wrapper truyền password mã hoá của VMX cho `vmrun`.
  Wrapper đọc password từ `/etc/cape/vmware.password` (phải `chmod 600`, chỉ `cape`/root đọc được):

  ```bash
  # /usr/local/bin/cape-vmrun
  #!/bin/bash
  set -euo pipefail
  IFS= read -r vmware_password < /etc/cape/vmware.password
  exec /usr/bin/vmrun -vp "$vmware_password" "$@"
  ```

- `snapshot` là **snapshot sạch** của guest. Lab hiện dùng `cape2f`.
  **Caviat:** `conf/vmware.conf` (mặc định) còn ghi `cape2d`; file đang sống là `custom/conf/vmware.conf`
  (`cape2f`). Khi sửa snapshot phải sửa ở `custom/conf/vmware.conf`.

### 3.3 `auxiliary.conf` → `custom/conf/auxiliary.conf`

Bật module cần thiết (tối thiểu: screenshots, filecollector, tcpdump sniffer):

```ini
[sniffer]
interface = vmnet8
```

Trong `conf/auxiliary.conf` các module lab dùng: `screenshots_windows = yes`,
`filecollector = yes`, `human_windows = yes`, `digisig = yes`, `tlsdump = yes`, `disguise = yes`.
`sniffer.enabled = yes` (tcpdump).

### 3.4 `api.conf`

Cấu hình auth cho `apiv2` (lab chạy nội bộ, `token_auth_enabled = no`; **khi đưa ra Tailscale/HTTPS
thì bật token** — xem `CAPEV2_HANDOFF.md`). Client pipeline đọc `CAPE_API_TOKEN` từ môi trường và
gửi `Authorization: Token <token>`, nên bật token auth thì phải tạo user/token trong
`http://127.0.0.1:8000/admin/`.

### 3.5 `web.conf` → `custom/conf/web.conf`

```ini
[malscore]
enabled = yes
```

---

## 4. Cấu hình guest Windows

1. Tạo VM Windows 11 x64 trong VMware Workstation, cài **VMware Tools**.
2. Cài **CAPE agent** (trong `CAPEv2/agent/` của repo CAPE) vào guest, cấu hình ResultServer IP =
   `192.168.183.1`, port `2042`. Agent là service tự chạy khi boot.
3. Đảm bảo guest có IP tĩnh/ổn định `192.168.183.136` trên `vmnet8` (NAT cho phép guest→host qua
   gateway `192.168.183.1`).
4. Tắt Windows Defender real-time/update (tránh phá sample/dọn file trong lúc phân tích), tắt
   auto-update, tắt sleep/screen saver.
5. **Tạo snapshot sạch** sau khi agent + tools ổn định:

   ```bash
   vmrun -T ws -vp <password> snapshot "<path>.vmx" cape2f
   ```

6. Kiểm chứng snapshot: revert thử → boot → chờ VMware Tools `running` → xác nhận agent service
   chạy. Nhiều lỗi CAPE là do snapshot hỏng (xem mục 6).

---

## 5. Kiểm tra sức khoẻ (health check)

```bash
# 1) Services
systemctl is-active cape cape-web cape-processor cape-rooter
# 2) API status
curl -s http://127.0.0.1:8000/apiv2/cuckoo/status/ | python3 -m json.tool
# 3) Machine đã đăng ký & available
curl -s http://127.0.0.1:8000/apiv2/machines/list/ | python3 -m json.tool
```

`machines/list` phải có machine `platform: windows`, `locked: false`, `available ≥ 1`.
`status` trả `version`, `machines.total/available`, `tasks`.

Từ phía pipeline (máy client):

```bash
python3 -m pipeline.detectors doctor --engines cape \
  --config pipeline/detectors/config.example.json
```

`READY` = API reachable + có Windows machine đăng ký. Config CAPE trong
`pipeline/detectors/config.example.json`:

```json
"cape": {
  "url": "http://localhost:8000",
  "machine": "",
  "threshold": 1.0,
  "analysis_timeout": 120,
  "timeout": 900,
  "poll_interval": 10,
  "request_timeout": 15,
  "verify_tls": true
}
```

> Client **không** thêm `/apiv2/` vào `url` — adapter tự nối `/apiv2/...`.

Chạy 1 sample:

```bash
python3 -m pipeline.detectors run /path/sample.exe --engines cape \
  --config pipeline/detectors/config.example.json --campaign cape-check
```

Task chuẩn: trạng thái `reported`, report JSON khớp task ID + sha256 đã nộp, có
`behavior.processes[].calls` gắn với PID của sample. Không có telemetry → `INFRA_FAILURE`.

---

## 6. Lỗi hay gặp & cách xử lý

| Triệu chứng | Nguyên nhân | Cách xử lý |
|---|---|---|
| `No matching Windows machine is registered` | `vmware.conf` chưa có machine hoặc `machines/list` rỗng | Kiểm tra `custom/conf/vmware.conf` section `[win11cape]`, restart `cape` |
| Task mãi `pending`, không `running` | VM không start được, snapshot sai tên, password VMX sai | `journalctl -u cape -n 100`; chạy tay `cape-vmrun -T ws listSnapshots "<vmx>"`; kiểm tra `/etc/cape/vmware.password` (chmod 600, chủ `cape`) |
| `status` báo `available: 0`, machine `locked: true` | Task trước chết giữa chừng, lock không nhả | `systemctl restart cape`; reset trạng thái machine (`locked=false`) trong DB; đảm bảo VM không còn chạy (`vmrun list`) |
| Task `reported` nhưng `INFRA_FAILURE: no API telemetry` | Guest không boot xong / VMware Tools không chạy / CAPE agent không chạy | Revert snapshot, boot, chờ tools `running`, kiểm tra agent service trong guest; kiểm tra guest gọi được `192.168.183.1:2042` |
| Task `failed` / `banned` | Snapshot hỏng, VM crash, hoặc mạng lab chặn | Xem `journalctl`, revert snapshot sạch, tạo lại snapshot nếu cần |
| `resultserver` không nhận log | `resultserver.ip` sai (mặc định `192.168.1.1`), firewall host chặn 2042, hoặc interface sai | Đặt `ip = 192.168.183.1` trong `custom/conf/cuckoo.conf`; mở TCP 2042; kiểm tra interface `vmnet8` |
| Connection refused ở client | `cape-web` chưa chạy hoặc chỉ listen `127.0.0.1` | `systemctl status cape-web`; client từ máy khác phải đi qua reverse proxy / Tailscale Serve |
| `CAPE API rejected request` | Token auth bật nhưng thiếu/sai token | Set `CAPE_API_TOKEN`; tạo token trong admin; hoặc tắt `token_auth_enabled` nếu chỉ nội bộ |
| VM boot nhưng VMware Tools không `running` (treo) | Snapshot lỗi / Windows treo boot | Revert hoặc tạo lại snapshot; thử snapshot khác; `vmrun checkToolsState "<vmx>"` |
| Timeout task (`not reported within timeout`) | `timeout` client quá ngắn, `analysis_timeout` quá ngắn, hoặc VM chậm | Tăng `timeout`/`analysis_timeout` trong config client; kiểm tra resource host |

### Log để chẩn đoán

```bash
journalctl -u cape -n 200 --no-pager
journalctl -u cape-web -n 100 --no-pager
journalctl -u cape-processor -n 100 --no-pager
ls /opt/CAPEv2/log/            # log chi tiết từng module
ls /opt/CAPEv2/storage/analyses/<task_id>/   # report.json, files...
```

---

## 7. Bảo mật & an toàn (bắt buộc)

- **Không** mở API CAPE ra Internet. Nếu cần truy cập từ xa: đặt sau **Tailscale Serve + HTTPS + token auth**
  (xem `CAPEV2_HANDOFF.md`) — chỉ cho phép TCP 443, không Funnel, không cài Tailscale trong guest.
- Guest tách khỏi mạng trường/Internet; chỉ cho phép luồng tối thiểu tới ResultServer + mạng lab cần thiết.
- **Không** commit `/etc/cape/vmware.password`, token, hay config chứa credential vào repo.
- **Không** chạy sample thật trên host; mọi sample chỉ chạy trong VM đã snapshot sạch.
- Ghi lại: commit CAPEv2, hash/ID image guest, tên snapshot, cấu hình thực tế (`custom/conf/*`).

---

## 8. Ghi chú triển khai hiện tại (lab nhóm)

| Thành phần | Giá trị |
|---|---|
| CAPEv2 version | 2.5 |
| Host | Ubuntu 24.04.4 LTS, kernel 6.17, user `cape` |
| Poetry | `/etc/poetry/bin/poetry` (2.5.1) |
| Source | `/opt/CAPEv2` |
| VMware | Workstation Pro 25.0.0 |
| Interface | `vmnet8`, host IP `192.168.183.1` |
| Guest | `win11cape` — Windows 11 x64, IP `192.168.183.136`, snapshot `cape2f` |
| VMX | `/home/dangnosuy/vmware/Windows 11 x64/Windows 11 x64.vmx` |
| ResultServer | `192.168.183.1:2042` |
| api | `http://127.0.0.1:8000` (drop-in; nội bộ, `token_auth_enabled=no`) |
| api.conf mặc định | `default_user_ratelimit = 5/m` — nếu gửi nhiều task cần tăng/nháy cấu hình |
| Custom config (active) | `/opt/CAPEv2/custom/conf/{vmware,cuckoo,auxiliary,web}.conf` |
