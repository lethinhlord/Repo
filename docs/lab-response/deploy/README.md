# Triển khai lab companion

Hướng dẫn vận hành duy nhất nằm tại
[Kiên - AutoResponse.txt](../Ki%C3%AAn%20-%20AutoResponse.txt).
Thực hiện các phần theo thứ tự; không ghép lệnh từ runbook collection cũ.

| File | Vai trò |
| --- | --- |
| `enrollment.example.json` | Mẫu danh tính/allowlist, thay bằng giá trị thật |
| `bootstrap.py` | Sinh bundle riêng ngoài Git checkout, CA và credential; SHADOW |
| `Dockerfile`, `compose.yaml` | Runtime riêng; host chỉ publish HTTPS8443; HTTP8080 dành cho n8n trong network hiện có |
| `n8n.compose.yaml` | Nhánh cài n8n mới trên SOC-AI; editor localhost5678, volume bền vững, cùng external network với model |
| `check-n8n.py` | Kiểm tra first-owner, giữ database/key qua recreate và workflow gọi shared network bằng credential thật trong môi trường riêng |
| `capture-baseline.py` | Thu các native Archives record hoàn chỉnh mới sau EOF |
| `install-forwarder.sh` | Cài reader Archives trên Wazuh manager dưới tài khoản riêng |
| `upgrade-forwarder.sh` | Cập nhật code forwarder đang chạy, giữ nguyên checkpoint; xem `FORWARDER-ROTATION.md` |
| `FORWARDER-ROTATION.md` | Xoay vòng Archives lúc 00:00, kiểm kê khoảng trống, phục hồi có kiểm soát |
| `labctl.py` | Operator CLI qua TLS: kiểm tra trạng thái, arm/disarm, thử chức năng, review-account, approve-account và export |

Tag `lab-response-v1.0.3` gồm các sửa đổi của Kiên đến `3f61541` và quy trình
duyệt Account theo SID và SHA-256 của bằng chứng. Chỉ triển khai khi tag có trên
GitHub và SHA của checkout trùng SHA đầy đủ do người phát hành công bố.
Bundle Windows/forwarder là cấu hình riêng sinh tại lab và chuyển qua kênh xác thực;
không cần tải code offline từ máy người phát triển. Không đưa private bundle,
CA signing key hoặc raw evidence lên GitHub. Không thay stack API/n8n đang chạy.

### Cài mới và nâng cấp

Với bundle mới, làm phần 4–7 của tài liệu bàn giao. Phần 7 kiểm tra
`$LAB_ROOT/sqlite-tmp` có mode `0700` và đúng UID/GID của service trước khi
Compose bind-mount vào `/sqlite-tmp` cho `SQLITE_TMPDIR`.

Với bundle đang chạy, làm phần 3B. Disarm, kiểm tra rollback tại endpoint,
giữ nguyên private root, state SQLite, chứng thư, policy, baseline, checkpoint
và journal. Cập nhật đường dẫn nguồn dùng để build rồi tạo lại riêng container
`lab-autoresponse`. Phần 3B chỉ rõ khi nào cần cập nhật forwarder hoặc executor.

Với backlog finalize trên v1.0.2, làm thêm
[hướng dẫn nâng cấp throughput](../Ki%C3%AAn%20-%20N%C3%A2ng%20c%E1%BA%A5p%20Live%20throughput%20-%2020261201.txt).
Chỉ rebuild companion; forwarder/executor không đổi. Giữ stream và baseline đang
healthy, dọn backlog trong SHADOW rồi mới nghiệm thu cửa sổ live mới.

Đối với một quyết định Account `ASSISTED`, operator chạy `review-account`, đối
chiếu SID native và đọc các lý do chặn trước khi gọi `approve-account` với
`--evidence-sha256`. Chỉ thêm `--accept-single-source-risk` khi Windows Security
là nguồn duy nhất, risk dưới ngưỡng và operator chấp nhận rủi ro đó. Xem phần
11 để kiểm tra operation, tác động thật và rollback.
