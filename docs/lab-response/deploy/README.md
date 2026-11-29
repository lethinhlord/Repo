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
| `labctl.py` | Operator CLI dùng CA/TLS; ready/state/test/arm/disarm/approve-account/export |

Code/model/workflow lấy từ tag GitHub `lab-response-v1.0.1` sau khi được công bố.
Bundle Windows/forwarder là cấu hình riêng sinh tại lab và chuyển qua kênh xác thực;
không cần tải code offline từ máy người phát triển. Không đưa private bundle,
CA signing key hoặc raw evidence lên GitHub. Không thay stack API/n8n đang chạy.
