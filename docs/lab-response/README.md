# Phản ứng thật có giới hạn trên lab 4 VM

Đọc và thực hiện theo một tài liệu bàn giao duy nhất:
[Kiên - AutoResponse.txt](Ki%C3%AAn%20-%20AutoResponse.txt).
Tài liệu bao gồm lấy code/model từ GitHub, cấu hình riêng tại lab, baseline native
mới, Docker, Windows SYSTEM executor, Wazuh forwarder, n8n, kiểm chứng tác động
và khôi phục TTL. Release nguồn là `lab-response-v1.0.1`; chỉ dùng sau khi tag
đã được công bố và kiểm tra SHA của checkout.
Nếu SOC-AI chưa có n8n, làm phần3A của hướng dẫn: cài ngay trên SOC-AI, lưu volume
bền vững và dùng cùng bridge với model. Không cần tìm container có sẵn ở máy khác.

Companion cung cấp `block_ip`, `disable_account` và `quarantine` trên đúng Windows
đã enroll. C2 đủ điều kiện có thể tạo `AI_AUTO_LAB`; account cần phê duyệt theo incident
và được ghi `HUMAN_APPROVED`; lệnh thử được ghi `FUNCTIONAL_TEST`. Mặc định SHADOW.
Không cần VM thứ năm, DC, huấn luyện lại hay thu lại 48 TRAIN.

Model `development-20261127T154124Z` và bốn feature smoke rows có trong `assets/`.
SHA-256 byte archive là
`1831f7125e68944f8426467a29b9e4efec33f33eb7ae346318bb9467f966b0d0`.
`deployment_eligible=false`, `automation_eligible=false` vẫn giữ nguyên: đây là
trình diễn chức năng lab được chủ lab cho phép, chưa có đánh giá độc lập ngoài TRAIN.

Code và model có thể kiểm tra bằng component/integration tests; kết quả Docker
hoặc mock Windows không chứng nhận VM của Kiên. Chỉ ghi đã chặn/khóa/cô lập thật
khi có probe trước/trong/sau TTL cùng receipt, nhật ký native và bằng chứng khôi
phục trên endpoint đã enroll. Chưa có các bằng chứng đó thì trạng thái là
`CHƯA NGHIỆM THU ENDPOINT`, T0–T4/FARR là UNKNOWN.

Các file triển khai nằm ở `deploy/`, workflow import ở `n8n/`, executor ở
`windows/`, HTTP actor/server vô hại có tham số ở `traffic/`.
[Get-EndpointInfo.ps1](Get-EndpointInfo.ps1) chỉ đọc inventory.
Không commit enrollment, token, mật khẩu, CA private key, state hoặc raw evidence.
