# Kiểm chứng độ tin cậy AI và OOD bằng tập tổng hợp có nhãn (17/12/2026)

Phạm vi: **chỉ đo**. Không đổi ngưỡng, mô hình, cửa sổ 300 s hay chính sách. Trả lời mục
A03 và C03 trong báo cáo kiểm thử 16–17/12.

## Cách đo

* `evaluate_synthetic.py` sinh 525 hồ sơ tổng hợp (21 kịch bản Account × 15, 14 kịch bản
  C2 × 15) dưới dạng cảnh báo Wazuh: Windows Security 4624/4625, Sysmon 1/3, Suricata
  http/flow. Không có mật khẩu, hash, token hay dữ liệu máy thật.
* Mỗi hồ sơ đi qua **pipeline đặc trưng thật** (`ml.feature_pipeline`, `ml.http_pipeline`),
  **mô hình đang triển khai** (`docs/lab-response/assets/model.tar.gz`, SHA-256
  `1831f712…b0d0`, ngưỡng đã lưu) và **kiểm tra OOD đang triển khai**
  (`lab_runtime.service.support_violations`).
* Nhãn do kịch bản quyết định (quản trị lành tính hay xác thực lạm dụng / beacon), không
  lấy từ mô hình. Không kịch bản nào trùng hồ sơ trong 48 ca huấn luyện. Riêng B05, CB06,
  CM01 được làm giống ca huấn luyện để làm nhóm đối chứng.
* OOD được đo theo hai điều kiện: "như lab 16–17/12" (không có baseline ngữ cảnh) và "đã
  enroll baseline" (`source_history_known=1`, `dominant_tcp_context_known=1`).

Chạy lại: `python docs/reliability-eval/evaluate_synthetic.py --out /tmp/reliability`.

## Kết quả (ngưỡng đã lưu: Account 0,5217; C2 0,4415)

| Họ | Tập | n | TP | FP | FN | TN | Precision | Recall | FPR |
|---|---|---|---|---|---|---|---|---|---|
| Account | Toàn bộ | 315 | 135 | 67 | 15 | 98 | 0,668 | 0,900 | 0,406 |
| Account | Trong miền | 101 | 36 | 7 | 0 | 58 | 0,837 | 1,000 | 0,108 |
| Account | Ngoài miền (OOD) | 214 | 99 | 60 | 15 | 40 | 0,623 | 0,868 | 0,600 |
| C2 | Toàn bộ | 210 | 74 | 0 | 31 | 105 | 1,000 | 0,705 | 0,000 |
| C2 | Trong miền | 40 | 28 | 0 | 0 | 12 | 1,000 | 1,000 | 0,000 |
| C2 | Ngoài miền (OOD) | 170 | 46 | 0 | 31 | 93 | 1,000 | 0,597 | 0,000 |

Precision và FPR gộp phụ thuộc tỉ lệ kịch bản do người thiết kế chọn; tỉ lệ cảnh báo
từng kịch bản (trong `summary.json`) thì không. Đây là đo trên dữ liệu tổng hợp, không
phải độ chính xác vận hành thực tế.

Tỉ lệ OOD: như lab 16–17/12 **100 %** cả hai họ; đã enroll baseline: Account 67,9 %, C2 81 %.

## Phát hiện chính

1. **A03 là dương tính giả thật của mô hình.** Hai 4624 Logon Type 2 cách nhau dưới 1 s
   (đăng nhập console của tài khoản quản trị sinh cặp token) cho
   `attempt_rate_per_minute = 2 × 60 / max(1 s, khoảng cách) = 120`, trong khi huấn luyện chỉ
   có 2,0–34,2. Hồi quy logistic ngoại suy nên xác suất ≈ 0,999999 (hiển thị 100 %). Với
   severity 3 và độ quan trọng tài sản 0,5, risk = 0,595, khớp đúng 59,50 % trong báo cáo.
   Một 4624 đơn lẻ cũng cho tốc độ 60/phút và xác suất 0,998. Kịch bản B01, B02, B03, B10
   bị cảnh báo 100 %.
2. **Bộ chặn OOD làm đúng việc của nó cho A03**: ca bị gắn `outside_development_feature_support`
   (`attempt_rate_per_minute`), không được cấp tác vụ. 60/67 cảnh báo giả Account có cờ OOD.
   7 cảnh báo giả **không** có cờ OOD (B04, B11: gõ sai một lần rồi đăng nhập) là giới hạn
   của kiểm tra theo từng đặc trưng (min/max).
3. **Cờ OOD hiện không mang thông tin trong lab**: khi chưa có baseline ngữ cảnh, đặc trưng
   `source_history_known` / `dominant_tcp_context_known` luôn ngoài miền nên 100 % hồ sơ bị gắn
   cờ. Ngay cả khi đã enroll, nhiều đặc trưng chỉ có **một giá trị** trong 24 ca huấn luyện
   mỗi họ (`http_post_fraction = 0,5`, `tcp_conversation_count = 1`,
   `reported_parent_fraction = 1`, `unique_source_count = 1`…), nên hầu hết hành vi mới đều OOD.
   Thêm log không giải quyết được; cần dữ liệu phát triển đa dạng hơn.
4. **C2: không có cảnh báo giả nhưng bỏ sót hành vi khác hồ sơ huấn luyện.** Beacon chỉ
   dùng GET (CM05) và implant một tiến trình chủ yếu GET (CM02) bị chấm lành. Đặc trưng
   `http_method_switch_fraction` chiếm khoảng 53 % độ quan trọng: mô hình học "xen kẽ GET/POST"
   của hồ sơ huấn luyện. Ca Sliver thật 16/12 vẫn được phát hiện, nhưng đó là quan sát
   một ca, không phải độ phủ.
5. Account bỏ sót dò chậm (6 lần sai cách nhau 40 s, M03): ngoài miền `failure_window_seconds`.

## Lỗi code đã sửa (cùng PR)

Telegram in "Xác suất · 100%" mà không nói đó là ngoại suy ngoài miền. Đây là đúng hiểu lầm
mà báo cáo cảnh báo. Bot giờ thêm dòng cảnh báo ngoài miền và tên đặc trưng ngoài miền;
quyết định lưu thêm `out_of_distribution_features` để audit. Không đổi ngưỡng, mô hình,
chính sách duyệt.

## Giới hạn

Dữ liệu tổng hợp do cùng người thiết kế mô hình tạo ra; chưa thay được tập TEST thu thật
theo `docs/lab-evaluation`. Pipeline C2 tổng hợp dùng một kết nối TCP cho mỗi giao dịch
HTTP, không mô phỏng keep-alive.
