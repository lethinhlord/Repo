# Forwarder: xoay vòng Archives, kiểm kê khoảng trống, phục hồi có kiểm soát

Áp dụng cho sự cố O01 (17/12/2026): `ARCHIVES_ROTATED_OR_TRUNCATED`, offset cũ
200.190.995 byte trong khi `archives.json` mới ~4,6 MB, systemd báo
`Start request repeated too quickly`.

## 1. Nguyên nhân

- Wazuh giữ `/var/ossec/logs/archives/archives.json` là liên kết tới file theo ngày
  `<YYYY>/<Mon>/ossec-archive-<DD>.json`. Lúc **00:00 mỗi ngày** đường dẫn trỏ sang inode
  mới, file hôm trước sau đó được nén thành `.json.gz`.
- Bản cũ của `lab_runtime/forwarder.py` coi **mọi** thay đổi inode là gián đoạn
  (`prepare()` và `heartbeat()` so `st_dev/st_ino` với checkpoint), ghi `review.json`
  rồi thoát mã 2. Không có nhánh nào đọc tiếp file cũ hay chuyển sang file mới.
- Unit systemd có `Restart=on-failure` + `StartLimitBurst=3`: mỗi lần khởi động lại
  lại gặp `review.json` và thoát 2, sau 3 lần systemd ngừng hẳn. Đây là hệ quả, không
  phải lỗi riêng.
- Vì xoay vòng diễn ra **mỗi đêm**, lỗi sẽ lặp lại lúc 00:00 ngày 18 và 19/12 nếu chưa
  cập nhật.

## 2. Hành vi mới

1. Forwarder giữ descriptor của file đang đọc. Khi đường dẫn đổi inode, nó đọc nốt phần
   còn lại của file cũ (kể cả byte Wazuh ghi muộn sau khi đổi tên), chờ file cũ đứng yên
   2 giây ở EOF, rồi mở **luồng mới** (stream_id mới) cho `archives.json` hiện tại
   **từ byte 0**, nên không bỏ qua bản ghi nào ghi sau 00:00.
2. Nếu tiến trình không chạy qua nửa đêm: khi khởi động nó tìm file cũ theo inode trong
   cây `archives/`, hoặc tìm file `.gz` có 4 KB đầu trùng dấu vân tay (`head_sha256`)
   lưu trong checkpoint, giải nén riêng phần chưa đọc vào thư mục trạng thái rồi đọc tiếp.
3. Mỗi lần chuyển luồng ghi một dòng vào `/var/lib/datn-lab-forwarder/rotations.jsonl`
   (luồng cũ/mới, offset cuối, số byte chưa đọc) và lưu checkpoint cũ vào `history/`.
   Dòng cuối không trọn vẹn (nếu có) được báo `ARCHIVES_ROTATION_GAP`, không đoán.
4. Chỉ khi các byte chưa đọc **thực sự không còn** (file cũ bị xóa, file bị cắt ngắn tại
   chỗ, đầu file bị ghi đè) thì mới dừng để người trực xem xét, với chi tiết trong
   `review.json`. Thoát mã 2 giờ được `RestartPreventExitStatus=2` giữ nguyên trạng thái,
   không còn vòng lặp tới giới hạn khởi động.
5. Phía dịch vụ không đổi: luồng mới được `/v1/transport` chấp nhận, khoảng chuyển luồng
   được ghi là `live:transport_stream_changed`, nên cửa sổ 300 s đúng lúc 00:00 vẫn bị
   chặn tự động (an toàn), các cửa sổ sau đó bình thường.

## 3. Cập nhật trên Wazuh manager (làm trước 00:00 tối nay)

```bash
cd ~/Repo && git pull
sudo bash docs/lab-response/deploy/upgrade-forwarder.sh
sudo journalctl -u datn-lab-forwarder -n 20 --no-pager
```

Script chỉ thay code và thêm drop-in `RestartPreventExitStatus=2`; không đụng config,
khóa, checkpoint. Checkpoint hiện tại (tạo lúc phục hồi 17/12) chưa có dấu vân tay nên
lần xoay vòng tới được xử lý nhờ descriptor đang mở (tiến trình phải đang chạy lúc 00:00);
từ luồng kế tiếp trở đi checkpoint có `head_sha256`.

## 4. Kiểm kê khoảng trống (chỉ đọc)

Mọi lệnh chạy bằng tài khoản dịch vụ:

```bash
FWD='sudo runuser -u datn-lab-forwarder -- env PYTHONPATH=/opt/datn-lab-forwarder python3 -B -m lab_runtime.forwarder --config /etc/datn-lab-forwarder/forwarder.json'
$FWD --inventory
```

`--inventory` in: checkpoint, file hiện tại có cùng luồng không, số byte chưa gửi,
`review.json`, file cũ tìm được (nếu có), 20 lần chuyển luồng gần nhất.

Đếm bản ghi trong một khoảng byte (file thường hoặc `.gz`):

```bash
$FWD --count-range FILE START END          # END là số byte hoặc eof
$FWD --count-range FILE 0 eof --until EPOCH  # chỉ bản ghi có timestamp < EPOCH
```

Kết quả có `records`, `bytes`, `first_timestamp`, `last_timestamp`,
`start_is_line_boundary` (phải là `true`, nếu không thì sai file hoặc sai offset).

### Áp dụng cho sự cố 17/12

Khoảng trống có hai phần. Lấy `offset` và `started_at` từ checkpoint cũ/mới mà Kiên đã
sao lưu khi phục hồi.

1. Đuôi file ngày 16/12 sau offset cũ (thường gần 0 vì Forwarder bám EOF):
   `$FWD --count-range /var/ossec/logs/archives/2026/Dec/ossec-archive-16.json.gz 200190995 eof`
2. Đầu file ngày 17/12 từ 00:00 tới lúc phục hồi (luồng mới khi đó bắt đầu ở EOF ~4,6 MB):
   `$FWD --count-range /var/ossec/logs/archives/archives.json 0 eof --until <started_at của checkpoint mới>`
   (sau 00:00 ngày 18 dùng `2026/Dec/ossec-archive-17.json.gz`).

Các bản ghi này **vẫn còn nguyên trong Archives của Wazuh**; chúng chỉ chưa được chuyển
sang dịch vụ AI, nên các cửa sổ trong khoảng đó không được chấm. Không cần và không nên
phát lại vào dịch vụ: bản ghi cũ hơn cửa sổ tươi bị dịch vụ giữ làm bằng chứng nhưng
không đưa vào đặc trưng.

## 5. Phục hồi có kiểm soát (khi `review.json` tồn tại)

Dừng dịch vụ trước (`sudo systemctl stop datn-lab-forwarder`); lệnh phục hồi khóa
`run.lock` và từ chối chạy song song với dịch vụ. Luôn có `--note` (ai, khi nào, vì sao).

- Tìm được file chứa phần chưa đọc (ví dụ checkpoint cũ chưa có dấu vân tay):
  `$FWD --resume-rotated /var/ossec/logs/archives/2026/Dec/ossec-archive-16.json.gz --note "..."`
  Lệnh kiểm tra inode hoặc `head_sha256`, độ dài ≥ offset và offset nằm đúng ranh giới
  dòng; sai thì từ chối, `review.json` giữ nguyên.
- Phần chưa đọc đã mất thật: `$FWD --accept-gap --note "..."`. Luồng mới bắt đầu ở
  **byte 0** của `archives.json` hiện tại (không phải EOF), checkpoint cũ và `review.json`
  được lưu vào `history/`, sự kiện ghi vào `rotations.jsonl`.

Sau đó `sudo systemctl start datn-lab-forwarder` và kiểm tra
`$FWD --inventory` cùng `labctl state` (transport `healthy=true`, `eof=true`).

Không xóa `checkpoint.json` hay `review.json` bằng tay: làm vậy sẽ tạo luồng mới ở EOF và
bỏ qua mọi bản ghi kể từ lúc xoay vòng.
