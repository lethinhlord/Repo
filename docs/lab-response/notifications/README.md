# Thông báo Telegram cho ca phản ứng trong lab

Xem [hướng dẫn triển khai, nút tra cứu và chụp đủ năm vị trí](KIEN-SOC-AI-TELEGRAM.md) trước khi import workflow. Bot xử lý nút bằng long polling. Để xem chi tiết, phải ghép `message_id` và `chat_id` trả từ n8n với cùng hàng đợi và SQLite.

Workflow `DATN Lab Live Response` được giữ nguyên theo bản nghiệm thu. Relay đọc các bản ghi đã commit trong `audit`, `jobs` và `receipts` của bộ điều khiển. Hàng đợi nằm trong một tệp SQLite riêng. Workflow thông báo nhận dữ liệu qua webhook đã xác thực và gửi vào nhóm SOC riêng. Telegram chỉ phục vụ thông báo. Phê duyệt Account vẫn thực hiện bằng công cụ vận hành của SOC-AI.

| Trạng thái | Nguồn của tin nhắn |
| --- | --- |
| Chờ xem xét Account | Quyết định Account dương, trạng thái `ASSISTED`, có lý do yêu cầu người duyệt |
| AI tự động phản ứng hoặc đã được người duyệt cấp quyền | Bản ghi `JOB_CREATED` với `AI_AUTO_LAB` hoặc `HUMAN_APPROVED` |
| Đã áp dụng, hoàn tác hoặc gặp lỗi | Biên nhận Windows gắn đúng `operation_id` |

Biên nhận `APPLIED` cho thấy Executor ghi đã áp dụng. Để kết luận về tác động lên dịch vụ cần đối chiếu phép thử phía máy đích hoặc máy đối chứng. Relay bỏ các tác vụ `FUNCTIONAL_TEST`. Tin nhắn dùng các trường mã sự cố, mã tác vụ, loại tác vụ và thời điểm ghi nhận, không chuyển nhật ký gốc hay thông tin xác thực.

Nút **Trang trước** và **Trang tiếp** cập nhật cùng tin nhắn nhật ký. Tiêu đề dùng `dd/MM/yyyy HH:mm:ss UTC+07`, còn các dòng nhật ký giữ giờ UTC. Bot lưu hồ sơ có trường nhật ký đã chọn dưới dạng `.txt` sau mốc kết thúc và khi người trực xác nhận hoàn thành. Mỗi phần có SHA-256 và ghi độ phủ tham chiếu. Duy trì `bot.sqlite3` khi nâng cấp để tiếp tục phiên tra cứu và ghi nhận tệp đã gửi.

## Cấu hình trên SOC-AI

1. Dùng bot [DATN SOC Notifications](https://t.me/datn_soc_notifications_bot) đã tạo. Thêm bot vào nhóm Telegram riêng của đội trực và cấp quyền gửi tin. Chủ bot lấy token trong BotFather và nhập trực tiếp vào Telegram API credential của n8n trên SOC-AI. Giữ token ngoài source, báo cáo và tệp workflow.
2. Mở n8n và import `n8n-telegram.json` dưới dạng workflow mới. Trong **Receive controller status**, chọn Header Auth với tên `X-SOC-Notify-Key`. Giá trị là chuỗi bí mật riêng cho webhook nghe trên loopback. Có thể tạo tệp bằng `umask 077` rồi `openssl rand -hex 32 > notify-header.key` trong thư mục cấu hình riêng. Chọn giá trị tương ứng trong n8n Credentials.
3. Trong **Send status to SOC**, chọn Telegram credential và điền Chat ID của nhóm đích. **Return Telegram confirmation** trả JSON gồm `ok`, `message_id` và `chat_id`. Publish workflow. Dùng Production URL `http://127.0.0.1:5678/webhook/datn-response-notify` từ cùng SOC-AI khi n8n publish cổng 5678 chỉ trên loopback.
4. Dùng Python 3.11 trở lên. Chạy relay dưới tài khoản được phép đọc SQLite của bộ điều khiển. Với bản đang chạy WAL, giữ cùng thư mục cơ sở dữ liệu và các sidecar SQLite gốc. Đặt hàng đợi và tệp khóa trong thư mục có quyền hạn chế. Khởi tạo hàng đợi live một lần trước ca mới.

Nếu nhóm chưa biết Chat ID, gửi `/datn_chatid@datn_soc_notifications_bot` trong đúng nhóm sau khi thêm bot. Chạy đoạn sau trên SOC-AI để lấy ID của nhóm duy nhất vừa gửi lệnh. Token được nhập ẩn. Gói này chỉ dùng bot để gửi tin và dùng `getUpdates` ở bước cấu hình.

```sh
python3 - <<'PY'
from getpass import getpass
import json
from urllib.error import URLError
from urllib.request import urlopen

token = getpass("Telegram bot token: ").strip()
try:
    with urlopen(f"https://api.telegram.org/bot{token}/getUpdates", timeout=10) as response:
        updates = json.load(response)["result"]
except (URLError, ValueError, KeyError):
    raise SystemExit("Không đọc được getUpdates. Kiểm tra token và kết nối Telegram.") from None

ids = {
    message["chat"]["id"]
    for update in updates
    if (message := update.get("message"))
    and message["chat"]["type"] in ("group", "supergroup")
    and message.get("text") == "/datn_chatid@datn_soc_notifications_bot"
}
if len(ids) != 1:
    raise SystemExit("Cần đúng một nhóm gửi lệnh. Đối chiếu lại nhóm đích và quyền của bot.")
print(f"Chat ID: {ids.pop()}")
PY
```

Khởi tạo hàng đợi live một lần trước ca mới.

```sh
python3 relay.py \
  --source "$LAB_ROOT/state/control.sqlite3" \
  --queue "$NOTIFY_ROOT/notification-queue.sqlite3" \
  --url http://127.0.0.1:5678/webhook/datn-response-notify \
  --secret-file "$NOTIFY_ROOT/notify-header.key" \
  --start-now --once
```

Khởi chạy tiến trình thường trực bằng cùng lệnh, bỏ `--start-now --once`. Chỉ chạy một tiến trình relay cho hàng đợi. Giữ hàng đợi khi khởi động lại. Relay chặn gửi lại các mốc đã có `message_id`, giữ thứ tự theo sự cố và thử lại sau lỗi. Nếu Telegram đã nhận tin nhưng kết nối bị ngắt trước khi relay lưu xác nhận, lần thử lại có thể tạo tin trùng với cùng mã thông báo.

Trên Ubuntu có thể chạy relay bằng systemd để tiếp tục gửi sau khi khởi động lại. Cài tệp sau tại `/etc/systemd/system/datn-response-notify.service`, thay tài khoản vận hành và các đường dẫn ví dụ theo VM. Dùng cùng tài khoản và tệp hàng đợi đã khởi tạo ở bước trước.

```ini
[Unit]
Description=DATN SOC Telegram notification relay
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ubuntu
UMask=0077
ExecStart=/usr/bin/python3 /opt/datn-notify/relay.py --source /srv/datn-lab/state/control.sqlite3 --queue /srv/datn-notify/notification-queue.sqlite3 --url http://127.0.0.1:5678/webhook/datn-response-notify --secret-file /srv/datn-notify/notify-header.key
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
```

Chạy `sudo systemctl daemon-reload` rồi `sudo systemctl enable --now datn-response-notify`. Đối chiếu `systemctl status datn-response-notify` và `journalctl -u datn-response-notify`. Nếu dừng gửi tạm thời, dùng `sudo systemctl stop datn-response-notify` và giữ nguyên tệp hàng đợi. Việc này chỉ dừng kênh thông báo.

## Kiểm chứng

- Chạy `--inspect-only --once` với bản sao SQLite đã kiểm mã băm và một tệp hàng đợi riêng để kiểm đúng người cấp quyền, mã tác vụ và biên nhận của ca đã lưu. Chế độ này chỉ dựng bản tin trong hàng đợi cục bộ.
- Dùng nhóm thử đã cấu hình trong node Telegram và hai bản sao độc lập của `control.sqlite3` từ hồ sơ tương ứng. Bật thông báo nhóm trên điện thoại và khóa màn hình trước khi chạy. Dùng đúng đường dẫn cấu hình của chính máy SOC-AI.

```sh
python3 relay.py --source "$HTTP_4043_SNAPSHOT" \
  --queue "$NOTIFY_ROOT/replay-http-4043.sqlite3" \
  --url http://127.0.0.1:5678/webhook/datn-response-notify \
  --secret-file "$NOTIFY_ROOT/notify-header.key" \
  --replay-incident INC-FV3-7E7DD214BA6A

python3 relay.py --source "$ACCOUNT_2398_SNAPSHOT" \
  --queue "$NOTIFY_ROOT/replay-account-2398.sqlite3" \
  --url http://127.0.0.1:5678/webhook/datn-response-notify \
  --secret-file "$NOTIFY_ROOT/notify-header.key" \
  --replay-incident INC-FV3-68CCC4E68938
```

Mỗi lệnh chỉ gửi trạng thái của một sự cố và gắn nhãn **PHÁT LẠI BẰNG CHỨNG**. Nếu lệnh báo còn tin chờ, giữ nguyên tệp hàng đợi và chạy lại cùng lệnh sau khi kiểm tra kết nối. Lệnh trả kết quả `replay delivered=3` cho 4043 và `replay delivered=4` cho 2398 khi dùng đúng hai bản sao đã kiểm tra.

- Đối chiếu mã thông báo và mã sự cố với `message_id` trong hàng đợi. Chụp cửa sổ workflow ở Editor, ảnh hàng đợi hoặc biên nhận đã che dữ liệu nhạy cảm và tin thực nhận của hai luồng. Để chứng minh thông báo đẩy, chụp màn hình điện thoại với thông báo của nhóm thử. Tránh chụp BotFather hoặc phần nhập credential.
- Sau khi chụp, chọn Chat ID đích vận hành trong node Telegram và Publish. Khởi tạo relay live bằng hàng đợi riêng theo lệnh ở trên. Hồ sơ gốc tiếp tục chứng minh tác động, thẩm quyền và hoàn tác của hai ca.
