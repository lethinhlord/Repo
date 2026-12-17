# Bàn giao Telegram trên SOC-AI

Dùng bản vận hành `lab-response-v1.0.3` đang có trên SOC-AI. Cài bổ sung relay và workflow gửi Telegram từ nhánh `feat/lab-telegram-notifications`. Hai hồ sơ nghiệm thu dùng để phát lại là HTTP C2, execution **4043**, và Account, execution **2398**. Hai phép phát lại đọc bản sao cơ sở dữ liệu và gửi tin thử. Hệ thống phản ứng và các bằng chứng gốc vẫn dùng kết quả nghiệm thu hiện có.

## 1. Chuẩn bị mã nguồn, thư mục và tài khoản chạy

Đăng nhập SOC-AI bằng tài khoản vận hành hiện có. Kiểm tra `python3 --version` từ 3.11 trở lên và truy cập được giao diện n8n trên VM. Nếu n8n chỉ lắng nghe tại `127.0.0.1:5678`, dùng trình duyệt trên VM hoặc dùng SSH tunnel từ máy đang chụp. N8n và relay đều cần kết nối ra Telegram Bot API qua HTTPS.

```sh
git clone --single-branch --branch feat/lab-telegram-notifications https://github.com/lethinhlord/Repo.git "$HOME/datn-notify-src"
git -C "$HOME/datn-notify-src" rev-parse HEAD
SRC="$HOME/datn-notify-src/docs/lab-response/notifications"
NOTIFY="$HOME/datn-notify"
umask 077
mkdir -p "$NOTIFY"/{bin,state}
install -m 0600 "$SRC"/relay.py "$SRC"/bot.py "$SRC"/evidence.py "$SRC"/case_archive.py "$NOTIFY/bin/"
test -f "$NOTIFY/state/notify-header.key" || openssl rand -hex 32 > "$NOTIFY/state/notify-header.key"
```

Dùng lại tệp khóa đã cấu hình khi cài lần sau. Kiểm tra đường dẫn `control.sqlite3` đang dùng bằng cấu hình `state_dir` của bộ điều khiển hoặc file Compose đang triển khai. Tài khoản chạy relay và bot cần đọc được file SQLite và sidecar của nó. Giữ quyền hiện có của bộ điều khiển và đặt hàng đợi thông báo tại `$NOTIFY/state`.

## 2. Cấu hình bot và nhóm thử

1. Tạo hoặc chọn một nhóm Telegram riêng của đội trực. Thêm [DATN SOC Notifications](https://t.me/datn_soc_notifications_bot) với quyền gửi tin. Giữ Privacy Mode của bot. Người sở hữu bot lấy token từ [BotFather](https://t.me/BotFather) và nhập trực tiếp vào Telegram credential trong n8n.
2. Trước khi chạy tiến trình đọc nút, điền Chat ID của nhóm và Telegram user ID của Kiên/Thịnh. Với bot mới, dùng lệnh nhận diện ở mục dưới. Tên hiển thị hoặc username không dùng để cấp quyền do có thể thay đổi.
3. Đọc token vào file riêng cho tiến trình xử lý nút. Thực hiện trong terminal **Bash** của tài khoản vận hành.

```sh
umask 077
read -rs -p 'Telegram bot token: ' BOT_TOKEN
printf '\n'
printf '%s\n' "$BOT_TOKEN" > "$NOTIFY/state/telegram.token"
unset BOT_TOKEN
chmod 600 "$NOTIFY/state/telegram.token"
```

### Lấy Chat ID và hai user ID

Dừng tiến trình polling cũ của **chính bot này** nếu đã chạy. Nhờ hai người gửi lần lượt `/datn_kien@datn_soc_notifications_bot` và `/datn_thinh@datn_soc_notifications_bot` **trong đúng nhóm thử**. Chạy đoạn dưới. Telegram có thể cần lượt đầu để chọn kiểu cập nhật `message`. Nếu chương trình chưa thấy đủ, gửi lại hai lệnh trong đúng nhóm rồi chạy lại. Dùng IDs in ra để gán biến ở bước sau.

```sh
python3 - "$NOTIFY/state/telegram.token" <<'PY'
from pathlib import Path
import json
import sys
from urllib.error import URLError
from urllib.request import Request, urlopen

token = Path(sys.argv[1]).read_text().strip()
names = {"/datn_kien@datn_soc_notifications_bot": "KIEN",
         "/datn_thinh@datn_soc_notifications_bot": "THINH"}
request = Request(f"https://api.telegram.org/bot{token}/getUpdates",
                  data=b'{"allowed_updates":["message"],"limit":100}',
                  headers={"Content-Type": "application/json"})
try:
    with urlopen(request, timeout=10) as response:
        updates = json.load(response)["result"]
except (URLError, ValueError, KeyError):
    raise SystemExit("Không đọc được Telegram. Kiểm tra kết nối, token và tiến trình polling.") from None

found = {"KIEN": set(), "THINH": set()}
for update in updates:
    message = update.get("message", {})
    role = names.get(message.get("text"))
    chat = message.get("chat", {})
    user = message.get("from", {})
    if role and chat.get("type") in {"group", "supergroup"} and user.get("id"):
        found[role].add((chat["id"], user["id"]))
if any(len(values) != 1 for values in found.values()):
    raise SystemExit("Cần đúng một người gửi mỗi lệnh trong cùng một nhóm thử.")
[(chat_k, kien)], [(chat_t, thinh)] = found["KIEN"], found["THINH"]
if chat_k != chat_t or kien == thinh:
    raise SystemExit("Đối chiếu lại nhóm và hai người nhận ca.")
print(f"CHAT_ID={chat_k}\nKIEN_ID={kien}\nTHINH_ID={thinh}")
PY
```

## 3. Import workflow thông báo vào n8n

Mở **Workflows → Import from File** và chọn `n8n-telegram.json`. Nếu đã import phiên bản gửi tin cũ, cập nhật đúng workflow đó hoặc dừng riêng workflow Telegram cũ trước khi Publish bản mới. Workflow `DATN Lab Live Response` tiếp tục chạy với cấu hình hiện có.

| Node | Cài đặt và kiểm tra |
| --- | --- |
| **Receive controller status** | POST, Path `datn-response-notify`, Authentication `Header Auth`. Tạo credential với Name `X-SOC-Notify-Key` và Value lấy từ `notify-header.key`. Respond chọn **Using Respond to Webhook node**. |
| **Send status to SOC** | Resource **Message**, Operation **Send Message**. Chọn Telegram credential, điền đúng Chat ID nhóm thử. Reply Markup là **Inline Keyboard**. Giữ ba nút theo từng tin: xem trạng thái, **Hồ sơ sự cố**, **Nhật ký**. |
| **Return Telegram confirmation** | Trả JSON có `ok`, `message_id`, `chat_id`. Hai mã cuối dùng để gắn nút với đúng tin trong đúng nhóm. |

Chọn **Publish**. Dùng Production URL `http://127.0.0.1:5678/webhook/datn-response-notify`. Nếu đổi cổng host do cấu hình đang chạy, lấy URL theo listener của VM và sửa các lệnh dưới.

## 4. Phát lại đúng hai hồ sơ

Lấy `control.sqlite3` và `live.sqlite3` của **HTTP 4043** trong gói `DATN-KIEN-HANDOVER-V103-FINAL-20261201T104332Z/evidence/final-snapshots/`. Với **Account 2398**, dùng `control.sqlite3` trong thư mục snapshot `account-enrollment-*/` và `live/live.sqlite3` của cùng snapshot trong gói `DATN-KIEN-HANDOVER-SUPPLEMENT-VERIFIED-20261201T042107Z`. Giữ các sidecar SQLite đi kèm đúng thư mục, nếu có. Đối chiếu SHA-256 theo manifest trước khi phát lại. Với DB đang chạy, tạo snapshot bằng SQLite backup API hoặc dùng snapshot đã nghiệm thu.

```sh
HTTP_DB='/duong-dan/backup-http-4043/control.sqlite3'
HTTP_LIVE='/duong-dan/backup-http-4043/live.sqlite3'
ACCOUNT_DB='/duong-dan/backup-account-2398/control.sqlite3'
ACCOUNT_LIVE='/duong-dan/backup-account-2398/live/live.sqlite3'
WEBHOOK='http://127.0.0.1:5678/webhook/datn-response-notify'

cd "$NOTIFY"
python3 bin/relay.py --source "$HTTP_DB" --queue state/replay-http.sqlite3 \
  --url "$WEBHOOK" --secret-file state/notify-header.key \
  --replay-incident INC-FV3-7E7DD214BA6A
python3 bin/relay.py --source "$ACCOUNT_DB" --queue state/replay-account.sqlite3 \
  --url "$WEBHOOK" --secret-file state/notify-header.key \
  --replay-incident INC-FV3-68CCC4E68938
```

Kỳ vọng `replay delivered=3` và `replay delivered=4`. HTTP có **cấp tác vụ → áp dụng → hoàn tác**. Account có **cần xem xét → cấp tác vụ có người phê duyệt → áp dụng → hoàn tác**. Các tin ghi **PHÁT LẠI BẰNG CHỨNG**. Nếu còn `pending`, giữ hai file hàng đợi, kiểm tra lỗi node Telegram rồi chạy lại đúng lệnh sau khoảng chờ. Relay bỏ qua tin đã có xác nhận.

Dùng terminal thứ hai, điền ba biến từ nhóm thử và chạy tiến trình đọc nút. Gán lại `NOTIFY` và bốn biến đường dẫn SQLite nếu shell mới chưa có biến.

```sh
CHAT_ID='ID_NHOM'
KIEN_ID='ID_KIEN'
THINH_ID='ID_THINH'
cd "$NOTIFY"
python3 bin/bot.py --token-file state/telegram.token --state state/bot.sqlite3 \
  --chat-id "$CHAT_ID" --kien-id "$KIEN_ID" --thinh-id "$THINH_ID" \
  --stream state/replay-http.sqlite3 "$HTTP_DB" \
  --stream state/replay-account.sqlite3 "$ACCOUNT_DB" \
  --log-source "$HTTP_DB" "$HTTP_LIVE" \
  --log-source "$ACCOUNT_DB" "$ACCOUNT_LIVE"
```

Giữ duy nhất một tiến trình `getUpdates` cho bot. Một lần nhấn sau khi hàng đợi ghi nhận `message_id` sẽ mở nội dung tương ứng. Nếu nút báo chưa đối chiếu được, kiểm tra cấu hình `--stream`, Chat ID, và phiên bản của workflow.

Khi dùng đúng các snapshot đã đối chiếu, mục **Nhật ký nguồn** của 4043 lấy được 74 dòng Wazuh trong 76 tham chiếu tổng, gồm 8 HTTP và 8 flow. Ca 2398 lấy được 9 dòng Wazuh trong 10 tham chiếu tổng, gồm 8 sự kiện 4625 và 1 sự kiện 4624. Số tham chiếu tổng có thể gồm dữ liệu khác ngoài dòng Wazuh lưu trong `live.sqlite3`. Khi chụp, giữ nguyên số liệu bot trả về.

Mở các dòng log lần đầu để hiện khung xem nhật ký. Các nút **Trang trước** và **Trang tiếp** cập nhật nội dung ngay trong khung này. Tiêu đề bản tin, hồ sơ và tệp dùng định dạng ngày/tháng/năm, giờ:phút:giây theo UTC+07. Thời gian trong các dòng nhật ký giữ UTC.

## 5. Đọc và sử dụng nút trên Telegram

| Nút hoặc tình huống | Kết quả |
| --- | --- |
| **Xem xét / Xem tác vụ / Xem áp dụng / Xem hoàn tác / Xem kết quả** | Mốc của tin đã chọn, phương thức xử lý, mã tác vụ, thẩm quyền và trạng thái hiện tại theo kho điều khiển. |
| **Hồ sơ sự cố** | Mã sự cố, họ, xác suất, Risk, Severity, chất lượng, Threat Intelligence, nguồn quan sát, nguồn lưu, số liên kết nhật ký, execution n8n, cửa sổ UTC và trạng thái điều phối nếu có. Các chỉ số quan sát gồm HTTP/kết nối/cảnh báo Suricata hoặc số lần xác thực thành công, thất bại và số tài khoản đích, tùy họ sự cố. |
| **Nhật ký → Mở các dòng log** | Dòng `audit` hoặc `receipts`, tối đa 12 biên nhận cùng tác vụ, và từng đoạn log nguồn đã ghép với hồ sơ. Bản tin nêu số tham chiếu khớp thật. Mỗi trang log gồm 5 dòng UTC và trường định danh: Windows Event ID, EventRecordID, LogonType hoặc Suricata flow_id, cổng, phương thức, mã HTTP, mã rule nếu nguồn có. Các trường còn lại xem trong VM. |
| **Tệp bằng chứng TXT** | Gửi một bản tổng hợp vào chính cuộc chat, gồm thông số sự cố, audit điều khiển, tác vụ, biên nhận Executor và toàn bộ dòng Wazuh đối chiếu được dưới dạng đã lọc trường. Bot tự gửi sau mốc kết thúc và sau khi người được phân công xác nhận hoàn thành. File dùng UTF-8 và caption có SHA-256 từng phần. |
| **Phê duyệt cho người trực → Kiên/Thịnh** | Áp dụng với ca live dương cần xem xét, còn hạn và đạt Risk điều phối mặc định 0,60. Ghi ai phân công và ai nhận. Nút xác nhận chỉ có tác dụng với đúng tài khoản đã nhận ca. |
| **Xác nhận hoàn thành → Hoàn thành phiên phản ứng** | Ghi xác nhận của người được phân công, sau khi họ đã lưu bằng chứng vận hành. Trạng thái này là xác nhận của người trực. |
| **Đề nghị AI xử lý** | Với C2 còn hạn, Risk mặc định từ 0,65, chưa có tác vụ và không có điều kiện chặn ngoài việc đang ở SHADOW. Nút ghi ý định điều phối. Chính sách và quyền `ARM` vẫn do bộ điều khiển quản lý. |
| **AI đã xử lý / gặp lỗi** | Bot hiển thị kết quả thao tác khi Executor trả biên nhận áp dụng, hoàn tác hoặc lỗi. Đối chiếu hiệu lực với phép kiểm phía máy đích. |

Bot nhận nút từ đúng nhóm và hai user ID đã khai báo. Bot ghi phân công vào cơ sở dữ liệu riêng, giữ một lựa chọn hiện hành theo ca. Một lần nhấn lặp hoặc một tài khoản khác xác nhận không thay đổi người đã nhận ca. Ca phát lại chỉ dùng tra cứu và chụp ảnh. Quyền phản ứng Account vẫn theo luồng phê duyệt có SID, snapshot và chấp nhận rủi ro khi cần của SOC-AI.

Giữ file `bot.sqlite3` khi khởi động lại. File này ghi nhận phần TXT Telegram đã nhận và con trỏ theo từng cuộc chat. Lần chạy đầu với một hàng đợi cũ sẽ lưu TXT cho các mốc kết thúc đã có trong hàng đợi đó. Khi chụp hai ca, chỉ đưa hai hàng đợi phát lại vào phiên thử. Kiểm tra mỗi ca kết thúc có tệp đính kèm và tên tệp khớp mã sự cố. Log gốc, SID, nội dung tự do và thông tin xác thực lưu trong SOC-AI. Tệp TXT ghi độ phủ thực tế để tra các tham chiếu còn thiếu trên VM.

## 6. Chụp đủ năm vị trí bôi xám trong báo cáo

Giữ nguyên hồ sơ 4043 và 2398. Dùng các màn hình sau, ưu tiên lịch sử đã lưu. Chụp tách thành nhiều ảnh nếu phải thu nhỏ quá mức mới thấy đủ trường.

| Vị trí Word/PDF | Mở đúng màn hình và giữ đúng chi tiết |
| --- | --- |
| **Mục 2.24.1, Wazuh** | Wazuh Dashboard → **Agents** → tìm `WIN11-TARGET`, `NET-SENSOR`. Giữ cột tên, trạng thái và thông tin nhận diện nguồn. Với HTTP 4043, dùng ảnh Archives đã lưu hoặc mở bản ghi gốc trên VM. Giữ cùng `flow_id`, cổng nguồn **65401** và loại `http`/`flow` trong hai ảnh nếu cần. Nếu Discover chỉ có Alerts, dùng bằng chứng Archives. |
| **Mục 2.24.4, dịch vụ và Executor** | Trên SOC-AI dùng màn hình quản trị Docker đã có → Containers → chọn dịch vụ điều khiển và n8n. Giữ tên container, image và trạng thái. Trên Windows mở **Task Scheduler → Task Scheduler Library**, tìm tác vụ Executor đã cài và giữ tên, trạng thái, lần chạy gần nhất. Tách ảnh Linux/Windows. |
| **Mục 2.25.3, workflow Telegram** | n8n → **Workflows → DATN Lab Response Notifications → Editor**. Chụp canvas đủ 3 node nối nhau. Chụp thêm node **Send status to SOC**, để thấy Resource, Operation và Inline Keyboard. Che Credential, Chat ID và mọi giá trị xác thực. |
| **Mục 3.23, HTTP 4043** | Mở nhóm thử → tìm `INC-FV3-7E7DD214BA6A`. Chụp tin **AI tự động phản ứng** cùng giờ UTC+07, mã tác vụ và cách xử lý Windows Firewall. Chụp hồ sơ và trang 2/15 sau khi bấm **Trang tiếp**. Giữ số trang, cổng 65401 và flow_id khi xuất hiện. Chụp thêm tệp TXT có tên ca và SHA-256. |
| **Mục 3.23, Account 2398** | Tìm `INC-FV3-68CCC4E68938`. Chụp tin **Người vận hành phê duyệt** và ngày giờ. Mở **Hồ sơ sự cố**, giữ Risk, Severity, Windows Security và execution 2398. Chụp riêng trang 2/2 chứa Event ID 4624, nút **Trang trước**, và tệp TXT có mã ca. Nếu cần chứng minh thông báo đẩy, chụp màn hình khóa riêng. |

Chọn ảnh nét, giữ độ rộng thuận tiện để đọc mã, tránh ảnh BotFather hoặc ô credential. Nếu thiếu riêng ảnh thông báo đẩy sau lần gửi đầu, dùng nhóm thử khi đã sẵn sàng chụp và một hàng đợi phát lại mới có tên riêng. Mỗi file mới có chủ đích gửi một bộ tin thử mới.

## 7. Chuyển sang nhóm vận hành

Cập nhật Chat ID tại node Telegram và Publish. Tạo hàng đợi live riêng với `--start-now --once` theo README, sau đó chạy relay thường trực. Bổ sung `--stream <hàng-đợi-live> <control.sqlite3>` và `--log-source <control.sqlite3> <live.sqlite3>` của cùng bản chạy cho tiến trình bot. Kiểm tra vị trí `live.sqlite3` trên VM bằng cấu hình triển khai. Giữ stream phát lại nếu vẫn cần tra cứu các ảnh cũ từ nhóm thử. Thêm từng chat được phép bằng `--chat-id`. Trước khi bật, đối chiếu các Chat ID được cấp quyền và danh sách hai người trực.

Để giữ các nút hoạt động sau khi đăng xuất, đặt lệnh `bot.py` đã kiểm trong một systemd unit riêng. Sao mẫu service relay trong README sang tên `datn-response-telegram-buttons.service`, đổi `Description` và `ExecStart` thành lệnh bot với đường dẫn tuyệt đối. Giữ `User` là tài khoản đã chuẩn bị tệp. Thêm `WorkingDirectory` trỏ tới thư mục `datn-notify`. Sau đó dùng `sudo systemctl daemon-reload` và `sudo systemctl enable --now datn-response-telegram-buttons`. Dừng phiên chạy tay trước để mỗi bot chỉ có một tiến trình polling.

Khi bàn giao, gửi bản Word có năm vị trí ảnh đã điền, ảnh gốc của từng nhóm, SHA Git đã cài và tên các execution tương ứng. Các tài liệu tham khảo cho trình tự xử lý, cấu hình nút và phân công nằm ở [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final), [Microsoft Sentinel Incident Investigation](https://learn.microsoft.com/en-us/azure/sentinel/incident-investigation), [Telegram Bot API](https://core.telegram.org/bots/api#callbackquery) và [n8n Telegram Message operations](https://docs.n8n.io/integrations/builtin/app-nodes/n8n-nodes-base.telegram/message-operations/).
