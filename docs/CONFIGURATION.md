# Cấu hình NativeAI

Trước khi chạy `deploy/preflight.py` ở [bước 2](INSTALL.md#2-thiết-lập-quyền-đọc), kiểm tra tên host và các chỉ số dự báo. Bộ cài giả định Apache phục vụ Zabbix tại `http://127.0.0.1/zabbix/`. Kiểm tra đường dẫn này trên máy chủ trước khi cấp token.

## Ánh xạ thiết bị

Nếu chưa có tệp cấu hình, sao chép [tệp mẫu](../config/examples/site.json) vào `~/.config/zabbix-ai/site.json`. Chỉ chỉnh bản sao. Ví dụ dưới đây minh họa một hệ thống có tên thiết bị khác với tên trên giao diện.

```json
{
  "hosts": {
    "Zabbix server": "monitor-01",
    "WEB-SRV": "web-01",
    "WIN-CLIENT": "desktop-01",
    "pfSense Firewall": "gateway-01"
  },
  "media_types": {}
}
```

1. Mở **Data collection → Hosts**. Đối chiếu tên kỹ thuật hoặc tên hiển thị của từng host. Thay bốn giá trị bên phải, giữ nguyên các khóa bên trái. Tên có phân biệt chữ hoa và chữ thường.
2. Kiểm tra mỗi tên chỉ ứng với một host đang bật, bốn host khác nhau và token đọc được cả bốn. Các vai trò xuất hiện trên giao diện thay cho tên hiển thị của máy đích. Tên sự kiện gốc vẫn có thể chứa tên thực.
3. Giữ `media_types` trống nếu chưa có kênh tương ứng. Khi đó báo cáo dùng số ID. Nếu có, lấy ID chính xác trong **Alerts → Media types** hoặc nhờ quản trị viên đối chiếu bằng `mediatype.get`. Chẳng hạn `{"telegram":"301","auto_l2":"302","audit":"303"}` là ba ID minh họa cho Telegram, phản ứng cấp 2 và nhật ký. Chỉ khai báo kênh thực có. Các ID là chuỗi số khác nhau. Thao tác này chỉ đặt nhãn.
4. Lần cài mới lưu ID đã tra vào `~/zabbix-ai-lab/site.local.json`. Chỉnh tệp đầu vào sau đó không tự thay cấu hình đang chạy. Khi đổi host, lưu bản sao cấu hình, kiểm tra ánh xạ trong môi trường thử riêng và đối chiếu lịch sử trước khi chuyển sang hệ thống mới. Không chạy lại bộ cài trên thư mục đang dùng.

## Chỉ số và dự báo

Mở **Monitoring → Latest data** và kiểm tra thời điểm nhận mẫu gần nhất. Cần ít nhất một cặp nguồn và dự báo hợp lệ cho chức năng phân tích hệ thống. Nên cấu hình ít nhất một cặp trên mỗi host. Mọi item có khóa bắt đầu bằng `lab.forecast.` trong phạm vi đều phải ánh xạ được.

Ví dụ nếu host có nguồn số `system.cpu.util` với đơn vị `%`, mở **Data collection → Hosts → Items → Create item** trên chính host đó. Nếu khóa thực tế khác, sao chép nguyên khóa nguồn kèm các tham số vào công thức. Chọn một nguồn có ý nghĩa phù hợp với tên và đơn vị.

| Trường | Ví dụ |
|---|---|
| Name | CPU dự báo sau 5 phút |
| Type | Calculated |
| Key | `lab.forecast.cpu.5m` |
| Type of information | Numeric (float) |
| Units | `%` |
| Update interval | `1m` |
| Formula | `forecast(//system.cpu.util,1h,5m,"linear","value")` |

- Giữ nguyên định dạng công thức, dấu ngoặc kép và vị trí dấu phẩy. `//` chỉ host hiện tại. `1h` là cửa sổ mẫu và `5m` là khoảng dự báo. Cả hai tối đa 24 giờ. Nguồn và dự báo phải cùng đơn vị, đang bật và ở dạng số.
- Với cổng mạng, chọn một chỉ số dạng số, chẳng hạn độ trễ ICMP, và dùng đúng đơn vị của nguồn. Không gán khóa CPU cho thiết bị không thu thập CPU. Không tạo số liệu thay thế.
- Xem lại **Latest data** để phát hiện item không được hỗ trợ. Cần thời gian tích lũy mẫu. Báo cáo có thể thiếu dự báo ngay cả khi bước chuẩn bị đã đạt. Các chỉ số `lab.timeleft.` và `lab.risk.` là tùy chọn và cần cấu hình riêng.
- Muốn theo dõi HTTP, đối chiếu kịch bản web và tên bước trong [bảng thiết bị](INSTALL.md). Dữ liệu Windows, ICMP và SNMP phụ thuộc agent, template và quyền giám sát trên máy đích.

## Tệp riêng và chi phí

| Đường dẫn tương đối từ thư mục nhà | Nội dung |
|---|---|
| `.config/zabbix-ai/site.json` | Ánh xạ khi cài đặt |
| `.config/zabbix-ai/zabbix-api.token` | Token chỉ đọc |
| `.config/zabbix-ai/deepseek-api.key` | Khóa riêng nếu được phép gọi AI |
| `zabbix-ai-lab/data/analysis-policy.json` | Chính sách do bộ cài khởi tạo |
| `zabbix-ai-lab/data/analysis.sqlite3` và `zabbix-ai-lab/api-usage.jsonl` | Kho báo cáo và nhật ký sử dụng |

Đặt thư mục riêng ở quyền 700 và các tệp cấu hình ở quyền 600. Không đặt giá trị bí mật vào Git, dòng lệnh, ảnh minh họa hoặc tệp systemd. Ứng dụng đọc tệp trực tiếp, không dùng `.env`. Chỉ bật gọi có phí sau khi đối chiếu mô hình, đơn giá, ngày kiểm tra và giới hạn với tài khoản của bạn. Nếu chưa xác nhận được, giữ chế độ mặc định.

## Phản ứng sự cố

Các bài kiểm thử sử dụng mạng mẫu `192.168.110.0/24` cho quản trị, `192.168.120.0/24` cho máy web, `192.168.130.0/24` cho máy trạm và `192.168.140.0/24` cho vùng thử. NativeAI không yêu cầu thay đổi cấu hình mạng theo các địa chỉ này.

- Đọc `backend/response_v3/config.py` để hiểu quan hệ giữa host, vùng mạng, danh sách bảo vệ và Trigger. ID, tên tài khoản và đường dẫn khóa đều là ví dụ. Thay riêng IP ở đây không đủ để triển khai phản ứng trên mạng khác.
- Đọc `tests/test_response.py` để xem cách mô phỏng sự kiện HTTP, RDP, Defender, thời gian chờ, ngoại lệ và hoàn tác. Không cần thông tin đăng nhập máy đích.
- Mã tham khảo có các biểu thức Trigger và quy tắc phản ứng phụ thuộc mạng. Bộ cài không tạo Action, Media Type, webhook hay quy tắc tường lửa. Chế độ mô phỏng chặn lệnh quản trị, khởi động dịch vụ phản ứng, kết nối SSH, gửi Telegram và ghi dữ liệu Trapper. Không dùng tệp `.service.example` để vận hành.
- Trước khi thiết kế quy tắc phản ứng cho một hệ thống khác, hãy kiểm tra ID, phân quyền, ngoại lệ quản trị, cơ chế khôi phục, phạm vi và thời hạn phản ứng. Không dùng các ID mẫu để tác động vào cấu hình hiện có.

## Xử lý lỗi khi cài

| Hiện tượng | Cách kiểm tra |
|---|---|
| `Expected a private non-empty file` | Kiểm tra đúng tài khoản, tệp thường có nội dung và quyền 600. Không in token. |
| `Missing, ambiguous or disabled host` | Kiểm tra tên, quyền đọc, trạng thái bật và tên trùng giữa các host. |
| `Forecast configuration` | Kiểm tra kiểu dữ liệu, đơn vị và công thức. Cửa sổ lấy mẫu và khoảng dự báo phải lớn hơn 0 và không quá 24 giờ. |
| `Check item.get access` | Kiểm tra quyền, công thức, đơn vị và khóa nguồn của tất cả item dự báo. |
| `Unexpected files` hoặc mã kiểm tra sai | Dùng bản clone sạch. Chạy Python với `-B` để tránh sinh bộ nhớ đệm trong mã nguồn. |
| Thiếu menu | Kiểm tra quyền quản trị, trạng thái module, dịch vụ và Unix socket. |
| `paid_disabled` | Bình thường khi cài mới. Xem bước 4 trong INSTALL.md nếu cần gọi DeepSeek. |
| Cần đối soát hoặc giá hết hạn | Giữ nguyên kho và nhật ký. Kiểm tra chính sách cùng lịch sử giao dịch trước khi gọi tiếp. |

Quay lại [bước cài mới](INSTALL.md#3-cài-mới) sau khi kiểm tra xong.
