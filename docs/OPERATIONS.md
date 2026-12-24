# Vận hành NativeAI

## Kiểm tra kết nối và dữ liệu

Đăng nhập máy chủ Zabbix bằng tài khoản Linux `zbxlab`. Từ thư mục chứa `README.md`, kiểm tra dịch vụ, socket và khả năng đọc dữ liệu.

```bash
systemctl is-active zabbix-ai-native
test -S /run/zabbix-ai-native/bridge.sock && echo "Socket OK"
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --all-hosts
```

Hai lệnh đầu cần trả về `active` và `Socket OK`. Lệnh cuối chuẩn bị yêu cầu cho toàn hệ thống và bốn host, mỗi phạm vi gồm 1 giờ, 6 giờ và 24 giờ. Bỏ `--all-hosts` nếu chỉ cần kiểm tra toàn hệ thống.

Để kiểm tra thêm một sự cố, lấy mã sự kiện trong **Monitoring → Problems** và nhập khi được hỏi.

```bash
read -rp "Event ID: " event_id
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --event "$event_id"
```

Mỗi dòng kết quả cho biết phạm vi, kích thước yêu cầu theo byte, trạng thái và số giây còn phải chờ. Lệnh chỉ đọc dữ liệu, không gửi yêu cầu tới DeepSeek. Khi chế độ trả phí tắt, công cụ mô phỏng bước kiểm tra chính sách.

| Kết quả | Ý nghĩa và cách xử lý |
|---|---|
| `admitted` | Yêu cầu đáp ứng chính sách nội bộ. Kết nối và số dư DeepSeek chưa được kiểm tra. |
| `reused` | Đã có kết quả khớp với yêu cầu. Mở **Đối chiếu & Lịch sử** để xem lại. |
| `cooldown` | Chờ số giây ghi trên dòng tương ứng. Các lượt phân tích toàn hệ thống và từng thiết bị dùng chung thời gian chờ, mặc định 5 phút. |
| `pricing_review_required` | Kiểm tra mô hình, đơn giá và ngày cập nhật trong chính sách chi phí. |
| `Check failed at` | Xem bước bị lỗi và đối chiếu với [bảng xử lý lỗi](CONFIGURATION.md#xử-lý-lỗi-khi-cài). |

Nếu dịch vụ không chạy, xem nhật ký trên máy chủ. Lọc thông tin riêng tư trước khi chia sẻ.

```bash
systemctl status zabbix-ai-native --no-pager
sudo journalctl -u zabbix-ai-native -n 50 --no-pager
```

## Đọc báo cáo

- **Hệ thống** hiển thị mẫu gần nhất và biểu đồ theo khung giờ đã chọn. Nếu biểu đồ có khoảng trống, kiểm tra thời điểm nhận mẫu trong **Monitoring → Latest data** và thời gian thiết bị ngừng hoạt động.
- **Sự cố** hiển thị diễn biến theo mã sự kiện. Đối chiếu thời điểm phát hiện, thao tác phản ứng và thời điểm đóng. Một sự kiện đã đóng vẫn có thể cần kiểm tra nguyên nhân.
- **Đối chiếu & Lịch sử** cho phép mở lại báo cáo khi mất kết nối với DeepSeek. Kiểm tra thiết bị, khoảng thời gian và ngày tạo báo cáo trước khi so sánh với dữ liệu hiện tại.

Mở mã bằng chứng bên cạnh nhận định để xem dữ liệu nguồn. Nếu ứng dụng bổ sung tiền tố `E` cho mã bằng chứng dựa trên danh mục đã gửi, `normalization_applied` ghi lại thay đổi và `original_provider_result` lưu phản hồi ban đầu.

### Đối chiếu sự cố

| Loại sự cố | Host | Dữ liệu cần kiểm tra |
|---|---|---|
| HTTP | WEB-SRV | Mã phản hồi, độ trễ, lưu lượng và thời điểm dịch vụ phản hồi trở lại |
| Đăng nhập RDP | WIN-CLIENT | Nhật ký đăng nhập, thời điểm cảnh báo và bản ghi phản ứng hoặc hoàn tác nếu có |
| Windows Defender | WIN-CLIENT | Trạng thái bảo vệ thời gian thực trước và sau cảnh báo |

[Phần mô phỏng phản ứng](CONFIGURATION.md#phản-ứng-sự-cố) chạy độc lập với NativeAI. Phân tích AI không thực thi lệnh trên thiết bị.

## Chi phí và lỗi kết nối

Trước mỗi lượt gọi có phí, ứng dụng kiểm tra số dư DeepSeek. Số dư sau khi trừ khoản dự phòng cho lượt mới phải còn ít nhất 1 USD. Nếu không đọc được số dư, ứng dụng dừng yêu cầu.

Nếu kết nối bị ngắt sau khi gửi yêu cầu, ứng dụng có thể giữ khoản dự phòng vì chưa xác định được chi phí. Kiểm tra lịch sử trước khi thử lại. Nếu giao diện cho phép, chờ hết thời gian nghỉ rồi xác nhận lượt mới. Khi có thông báo cần đối soát, giữ nguyên nhật ký và kiểm tra giao dịch với nhà cung cấp.

## Sao lưu và khôi phục

Trước khi cài đặt, tạo bản sao lưu hoặc snapshot máy chủ. Để khôi phục một hệ thống đang sử dụng, cần sao lưu cả cấu hình và cơ sở dữ liệu Zabbix, [dữ liệu riêng của NativeAI](CONFIGURATION.md#tệp-riêng-và-chi-phí) và cấu hình các máy liên quan. Dùng cơ chế sao lưu nhất quán của SQLite cho kho báo cáo. Bảo vệ bản sao chứa khóa và token.

Nếu cài đặt bị gián đoạn trước khi chép module, xem đường dẫn `~/.nativeai-incomplete.XXXXXXXX/backend` mà bộ cài in ra. Nếu đã chép module và cần gỡ bản cài vừa tạo, thực hiện theo thứ tự sau.

1. Tắt **AI Analysis - Security Lab** trong **Administration → General → Modules** nếu module đã bật.
2. Nếu đã tạo dịch vụ, chạy `sudo systemctl disable --now zabbix-ai-native`.
3. Sao lưu các tệp vừa tạo trước khi di chuyển chúng ra khỏi đường dẫn cài đặt. Kiểm tra tệp dịch vụ `/etc/systemd/system/zabbix-ai-native.service`, thư mục tùy chỉnh `zabbix-ai-native.service.d/`, module `/usr/share/zabbix/modules/NativeAI` và thư mục ứng dụng `/home/zbxlab/zabbix-ai-lab`.
4. Sau khi di chuyển tệp dịch vụ, chạy `sudo systemctl daemon-reload`. Kiểm tra lại các đường dẫn trước khi cài mới.

Giữ lại báo cáo và nhật ký chi phí phát sinh sau thời điểm tạo snapshot. Không ghi đè cơ sở dữ liệu đang dùng bằng kho trống.
