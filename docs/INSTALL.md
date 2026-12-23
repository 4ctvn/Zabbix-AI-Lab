# Cài đặt NativeAI trên máy mới

## Phạm vi

Bộ cài dùng cho máy Zabbix mới và từ chối chạy nếu đã có thư mục ứng dụng, module hoặc dịch vụ cùng tên. Không dùng để cập nhật hệ thống đã có. Chế độ mặc định cho phép xem dữ liệu và chuẩn bị yêu cầu. Phần gọi AI có phí cần bật riêng. Bộ cài không tạo host, template, Trigger, Media Type, Action, tài khoản hay dịch vụ phản ứng.

## 1. Chuẩn bị máy đích

- Ubuntu 24.04, Zabbix 7.0.32 LTS với Apache, nhóm www-data, frontend ở `/usr/share/zabbix`, module ở `/usr/share/zabbix/modules` và API nội bộ `http://127.0.0.1/zabbix/api_jsonrpc.php`.
- Tài khoản Linux `zbxlab` có thư mục nhà `/home/zbxlab` và được phép dùng sudo để cài module, khởi động dịch vụ. Chạy lệnh cài bằng tài khoản này.
- Bốn host đang bật. Tên trong bảng là vai trò trên giao diện. Bạn có thể ánh xạ tên kỹ thuật hoặc tên hiển thị khác trong tệp riêng. Bộ cài tra ID qua `host.get` và lưu vào `~/zabbix-ai-lab/site.local.json`. Bộ cài không đổi tên host trên Zabbix.

| Tên | Dữ liệu cần có |
|---|---|
| Zabbix server | Agent Linux, CPU, bộ nhớ, ổ đĩa, lưu lượng |
| WEB-SRV | Agent Linux và kịch bản WEB-SRV HTTP Monitoring với bước Homepage |
| WIN-CLIENT | Agent Windows, ổ C, dịch vụ, hiệu năng, nhật ký theo quyền đã cấp |
| pfSense Firewall | ICMP, SNMP và các giao diện WAN, MGMT, DMZ |

Dữ liệu dự báo phụ thuộc các item tính toán, lịch sử và khóa item trong hệ thống Zabbix nguồn. Sao chép template phù hợp và rà lại đơn vị trên máy đích. Gói không kèm bản xuất các đối tượng quản trị. Số mẫu ít hoặc thiếu item có thể khiến một số chuỗi chưa có dự báo.

### Chuẩn bị tài khoản và mã nguồn

Dùng máy thử riêng. Nếu chưa có tài khoản `zbxlab`, quản trị viên có thể tạo bằng `sudo adduser zbxlab`. Cấp quyền cài đặt theo chính sách của máy. Đăng nhập bằng tài khoản này, kiểm tra `whoami` và `echo "$HOME"` trước khi tiếp tục. Mẫu systemd và bộ cài cùng dùng tên này.

Chép URL HTTPS từ nút **Code** của kho. Nếu đã có ZIP, giải nén và vào thư mục chứa README.md thay cho bước clone.

```bash
sudo apt-get install git python3-venv php-cli unzip
read -rp "Git URL: " repo
git clone -- "$repo" Zabbix-AI-Lab
cd Zabbix-AI-Lab
sha256sum --quiet -c SHA256SUMS
```

Chạy [kiểm thử ngoại tuyến](../README.md#kiểm-thử-ngoại-tuyến) trước khi cài. Bộ cài NativeAI tạo môi trường ảo không dùng pip. Tệp requirements.txt chỉ dành cho dashboard Flask độc lập. Giữ nguyên các tệp đã có trong SHA256SUMS.

## 2. Thiết lập quyền đọc

Tạo tài khoản chỉ đọc cho bốn host và cấp API token riêng. Các phương thức ứng dụng dùng gồm host.get, hostgroup.get, item.get, history.get, trend.get, trigger.get, problem.get, event.get và alert.get. Thiếu quyền alert.get có thể khiến báo cáo không hiển thị đủ thông tin cảnh báo.

Tạo thư mục riêng và nhập token bằng trình soạn thảo tại máy đích. Chỉ lưu giá trị token trên một dòng. Không đặt token trong thư mục mã hoặc dòng lệnh.

```bash
umask 077
mkdir -p ~/.config/zabbix-ai
chmod 700 ~/.config/zabbix-ai
cp -n config/examples/site.json ~/.config/zabbix-ai/site.json
chmod 600 ~/.config/zabbix-ai/site.json
nano ~/.config/zabbix-ai/site.json
nano ~/.config/zabbix-ai/zabbix-api.token
chmod 600 ~/.config/zabbix-ai/zabbix-api.token
```

Thực hiện [ánh xạ thiết bị và tạo chỉ số dự báo](CONFIGURATION.md). Tài khoản chỉ cần đọc bốn host. Không cấp quyền quản trị cho token của ứng dụng.

```bash
python3 -IB deploy/preflight.py
```

Chỉ tiếp tục khi thấy `Preflight OK` và số cặp dự báo lớn hơn 0. Nếu có `WARNING`, kiểm tra mẫu, trạng thái item và dự báo trên host được nêu. Một máy thiếu dữ liệu vẫn có thể được liệt kê trên giao diện. Bước này đọc cấu hình Zabbix tại máy đích, chưa tạo dịch vụ và chưa gọi DeepSeek.

## 3. Cài mới

Tạo điểm phục hồi máy đích, sau đó chạy từ thư mục gốc đã giải nén.

```bash
bash deploy/install.sh --new
```

Bộ cài kiểm tra toàn vẹn, tạo môi trường Python, kiểm thử, xác nhận ID host và khởi tạo SQLite trống cùng nhật ký mới. Sau khi kiểm tra đọc thành công, bộ cài mới cần sudo để chép module và bật zabbix-ai-native.

Trong Zabbix, đăng nhập bằng **Super admin**, mở **Administration → General → Modules**, chọn **Scan directory**, bật **AI Analysis - Security Lab**. Tải lại trang và mở **Phân tích AI**. Module chỉ hiển thị cho Super admin theo thiết kế hiện tại.

```bash
systemctl is-active zabbix-ai-native
test -S /run/zabbix-ai-native/bridge.sock && echo "Socket OK"
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --demo
```

Xác nhận thiết bị hiện đúng tên, chọn được 1 giờ, 6 giờ và 24 giờ. Lịch sử trống là bình thường trên máy mới. Nếu lỗi xảy ra trước bước chép module bằng sudo, bộ cài sẽ cố giữ thư mục vừa tạo trong `~/.nativeai-incomplete.XXXXXXXX/backend` và in đường dẫn. Thư mục này có thể chứa dữ liệu riêng, cần giữ ngoài Git. Chỉ thử lại sau khi sửa nguyên nhân và xác nhận đường dẫn đích trống. Nếu cài đặt bị ngắt sau khi bắt đầu chép module, xem mục khôi phục trong [vận hành](OPERATIONS.md) trước khi chạy lại. Không dùng bộ cài này trên máy gốc.

## 4. Bật DeepSeek khi đã có phê duyệt

Bỏ qua mục này nếu chỉ xem dữ liệu hoặc chấm bài ngoại tuyến. Khi xác nhận một lượt có phí, dữ liệu giám sát và bằng chứng đã chọn sẽ được gửi tới nhà cung cấp. Chỉ dùng dữ liệu được phép chia sẻ.

Cần khóa của người nhận, ngân sách riêng và quyền gửi dữ liệu giám sát đã chọn. Kiểm tra model, bảng giá và ngày kiểm tra giá trong `~/zabbix-ai-lab/data/analysis-policy.json` theo thông tin thực tế từ nhà cung cấp. Chính sách có thể từ chối nếu quá 30 ngày. Không tự thay ngày hay tăng hạn mức để bỏ qua kiểm tra. Nếu model hoặc cách tính phí không tương thích với mã, giữ chế độ chỉ đọc cho tới khi kiểm chứng lại.

Nhập khóa riêng của người nhận bằng trình soạn thảo. Không đưa giá trị khóa vào file dịch vụ.

```bash
umask 077
nano ~/.config/zabbix-ai/deepseek-api.key
chmod 600 ~/.config/zabbix-ai/deepseek-api.key
sudo systemctl edit zabbix-ai-native.service
```

Trong phần chỉnh sửa của systemd, thêm nội dung sau.

```ini
[Service]
ExecStart=
ExecStart=/home/zbxlab/zabbix-ai-lab/.venv/bin/python -B native_ai_bridge.py --paid-session
```

```bash
sudo systemctl daemon-reload
sudo systemctl restart zabbix-ai-native.service
systemctl is-active zabbix-ai-native.service
```

Xem lại `deploy/check.py --demo`. Nếu xuất hiện `pricing_review_required`, chính sách chưa cho phép gọi có phí. Trạng thái `admitted` chỉ xác nhận yêu cầu vượt qua kiểm tra nội bộ. Kiểm tra chính sách trên giao diện. Chọn thiết bị và thời gian, xem ước tính, chỉ xác nhận khi đồng ý thanh toán. Để về chế độ chỉ đọc, bỏ hai dòng ExecStart vừa thêm trong phần chỉnh sửa, giữ các thiết lập khác rồi nạp lại và khởi động lại dịch vụ. Dừng bình thường để ứng dụng hoàn tất yêu cầu và đóng phiên trả phí.
