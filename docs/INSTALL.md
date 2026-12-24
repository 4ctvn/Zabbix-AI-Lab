# Cài đặt NativeAI trên máy mới

## Điều kiện cài đặt

Dùng bộ cài này cho lần cài NativeAI đầu tiên trên máy chủ đã chạy Zabbix. Nếu thư mục ứng dụng, module hoặc dịch vụ cùng tên đã tồn tại, bộ cài sẽ dừng. Chế độ mặc định cho phép xem dữ liệu và chuẩn bị yêu cầu mà không gọi DeepSeek. Bộ cài không tạo host, template, Trigger, Media Type, Action, tài khoản hay dịch vụ phản ứng.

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

Nếu chưa có tài khoản `zbxlab`, quản trị viên có thể tạo bằng `sudo adduser zbxlab`. Cấp quyền cài đặt theo chính sách của máy. Đăng nhập bằng tài khoản này, kiểm tra `whoami` và `echo "$HOME"` trước khi tiếp tục. Mẫu systemd và bộ cài cùng dùng tên này.

Cài các gói hệ thống rồi tải mã nguồn. Nếu đã tải ZIP, bỏ qua hai lệnh `git clone` và `cd`, giải nén và chuyển vào thư mục chứa `README.md` trước khi kiểm tra mã SHA-256.

```bash
sudo apt-get install git python3-venv php-cli unzip
git clone https://github.com/4ctvn/Zabbix-AI-Lab.git
cd Zabbix-AI-Lab
sha256sum --quiet -c SHA256SUMS
```

Trong phần [kiểm thử ngoại tuyến](../README.md#kiểm-thử-ngoại-tuyến), chạy các lệnh từ `python3 -m venv` trở đi. Bộ cài NativeAI tạo môi trường ảo không dùng pip. Tệp requirements.txt chỉ dành cho dashboard Flask độc lập. Giữ nguyên các tệp đã có trong SHA256SUMS.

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

Sao lưu máy chủ trước khi cài. Từ thư mục mã nguồn, chạy lệnh sau bằng tài khoản `zbxlab`.

```bash
bash deploy/install.sh --new
```

Bộ cài kiểm tra toàn vẹn, tạo môi trường Python, kiểm thử, xác nhận ID host và khởi tạo SQLite trống cùng nhật ký mới. Sau khi kiểm tra đọc thành công, bộ cài mới cần sudo để chép module và bật zabbix-ai-native.

Trong Zabbix, đăng nhập bằng **Super admin**, mở **Administration → General → Modules**, chọn **Scan directory**, bật **AI Analysis - Security Lab**. Tải lại trang và mở **Phân tích AI**. Module chỉ hiển thị cho Super admin theo thiết kế hiện tại.

```bash
systemctl is-active zabbix-ai-native
test -S /run/zabbix-ai-native/bridge.sock && echo "Socket OK"
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --all-hosts
```

Kiểm tra tên thiết bị và chuyển lần lượt giữa các khung 1 giờ, 6 giờ và 24 giờ. Lịch sử báo cáo sẽ trống cho đến khi có lượt phân tích đầu tiên. Xem [cách đọc kết quả kiểm tra](OPERATIONS.md#kiểm-tra-kết-nối-và-dữ-liệu).

Nếu quá trình cài đặt dừng trước khi chép module, bộ cài sẽ cố di chuyển thư mục vừa tạo vào `~/.nativeai-incomplete.XXXXXXXX/backend` và in đường dẫn. Thư mục này có thể chứa dữ liệu riêng. Chỉ thử lại sau khi xử lý nguyên nhân và xác nhận đường dẫn đích trống. Nếu đã bắt đầu chép module, xem [cách khôi phục](OPERATIONS.md#sao-lưu-và-khôi-phục).

## 4. Tích hợp DeepSeek (tùy chọn)

Bỏ qua bước này nếu chỉ cần xem số liệu Zabbix. Khi xác nhận một yêu cầu có phí, ứng dụng sẽ gửi dữ liệu giám sát và bằng chứng đã chọn tới DeepSeek. Kiểm tra quyền chia sẻ dữ liệu và hạn mức chi phí trước khi bật.

Đối chiếu mô hình, đơn giá và ngày kiểm tra giá trong `~/zabbix-ai-lab/data/analysis-policy.json` với thông tin của nhà cung cấp. Nếu lần kiểm tra giá đã quá 30 ngày, ứng dụng có thể từ chối yêu cầu. Chỉ cập nhật ngày sau khi xác minh giá. Giữ chế độ chỉ đọc nếu mô hình hoặc cách tính phí chưa tương thích.

Lưu khóa API vào tệp riêng của tài khoản `zbxlab`. Không ghi khóa vào cấu hình systemd.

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

Chạy lại lệnh kiểm tra ở bước 3. Nếu gặp `pricing_review_required`, kiểm tra chính sách giá trước khi tiếp tục. Trạng thái `admitted` chỉ xác nhận yêu cầu đáp ứng chính sách nội bộ.

Để tạo báo cáo, mở **Phân tích AI**, chọn thiết bị và khoảng thời gian hoặc chọn một sự cố. Kiểm tra phạm vi và chi phí ước tính trước khi xác nhận.

Để tắt chế độ trả phí, đợi lượt đang chạy kết thúc. Mở lại `sudo systemctl edit zabbix-ai-native.service`, bỏ hai dòng `ExecStart` vừa thêm và giữ nguyên những tùy chỉnh khác. Nếu tệp tùy chỉnh chỉ có hai dòng này, giữ lại dòng `[Service]` để trình soạn thảo không hủy thay đổi vì tệp trống. Chạy lại ba lệnh systemctl ở trên và kiểm tra dòng `Paid mode False` trong kết quả của `deploy/check.py`.
