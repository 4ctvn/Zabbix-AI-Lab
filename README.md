# Zabbix AI Lab

NativeAI bổ sung mục **Phân tích AI** vào giao diện Zabbix. Tại đây, quản trị viên có thể xem chỉ số của từng thiết bị, so sánh dự báo với số liệu thực tế và tra cứu diễn biến của một sự cố theo mã sự kiện.

Mặc định, NativeAI đọc dữ liệu từ Zabbix và hiển thị thống kê tại chỗ. Để tạo báo cáo bằng DeepSeek, quản trị viên cần [bật chế độ gọi API](docs/INSTALL.md#4-tích-hợp-deepseek-tùy-chọn). Mỗi lượt gọi có phí đều cần xác nhận trên giao diện.

[Cài đặt](docs/INSTALL.md) · [Cấu hình](docs/CONFIGURATION.md) · [Vận hành](docs/OPERATIONS.md) · [Kiến trúc](docs/ARCHITECTURE.md)

## Yêu cầu cài đặt

Bộ cài dành cho **Ubuntu 24.04**, Python 3.12, PHP CLI 8.2 trở lên và Zabbix 7.0.32 LTS chạy trên Apache. Zabbix cần có sẵn bốn host tương ứng với máy chủ giám sát, máy chủ web, máy trạm Windows và tường lửa pfSense. Tên host có thể khác với tên mặc định.

Trước khi cài, hãy chuẩn bị token Zabbix chỉ đọc và [ít nhất một cặp chỉ số nguồn và dự báo](docs/CONFIGURATION.md#chỉ-số-và-dự-báo). Bộ cài không tạo host, template hoặc quy tắc cảnh báo và sẽ dừng nếu phát hiện bản cài NativeAI hiện có.

## Kiểm thử ngoại tuyến

Có thể chạy các kiểm thử sau trên Ubuntu mà chưa cần máy chủ Zabbix hay khóa DeepSeek.

```bash
sudo apt-get install git python3-venv php-cli
git clone https://github.com/4ctvn/Zabbix-AI-Lab.git
cd Zabbix-AI-Lab
sha256sum --quiet -c SHA256SUMS
python3 -m venv --without-pip .venv
.venv/bin/python -IB tests/offline.py
.venv/bin/python -IB tests/rehearse.py
find frontend/NativeAI -name '*.php' -exec php -l '{}' \;
```

`tests/offline.py` kiểm tra các hàm phân tích, đối chiếu bằng chứng và xử lý sự cố. `tests/rehearse.py` tạo kho báo cáo trống trong thư mục tạm, mô phỏng API Zabbix và kiểm tra giao tiếp qua Unix socket. Hai lệnh này không cài dịch vụ hoặc gọi DeepSeek.

## Cài đặt và kiểm tra kết nối

Làm theo [hướng dẫn cài đặt](docs/INSTALL.md) trên máy chủ Zabbix. Sau khi bật module, đăng nhập bằng tài khoản Linux `zbxlab` và chạy lệnh sau từ thư mục mã nguồn.

```bash
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --all-hosts
```

Lệnh kiểm tra dữ liệu toàn hệ thống và từng host trong ba khoảng thời gian 1 giờ, 6 giờ và 24 giờ. Xem [cách đọc kết quả](docs/OPERATIONS.md#kiểm-tra-kết-nối-và-dữ-liệu) hoặc [xử lý lỗi cài đặt](docs/CONFIGURATION.md#xử-lý-lỗi-khi-cài).

## Cấu trúc thư mục

| Đường dẫn | Nội dung |
|---|---|
| `backend/` | Đọc dữ liệu Zabbix, tính thống kê, kiểm chứng phản hồi và lưu báo cáo |
| `frontend/NativeAI/` | Module PHP, biểu đồ và giao diện tra cứu |
| `config/examples/` | Cấu hình mẫu cho host và kênh cảnh báo |
| `deploy/` | Bộ cài, công cụ kiểm tra và cấu hình systemd |
| `tests/` | Kiểm thử với dữ liệu mô phỏng |
| `docs/` | Tài liệu kỹ thuật |
| `requirements.txt` | Thư viện cho dashboard Flask tùy chọn. NativeAI chỉ dùng thư viện chuẩn của Python |
| `SHA256SUMS` | Mã SHA-256 của các tệp trong kho |

Phần [phản ứng sự cố](docs/CONFIGURATION.md#phản-ứng-sự-cố) trong `backend/response_v3/` chỉ hỗ trợ mô phỏng HTTP, RDP và Windows Defender. Bộ cài không bật dịch vụ phản ứng hay thực hiện thao tác trên thiết bị.

Giữ token, khóa API, nhật ký và cơ sở dữ liệu bên ngoài thư mục mã nguồn. Xem [vị trí lưu cấu hình và dữ liệu](docs/CONFIGURATION.md#tệp-riêng-và-chi-phí).
