# Zabbix AI Lab

Module **Phân tích AI** hiển thị tình trạng toàn hệ thống, số liệu từng thiết bị, dự báo và diễn biến sự cố ngay trong Zabbix. Người vận hành có thể đối chiếu từng nhận định với dữ liệu giám sát và mở lại báo cáo đã lưu.

**Bản công khai dành cho học tập và triển khai NativeAI trên máy mới.** Phần phản ứng HTTP, RDP và Windows Defender được cung cấp để đọc mã và kiểm thử mô phỏng. AI có phí tắt mặc định.

[Kiến trúc](docs/ARCHITECTURE.md) · [Cài đặt](docs/INSTALL.md) · [Cấu hình riêng](docs/CONFIGURATION.md) · [Vận hành](docs/OPERATIONS.md)

## Bắt đầu

1. **Xem mã và chạy thử** theo mục kiểm thử bên dưới. Không cần tài khoản Zabbix hay khóa DeepSeek cho bước này.
2. **Cài lên máy Zabbix mới** theo [hướng dẫn cài đặt](docs/INSTALL.md). Máy đích cần có sẵn Zabbix, bốn thiết bị được giám sát và tài khoản đọc dữ liệu.
3. **Tham khảo ba kịch bản phản ứng** trong [tài liệu vận hành](docs/OPERATIONS.md). Cấu hình trên từng máy và các đối tượng Zabbix phải được kiểm tra riêng.

Gói dành cho Ubuntu 24.04, Python 3.12 và Zabbix 7.0.32 LTS với Apache. Có thể lưu và mở mã trên Windows. Chạy bộ cài trong máy Linux. Gói không chứa máy ảo, cơ sở dữ liệu Zabbix, dữ liệu thật, khóa truy cập hoặc lịch sử báo cáo.

## Kiểm thử ngoại tuyến

Chạy lệnh trong thư mục chứa README.md trên Ubuntu 24.04, bằng tài khoản thường. Cần Python 3.12, python3-venv và PHP CLI 8.2 trở lên. NativeAI dùng thư viện chuẩn của Python. Sau khi cài các gói hệ điều hành, bạn có thể kiểm thử mà không cần Internet, Zabbix hoặc khóa AI.

```bash
sha256sum --quiet -c SHA256SUMS
python3 -m venv --without-pip .venv
.venv/bin/python -IB tests/offline.py
.venv/bin/python -IB tests/rehearse.py
find frontend/NativeAI -name '*.php' -exec php -l '{}' \;
```

Lệnh `tests/rehearse.py` diễn tập các bước Python trong thư mục tạm với bốn tên máy giả lập, 15 phạm vi và một sự cố. Chạy bằng tài khoản Linux thông thường. Bài thử kiểm tra thêm giao tiếp qua cặp socket riêng, lịch sử trống và chế độ xem trước khi tắt thanh toán. Bài thử không cài dịch vụ hay đăng nhập Zabbix.

## Cấu trúc

| Đường dẫn | Nội dung |
|---|---|
| `backend/` | Thu thập, phân tích, kiểm chứng, dự báo, lưu báo cáo và cầu nối với giao diện |
| `backend/response_v3/` | Mã xử lý sự cố HTTP, RDP và Windows Defender của lab tham chiếu |
| `frontend/NativeAI/` | Module Zabbix gồm PHP, CSS và JavaScript |
| `config/examples/` | Mẫu ánh xạ thiết bị và kênh cảnh báo |
| `deploy/` | Bộ cài mới, khởi tạo dữ liệu, kiểm tra kết nối và mẫu dịch vụ systemd |
| `tests/` | 32 kiểm thử phân tích, mã bằng chứng, xác nhận và phản ứng giả lập, kèm kiểm tra khởi tạo |
| `docs/` | Cài đặt, vận hành, lưu trữ và giới hạn |
| `requirements.txt` | Thư viện tùy chọn cho dashboard Flask độc lập, tách khỏi module Zabbix |
| `SHA256SUMS` | Mã kiểm tra từng tệp trong gói |

## Kiểm tra sau khi cài

Chạy từ thư mục gốc của bản clone trên máy đã cài NativeAI.

```bash
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --demo
```

Lệnh kiểm tra 15 phạm vi với Zabbix nội bộ, không gọi DeepSeek. Cần có bốn thiết bị và ít nhất một cặp chỉ số dự báo hợp lệ. Xem [công thức mẫu](docs/CONFIGURATION.md#chỉ-số-và-dự-báo).

## Giới hạn

Bộ kiểm thử dùng dữ liệu giả lập và kho trống. Việc cài trên một máy Zabbix khác cần được nghiệm thu riêng. Không đưa khóa, token, dữ liệu người dùng hay báo cáo thật vào kho Git. Giữ các tệp riêng bên ngoài thư mục clone.
