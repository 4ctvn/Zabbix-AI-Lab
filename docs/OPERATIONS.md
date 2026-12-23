# Vận hành và giới hạn bàn giao

## Luồng dữ liệu

Zabbix lưu chỉ số, sự kiện và kết quả giám sát. Module PHP NativeAI gọi dịch vụ Python qua Unix socket `/run/zabbix-ai-native/bridge.sock`. Python đọc dữ liệu bằng API nội bộ, giới hạn phạm vi, chuẩn bị bằng chứng, tính thống kê và kiểm tra phản hồi. Khi được bật và có xác nhận, dịch vụ gọi DeepSeek. Phản hồi cùng dữ liệu kiểm chứng được ghi vào SQLite riêng của ứng dụng.

- **Hệ thống** hỗ trợ toàn hệ thống hoặc một thiết bị ở các khung 1 giờ, 6 giờ và 24 giờ.
- **Sự cố** gắn với mã sự kiện. Mốc đóng cảnh báo không tự chứng minh nguyên nhân đã được khắc phục.
- **Đối chiếu & Lịch sử** mở lại báo cáo đã lưu. Phân biệt thời điểm báo cáo với thời điểm cập nhật dữ liệu trực tiếp. Khi đánh giá một phần, xem mục cần đối chiếu và bằng chứng tương ứng.
- Chờ hết khoảng nghỉ giữa các lượt. Bản tham chiếu dùng 300 giây cho nhóm phân tích hệ thống. Xem trạng thái trước khi gửi tiếp. Khi mạng gặp vấn đề, mở bản đã lưu có cùng phạm vi.
- Gọi AI là tùy chọn. Cảnh báo Zabbix và xử lý sự cố có đường thực thi riêng.

## Ba kịch bản của lab tham chiếu

| Kịch bản | Máy | Bằng chứng cần đối chiếu |
|---|---|---|
| Dịch vụ HTTP | WEB-SRV | Kiểm tra HTTP, mã phản hồi, độ trễ, lưu lượng, sự kiện và thời gian khôi phục |
| Đăng nhập RDP | WIN-CLIENT | Nhật ký đăng nhập, thời điểm cảnh báo, các bản ghi phản ứng và hoàn tác |
| Windows Defender | WIN-CLIENT | Trạng thái bảo vệ thời gian thực, thời điểm thay đổi và hậu kiểm |

Các tình huống này được kiểm thử bằng dữ liệu mô phỏng. Bản công khai khóa đường chạy phản ứng thật. Bộ cài chỉ bật dịch vụ NativeAI. Mã gốc của cơ chế ra quyết định nằm trong `backend/response_v3/engine.py`. Xem [giới hạn và cách đối chiếu](CONFIGURATION.md#phản-ứng-sự-cố) trước khi đọc mã tham khảo.

## Khôi phục và lưu trữ

Trước khi cài, tạo snapshot hoặc sao lưu theo quy trình của máy đích. Bộ ZIP chỉ chứa mã và hướng dẫn cài mới. Để phục hồi một hệ thống đã vận hành cần thêm bản sao nhất quán của Zabbix, các đối tượng cấu hình, dữ liệu riêng của ứng dụng, nhật ký sử dụng, kho phản ứng và cấu hình trên các máy liên quan.

Nếu cài mới bị ngắt, kiểm tra `systemctl status zabbix-ai-native` và nhật ký cục bộ. Không công khai nhật ký chưa lọc. Nếu muốn rút bản cài mới, vô hiệu hóa module vừa cài trong Zabbix. Dừng và tắt tự khởi động dịch vụ mới. Lưu riêng các tệp phát sinh của phiên cài trước khi đưa chúng ra khỏi các đường dẫn dưới đây. Chỉ thao tác trên thành phần vừa cài và không ghi đè dữ liệu đã có.

- `/etc/systemd/system/zabbix-ai-native.service` và phần chỉnh sửa riêng nếu vừa tạo.
- `/usr/share/zabbix/modules/NativeAI`.
- `/home/zbxlab/zabbix-ai-lab`, gồm cơ sở dữ liệu và nhật ký.

Sau khi thay đổi tệp dịch vụ cần chạy `sudo systemctl daemon-reload`. Không thay cơ sở dữ liệu hiện hành bằng bản trống. Nếu đã phát sinh chi phí, phải bảo toàn sổ theo dõi và kết quả trước khi phục hồi snapshot. Cơ sở dữ liệu và khóa không thuộc kho Git.

## Kiểm tra trước buổi trình bày

Từ thư mục gốc của bộ nguồn, chạy lệnh sau trên máy đã cài đặt để kiểm tra bước chuẩn bị cho 15 phạm vi bằng dữ liệu đang thu thập. Có thể thêm `--event ID` cho từng mã sự cố có thật trên máy.

```bash
~/zabbix-ai-lab/.venv/bin/python -IB deploy/check.py --demo
```

- Lệnh chỉ đọc Zabbix và kho báo cáo. Trạng thái `admitted` là mô phỏng kiểm tra nội bộ, chưa xác minh kết nối hay số dư DeepSeek. `reused` cho biết có kết quả trùng khớp. Khi gặp `cooldown`, đợi hết thời gian hiển thị rồi kiểm tra lại.
- Trước khi gửi yêu cầu có phí, ứng dụng kiểm tra số dư USD và giữ tối thiểu 1 USD ngoài khoản dự phòng cho lượt mới. Nếu không đọc được số dư, yêu cầu sẽ dừng. Lỗi kết nối có đủ nhật ký giữ lại khoản dự phòng và cho phép xác nhận thủ công sau thời gian nghỉ. Không bỏ qua yêu cầu đối soát còn thiếu chứng cứ.
- Chuẩn bị sẵn báo cáo đã lưu đúng thiết bị và khung giờ hoặc đúng sự cố. Phân biệt thời điểm báo cáo với số liệu trực tiếp. Kiểm tra mẫu còn thiếu, thời điểm khởi động lại máy và khoảng trống trên đồ thị.
- Dù phản hồi đạt kiểm chứng, hãy đối chiếu nhận định với các mã bằng chứng. Khi khôi phục được tiền tố E từ danh mục đã gửi, ứng dụng lưu kết quả gốc trong original_provider_result và ghi thao tác vào normalization_applied.

Chưa nghiệm thu cài đặt hoàn chỉnh trên máy Zabbix thứ hai. Các kiểm thử ngoại tuyến không bao gồm kết nối DeepSeek thật.
