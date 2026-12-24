# Kiến trúc hệ thống

```mermaid
flowchart LR
    U[Người vận hành] --> UI[Zabbix và NativeAI]
    UI -->|Unix socket| B[Python bridge]
    B -->|API chỉ đọc| Z[Zabbix]
    B --> A[Phân tích và dự báo]
    A --> P[Kiểm tra chính sách]
    P -->|Có xác nhận và đủ hạn mức| D[DeepSeek]
    D --> V[Kiểm chứng phản hồi]
    V --> H[(SQLite và nhật ký)]
    H --> B
    A -->|Dữ liệu trực tiếp| B
```

## Luồng xử lý

1. Module PHP nhận phạm vi, khung giờ hoặc ID sự cố. Dịch vụ Python lấy dữ liệu Zabbix qua API nội bộ và ánh xạ host theo ID.
2. Dịch vụ tính các chỉ số thống kê, ghép dự báo với dữ liệu nguồn và sắp xếp sự kiện theo thời gian. Liên kết bằng chứng cho phép kiểm tra lại số liệu.
3. Khi người vận hành yêu cầu AI, hệ thống chuẩn bị nội dung, kiểm tra phiên, hạn mức chi phí và tìm báo cáo trùng khớp. Nếu cần gọi DeepSeek, người vận hành xác nhận trước khi gửi.
4. Kết quả được kiểm tra theo bằng chứng. Giao diện phân biệt báo cáo đầy đủ, nội dung cần đối chiếu và dữ liệu tổng hợp khi không thể dùng kết quả AI. Để xác định nguyên nhân, cần đối chiếu thêm nhật ký của thiết bị.
5. Dòng thời gian của sự cố tách thời điểm phản ứng khỏi thời điểm đóng sự kiện. Nếu thiếu nhật ký phản ứng, không thể xác nhận hiệu quả của thao tác chỉ từ trạng thái đóng.

## Các thành phần chính

| Thành phần | Tệp chính |
|---|---|
| Giao diện và điều khiển | `frontend/NativeAI/actions/`, `views/`, `assets/` |
| Dịch vụ nội bộ | `backend/native_ai_bridge.py` |
| Dữ liệu và vai trò | `backend/zabbix_data.py`, `backend/site_config.py` |
| Ngữ cảnh, dự báo | `backend/analysis_context.py`, `backend/zabbix_semantics.py`, `backend/v4_analytics.py` |
| Chuẩn bị và kiểm chứng | `backend/analysis_service.py`, `backend/v4_prompt.py` |
| Hạn mức và lưu trữ | `backend/analysis_policy.py`, `backend/analysis_store.py` |
| Phản ứng mô phỏng | `backend/response_v3/`, `tests/test_response.py` |

Mô hình AI không thực thi lệnh phản ứng. Bộ cài NativeAI không khởi động dịch vụ phản ứng. Xem [hướng dẫn cấu hình](CONFIGURATION.md).
