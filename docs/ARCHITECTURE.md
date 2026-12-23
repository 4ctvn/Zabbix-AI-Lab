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
2. Các hàm phân tích tính thống kê, ghép dự báo với dữ liệu nguồn và dựng diễn biến sự cố. Liên kết bằng chứng cho phép kiểm tra lại số liệu.
3. Khi người vận hành yêu cầu AI, hệ thống chuẩn bị nội dung, kiểm tra phiên, chi phí và yêu cầu trùng. Chỉ gửi yêu cầu đủ điều kiện sau khi xác nhận.
4. Kết quả được kiểm tra theo bằng chứng. Giao diện phân biệt báo cáo đầy đủ, nội dung cần đối chiếu và dữ liệu tổng hợp khi không thể dùng kết quả AI. Trạng thái đạt kiểm chứng không chứng minh nguyên nhân gốc.
5. Với sự cố, cần phân biệt mốc phản ứng, thời điểm đóng sự kiện và khả năng khắc phục thật. Khi không có nhật ký phản ứng, báo cáo chỉ có bằng chứng do máy đích cung cấp.

## Bản đồ mã nguồn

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
