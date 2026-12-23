<?php
// Show only named, stored fields that make sense for this evidence type.
$values = [];
$kind = $source['kind'];
$units = $source['metric']['units'] ?? $source['units'] ?? '';
if (!empty($source['host'])) {
    $values['Thiết bị'] = $source['host'];
}
if (in_array($kind, ['metric', 'early_warning'], true)) {
    if (($source['quality'] ?? '') === 'valid' && is_numeric($source['value'] ?? null)) {
        $values['Giá trị tại mẫu đã lưu'] = $measure($source['value'], $units);
    }
    if (isset($source['sample_age_seconds'])) {
        $values['Tuổi mẫu khi thu thập'] = $measure($source['sample_age_seconds'], 'giây');
    }
    if (isset($source['quality'])) {
        $values['Chất lượng mẫu'] = [
            'valid'=>'Hợp lệ', 'unsupported'=>'Không hỗ trợ', 'no_data'=>'Thiếu mẫu',
            'invalid'=>'Giá trị không hợp lệ', 'disabled'=>'Đã tắt',
            'beyond_window_or_no_crossing'=>'Ngoài cửa sổ hoặc chưa thấy điểm vượt ngưỡng',
        ][$source['quality']] ?? $source['quality'];
    }
}
if (isset($source['severity'])) {
    $values['Mức độ tại sự kiện'] = $severity($source['severity']);
}
if ($sampleTime($source['event_time'] ?? null) !== '') {
    $values['Thời điểm sự kiện (UTC+7)'] = $sampleTime($source['event_time']);
}
if (isset($source['count'])) {
    $values['Số bản ghi trong nhóm'] = $num($source['count']);
}
if (isset($source['before_event']['last'])) {
    $values['Mẫu cuối trước sự kiện'] = $measure($source['before_event']['last'], $units);
}
if (isset($source['from_event']['first'])) {
    $values['Mẫu đầu từ sự kiện'] = $measure($source['from_event']['first'], $units);
}
if (isset($source['boundary_gap_seconds'])) {
    $values['Khoảng cách giữa hai mẫu'] = $measure($source['boundary_gap_seconds'], 'giây');
}
if (isset($source['post_close_sample_present'])) {
    $values['Mẫu sau khi đóng'] = $source['post_close_sample_present'] ? 'Có mẫu' : 'Chưa ghi nhận trong báo cáo';
}
if ($kind === 'alert_summary') {
    $values['Số bản ghi cảnh báo Zabbix'] = $num($source['alert_count'] ?? 0);
}
if ($kind === 'defense_response') {
    $values['Tuyến phản ứng Chương 3'] = (string) ($source['route_signal'] ?? 'Chưa xác định');
    $values['Số tác vụ điều phối'] = $num($source['job_count'] ?? 0);
}
?>
<?php if ($values): ?>
  <details data-source-values>
    <summary>Đối chiếu số liệu <?= $esc($entry['ref']) ?></summary>
    <?php foreach ($values as $field => $value): ?><small><?= $esc($field) ?> · <?= $esc($value) ?></small><?php endforeach; ?>
  </details>
<?php endif; ?>
