<?php
$esc = static fn($value): string => htmlspecialchars(
    is_scalar($value) ? (string) $value : 'Chưa xác định', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'
);
$num = static function ($value): string {
    if (is_int($value)) {
        return number_format($value, 0, ',', '.');
    }
    if (!is_numeric($value) || !is_finite((float) $value)) {
        return 'Chưa xác định';
    }
    $v = (float) $value;
    if (abs($v) > 0 && (abs($v) < 0.001 || abs($v) >= 1e12)) {
        return str_replace('.', ',', sprintf('%.4g', $v));
    }
    $fixed = number_format($v, 3, ',', '.');
    return rtrim(rtrim($fixed, '0'), ',');
};
$measure = static fn($value, string $unit): string =>
    $value === null ? '—' : $num($value).($unit === '' ? '' : ' '.match ($unit) {
        '!r/s' => 'lượt đọc/giây',
        '!w/s' => 'lượt ghi/giây',
        default => $unit,
    });
$sampleCounts = static function (array $backtest) use ($num): array {
    $counts = [];
    foreach ([
        'matched' => 'Mẫu ghép để tính sai số',
        'invalid_history_samples' => 'Dự báo lịch sử ngoài miền',
        'forecast_history_samples' => 'Tổng bản ghi dự báo trong cửa sổ',
    ] as $field => $label) {
        if (isset($backtest[$field]) && is_int($backtest[$field]) && $backtest[$field] >= 0) {
            $counts[] = $label.': '.$num($backtest[$field]);
        }
    }
    return $counts;
};
$shortTime = static fn($value): string => is_string($value) ? preg_replace('/ \+07$/D', '', $value) : 'Chưa ghi nhận';
$sampleTime = static function ($value): string {
    if (!is_string($value) || !preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/D', $value)) {
        return '';
    }
    try {
        $timestamp = new DateTimeImmutable($value);
        if (DateTimeImmutable::getLastErrors() !== false) {
            return '';
        }
        return $timestamp->setTimezone(new DateTimeZone('Asia/Ho_Chi_Minh'))->format('d/m/Y H:i:s');
    } catch (Exception $e) {
        return '';
    }
};
$metricTitle = static function (?string $name, ?string $key = null): string {
    if ($key === 'system.cpu.util' || $name === 'CPU utilization') {
        return 'Mức sử dụng CPU';
    }
    if ($key === 'vm.memory.util' || $name === 'Memory utilization') {
        return 'Mức sử dụng RAM';
    }
    if ($name === 'Number of installed packages') {
        return 'Số gói phần mềm đã cài';
    }
    if ($name !== null && preg_match('/^Interface (.+): Bits (received|sent)$/D', $name, $match)) {
        return ($match[2] === 'sent' ? 'Lưu lượng gửi' : 'Lưu lượng nhận').' · '.$match[1];
    }
    return $name ?: ($key ?: 'Chỉ số');
};
$usd = static fn($value): string => number_format($value / 1e9, 6, ',', '.').' USD';
$severity = static fn($s): string => [
    '0' => 'Chưa phân loại', 'Not classified' => 'Chưa phân loại',
    '1' => 'Thông tin', 'Information' => 'Thông tin',
    '2' => 'Cảnh báo', 'Warning' => 'Cảnh báo',
    '3' => 'Trung bình', 'Average' => 'Trung bình',
    '4' => 'Cao', 'High' => 'Cao',
    '5' => 'Nghiêm trọng', 'Disaster' => 'Nghiêm trọng',
][(string) $s] ?? 'Chưa xác định';
$url = static fn(string $mode, ?int $id = null, bool $events = false, bool $proof = false, string $eventId = '', string $host = '', string $window = ''): string =>
    'zabbix.php?'.http_build_query(array_filter([
        'action' => 'securitylab.ai.view',
        'mode' => $mode,
        'run_id' => $id,
        'event_id' => $eventId !== '' ? $eventId : null,
        'host' => $host !== '' ? $host : null,
        'window' => ($window !== '' && $window !== '1h') ? $window : null,
        'events' => $events ? 1 : null,
        'proof' => $proof ? 1 : null,
    ], static fn($v) => $v !== null));
