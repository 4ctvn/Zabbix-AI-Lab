<?php
$pairs = $report['trend_rows'] ?? [];
$summary = $report['summary'] ?? [];
$statuses = [
    'ready' => 'Đủ dữ liệu để so sánh', 'legacy' => 'Báo cáo cũ thiếu thông tin kiểm tra',
    'units' => 'Khác đơn vị', 'range' => 'Giá trị ngoài phạm vi hợp lệ', 'stale' => 'Mẫu đo đã cũ',
    'missing' => 'Thiếu mẫu dùng được', 'window' => 'Cửa sổ đo chưa đủ',
];
$horizon = static function (?string $h): string {
    return $h !== null && preg_match('/^(\d+)m$/D', $h, $match) ? $match[1].' phút' : ($h ?? 'Chưa rõ');
};
$estimate = static function ($seconds) use ($num): string {
    $minutes = (int) round($seconds / 60);
    if ($minutes < 1) {
        return 'dưới 1 phút';
    }
    $hours = intdiv($minutes, 60);
    return 'khoảng '.($hours ? $num($hours).' giờ' : '')
        .($minutes % 60 ? ($hours ? ' ' : '').$num($minutes % 60).' phút' : '');
};
$scale = static function ($actual, $forecast, string $unit): float {
    if ($unit === '%') {
        return 100;
    }
    $top = max((float) $actual, (float) $forecast);
    if ($top <= 0) {
        return 1;
    }
    $step = 10 ** floor(log10($top));
    foreach ([1, 2, 5, 10] as $factor) {
        $end = $factor * $step;
        if (is_finite($end) && $end >= $top) {
            return $end;
        }
    }
    return $top;
};
$hosts = array_unique(array_column($pairs, 'host'));
$metrics = [];
$selected = null;
$readyForRef = [];
foreach ($pairs as $pair) {
    $metrics[$pair['metric_key']] ??= $metricTitle($pair['metric'], $pair['metric_key']);
    if ($pair['state'] === 'ready') {
        $selected ??= $pair['ref'];
        $readyForRef[$pair['ref']] = $pair['ref'];
        foreach (array_column($pair['warnings'], 'ref') as $ref) {
            $readyForRef[$ref] = $pair['ref'];
        }
    }
}
$chartRefs = ($report['usable'] ? ($report['findings'][0]['refs'] ?? []) : []);
if (!$chartRefs && !empty($report['review_checks'])) {
    // Rejected text is hidden. Prefer a linked threshold discussed by the reviewer.
    preg_match_all('/\bE[0-9]+\b/u', implode(' ', $report['review_checks']), $matches);
    $chartRefs = $matches[0];
    foreach ($chartRefs as $ref) {
        if (isset($readyForRef[$ref]) && $readyForRef[$ref] !== $ref) {
            $chartRefs = [$ref];
            break;
        }
    }
}
foreach ($chartRefs as $ref) {
    if (isset($readyForRef[$ref])) {
        $selected = $readyForRef[$ref];
        break;
    }
}
natcasesort($hosts);
natcasesort($metrics);
?>
<?php if ($pairs): ?>
<div class="nai-trend" data-trend aria-label="So sánh theo chỉ số">
  <p class="nai-trend-summary">
    <?php if (isset($summary['prediction_eligible_pairs'])): ?>
      <b><?= $esc($num($summary['prediction_eligible_pairs'])) ?> / <?= $esc($num($summary['forecast_pairs'] ?? count($pairs))) ?></b>
      cặp có đủ dữ liệu để diễn giải tại thời điểm ghi nhận.
    <?php else: ?>
      <b><?= $esc($num(count($pairs))) ?></b> cặp chỉ số lưu trong báo cáo.
    <?php endif; ?>
  </p>
  <div class="nai-filters" data-filter-controls hidden>
    <label>Thiết bị <select data-filter-host><option value="">Tất cả thiết bị</option>
      <?php foreach ($hosts as $host): ?><option value="<?= $esc($host) ?>"><?= $esc($host) ?></option><?php endforeach; ?></select></label>
    <label>Chỉ số <select data-filter-metric><option value="">Tất cả chỉ số</option>
      <?php foreach ($metrics as $key => $name): ?><option value="<?= $esc($key) ?>"><?= $esc($name) ?></option><?php endforeach; ?></select></label>
    <button class="nai-link-button" type="button" data-clear-filters hidden>Xóa bộ lọc</button>
    <span class="nai-muted" data-filter-count role="status"></span>
  </div>
  <p data-no-chart <?= $selected !== null ? 'hidden' : '' ?> class="nai-notice">Chưa đủ dữ liệu để vẽ so sánh cho lựa chọn này. Xem trạng thái từng chỉ số trong danh sách bên dưới.</p>
  <div data-chart-region tabindex="-1" role="region" aria-label="Biểu đồ so sánh">
    <?php foreach ($pairs as $pair): ?>
      <?php if ($pair['state'] !== 'ready') continue; ?>
      <?php $unit = $pair['units']; $max = $scale($pair['actual'], $pair['forecast'], $unit); ?>
      <figure class="nai-compare" data-chart="<?= $esc($pair['ref']) ?>" <?= $pair['ref'] !== $selected ? 'hidden' : '' ?>>
        <figcaption>
          <strong><?= $esc($metricTitle($pair['metric'], $pair['metric_key'])) ?>
            <a href="<?= $esc($proofUrl.'#nai-source-'.$pair['ref']) ?>">Nguồn số liệu</a>
          </strong>
          <span><?= $esc($pair['host']) ?> · Zabbix dự báo sau <?= $esc($horizon($pair['horizon'])) ?></span>
        </figcaption>
        <div class="nai-bar">
          <span>Đã đo</span>
          <meter min="0" max="<?= $esc($max) ?>" value="<?= $esc($pair['actual']) ?>" aria-label="Giá trị đã đo"></meter>
          <span class="nai-bar-value"><b><?= $esc($measure($pair['actual'], $unit)) ?></b><small><?= $esc($shortTime($pair['actual_at'])) ?></small></span>
        </div>
        <div class="nai-bar nai-forecast">
          <span title="Dự báo của Zabbix">Dự báo</span>
          <meter min="0" max="<?= $esc($max) ?>" value="<?= $esc($pair['forecast']) ?>" aria-label="Giá trị dự báo"></meter>
          <span class="nai-bar-value"><b><?= $esc($measure($pair['forecast'], $unit)) ?></b><small><?= $esc($shortTime($pair['target_at'])) ?></small></span>
        </div>
        <p class="nai-muted">Cùng thang 0–<?= $esc($measure($max, $unit)) ?> · Giờ UTC+7</p>
        <?php foreach ($pair['warnings'] as $warning): ?>
          <p class="<?= $warning['state'] === 'early_warning_signal' ? 'nai-signal' : 'nai-muted' ?>">
            <a href="<?= $esc($proofUrl.'#nai-source-'.$warning['ref']) ?>">Nguồn ngưỡng</a>
            <?= $warning['state'] === 'early_warning_signal' ? 'Có tín hiệu cảnh báo sớm tại mẫu' : 'Ngoại suy riêng từ mẫu đã lưu, thời gian tới ngưỡng '.$esc($estimate($warning['seconds'])) ?>
            <?= $warning['threshold'] === null ? ' · Chưa xác minh giá trị ngưỡng' : ' · Ngưỡng '.$esc($measure($warning['threshold'], '%')) ?>
          </p>
        <?php endforeach; ?>
        <?php
        $history = $pair['backtest'];
        $mae = $history['forecast_error']['mae'] ?? null;
        $baseline = $history['persistence_error']['mae'] ?? null;
        $errorUnit = $unit === '%' ? 'điểm phần trăm' : $unit;
        if (($history['matched'] ?? 0) > 0 && is_numeric($mae) && is_numeric($baseline)):
            $preferBaseline = $mae > $baseline && $num($mae) !== $num($baseline);
        ?>
          <p><strong>Tổng hợp theo quy tắc</strong> · Trên <?= $esc($num($history['matched'])) ?> mẫu ghép,
            sai số tuyệt đối trung bình của dự báo là <?= $esc($measure($mae, $errorUnit)) ?>,
            so với <?= $esc($measure($baseline, $errorUnit)) ?> khi giữ giá trị đo gần nhất.
            <?= $preferBaseline ? 'Dự báo có sai số cao hơn. Hãy kiểm tra mẫu đo tiếp theo trước khi quyết định.'
                : 'Đối chiếu với mẫu đo tại thời điểm dự báo để đánh giá kết quả.' ?>
          </p>
        <?php endif; ?>
      </figure>
    <?php endforeach; ?>
  </div>
  <details class="nai-details" data-pair-details>
    <summary>Danh sách chỉ số</summary>
    <div class="nai-table">
      <table class="nai-responsive">
        <thead><tr><th scope="col">Chỉ số và thiết bị</th><th scope="col">Đã đo</th><th scope="col">Dự báo</th><th scope="col">Dữ liệu kiểm tra</th></tr></thead>
        <tbody>
        <?php foreach ($pairs as $pair): ?>
          <?php $b = $pair['backtest']; $unit = $pair['units']; ?>
          <tr data-pair="<?= $esc($pair['ref']) ?>" data-host="<?= $esc($pair['host']) ?>" data-metric="<?= $esc($pair['metric_key']) ?>" data-ready="<?= $pair['state'] === 'ready' ? '1' : '0' ?>">
            <th scope="row"><?= $esc($metricTitle($pair['metric'], $pair['metric_key'])) ?><small><?= $esc($pair['host']) ?> · <?= $esc($horizon($pair['horizon'])) ?></small></th>
            <td data-label="Đã đo"><?= $esc($measure($pair['actual'], $unit)) ?></td>
            <td data-label="Dự báo"><?= $esc($measure($pair['forecast'], $unit)) ?>
              <?php if ($pair['state'] === 'ready'): ?><button class="nai-chart-select nai-link-button" type="button" data-show-chart="<?= $esc($pair['ref']) ?>">Xem biểu đồ</button><?php endif; ?>
            </td>
            <td data-label="Dữ liệu kiểm tra">
              <?php $counts = $sampleCounts($b); if ($counts): ?>
                <details class="nai-pair-check">
                  <summary><?= $esc($statuses[$pair['state']] ?? $statuses['missing']) ?></summary>
                  <?php foreach ($counts as $line): ?><small><?= $esc($line) ?></small><?php endforeach; ?>
                  <?php if (($b['matched'] ?? 0) > 0): ?>
                    <?php $errorUnit = $unit === '%' ? 'điểm %' : $unit; ?>
                    <small>Sai số tuyệt đối trung bình của dự báo · <?= $esc($measure($b['forecast_error']['mae'] ?? null, $errorUnit)) ?></small>
                    <small>Sai số tuyệt đối trung bình khi giữ giá trị gần nhất · <?= $esc($measure($b['persistence_error']['mae'] ?? null, $errorUnit)) ?></small>
                  <?php endif; ?>
                </details>
              <?php else: ?><?= $esc($statuses[$pair['state']] ?? $statuses['missing']) ?><?php endif; ?>
            </td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
    <div class="nai-pager" data-pager hidden>
      <button type="button" data-prev-page>Trang trước</button>
      <span data-page-label role="status"></span>
      <button type="button" data-next-page>Trang sau</button>
    </div>
  </details>
  <details class="nai-details">
    <summary>Chất lượng dữ liệu dự báo</summary>
    <p><?= $esc($num($summary['matched_backtest_samples'] ?? null)) ?> mẫu được ghép để tính sai số.
      <?= $esc($num($summary['invalid_history_forecasts'] ?? null)) ?> dự báo lịch sử có giá trị ngoài phạm vi hợp lệ.
    </p>
    <p class="nai-muted">Sai số được tính theo từng chỉ số trên cùng tập mẫu ghép. Số cặp đủ điều kiện mô tả độ phủ dữ liệu tại thời điểm ghi nhận.</p>
  </details>
</div>
<?php else: ?>
  <p class="nai-muted">Báo cáo này chưa có dữ liệu từng cặp chỉ số.</p>
<?php endif; ?>
