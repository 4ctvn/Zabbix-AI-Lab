<?php
$summary = $report['summary'] ?? [];
$counts = $summary['problem_counts'] ?? [];
$hosts = $report['system_hosts'] ?? array_map(static fn($row) => [
    'host' => $row['host'], 'monitoring_config' => $row['status_label'] ?? 'unknown',
    'interfaces' => array_map(static fn($item) => [
        'type' => $item['type_label'] ?? 'unknown', 'availability' => $item['available_label'] ?? 'unknown',
    ], $row['interfaces'] ?? []),
], $report['host_rows']);
$visibleMetrics = static function (array $metrics): array {
    $selected = [];
    foreach ($metrics as $item) {
        if (($item['quality'] ?? null) !== 'valid' || !in_array($item['sample_recency'] ?? '', [
            'within_configured_window', 'within_analysis_window'
        ], true) || !is_numeric($item['value'] ?? null)) {
            continue;
        }
        $key = $item['key'] ?? '';
        $label = match ($key) {
            'system.cpu.util' => 'CPU',
            'vm.memory.util' => 'RAM',
            default => null,
        };
        if ($label === null && preg_match('/^vfs\.fs\.dependent\.size\[([^,]+),pused\]$/D', $key, $path)) {
            $label = 'Đĩa '.$path[1];
        }
        if ($label === null && str_starts_with($key, 'web.test.time[') && str_ends_with($key, ',resp]')) {
            $label = 'HTTP';
        }
        if ($label !== null && !isset($selected[$label])) {
            $selected[$label] = $item;
        }
    }
    return $selected;
};
$events = array_values(array_filter($report['system_events'] ?? [], static fn($event) => $event['kind'] === 'active_problems'));
$activeCount = (int) ($counts['active_problems'] ?? count($events));
$unmonitoredCount = (int) ($counts['unmonitored_problems'] ?? 0);
?>
<div class="nai-sys-bar">
  <span><b><?= $esc($num($summary['host_count'] ?? count($hosts))) ?></b> thiết bị</span>
  <span><b><?= $esc($num($activeCount)) ?></b> sự cố đang mở</span>
  <?php if ($unmonitoredCount > 0): ?>
    <span class="nai-muted"><?= $esc($num($unmonitoredCount)) ?> bản ghi ngoài giám sát</span>
  <?php endif; ?>
</div>

<?php if ($hosts): ?>
  <div aria-label="Tình trạng thiết bị" class="nai-hosts">
    <?php foreach ($hosts as $host): ?>
      <?php
      $issues = array_sum($host['quality_counts']['measurement_issues'] ?? []);
      $services = $host['services']['counts'] ?? null;
      $metrics = $visibleMetrics($host['metrics'] ?? []);
      $ifaceTypes = [];
      $allUp = !empty($host['interfaces']);
      foreach ($host['interfaces'] as $iface) {
          if (($iface['type'] ?? '') !== 'unknown') {
              $ifaceTypes[] = $iface['type'];
          }
          if (($iface['availability'] ?? '') !== 'available') {
              $allUp = false;
          }
      }
      ?>
      <div class="nai-host">
        <div class="nai-host-top">
          <h4><?= $esc($host['host']) ?></h4>
          <span class="nai-dot <?= $allUp ? 'nai-dot-ok' : 'nai-dot-warn' ?>">
            <?= $esc($ifaceTypes ? implode('/', $ifaceTypes) : 'Giám sát') ?> · <?= $allUp ? 'Online' : 'Kiểm tra' ?>
          </span>
        </div>
        <?php $pf = $host['pfsense'] ?? null; ?>
        <?php if ($metrics): ?>
          <dl class="nai-host-metrics">
            <?php foreach ($metrics as $label => $item): ?>
              <div><dt><?= $esc($label) ?></dt><dd><?= $esc($measure($item['value'], $item['units'] ?? '')) ?></dd></div>
            <?php endforeach; ?>
          </dl>
        <?php elseif (is_array($pf)): ?>
          <dl class="nai-host-metrics">
            <div><dt>Độ trễ ICMP</dt><dd><?= $pf['latency_ms'] !== null ? $esc($num($pf['latency_ms']).' ms') : '—' ?></dd></div>
            <div><dt>Lưu lượng vào</dt><dd><?= $esc($pf['total_in_label'] ?? '—') ?></dd></div>
            <div><dt>Lưu lượng ra</dt><dd><?= $esc($pf['total_out_label'] ?? '—') ?></dd></div>
            <div><dt>Giao diện</dt><dd><?= $esc($pf['interfaces_up'] ?? 0) ?>/<?= $esc($pf['interfaces_total'] ?? 0) ?> Up · Lỗi: <?= $esc($num($pf['errors_discards'] ?? 0)) ?></dd></div>
          </dl>
        <?php else: ?>
          <p class="nai-muted nai-host-note">Giám sát giao diện mạng (SNMP/ICMP)</p>
        <?php endif; ?>
        <?php if ($services || $issues > 0): ?>
          <div class="nai-host-foot">
            <?php if ($services): ?>
              <span>Dịch vụ: <?= $esc($num($services['total_running_last_sample'])) ?>/<?= $esc($num($services['total_service_items'])) ?> chạy</span>
            <?php endif; ?>
            <?php if ($issues > 0): ?>
              <span><?= $esc($num($issues)) ?> mục thiếu mẫu/lỗi</span>
            <?php endif; ?>
          </div>
        <?php endif; ?>
      </div>
    <?php endforeach; ?>
  </div>
<?php endif; ?>

<?php if ($events): ?>
  <?php if (count($events) <= 3): ?>
    <div class="nai-inline-events" aria-label="Sự cố đang mở">
      <strong>Sự cố đang mở (<?= $esc(count($events)) ?>):</strong>
      <ul><?php foreach ($events as $event): ?>
        <li>
          <span class="nai-ev-sev"><?= $esc($severity($event['severity'] ?? null)) ?></span>
          <?= $event['hosts'] ? '<b>'.$esc(implode(' / ', $event['hosts'])).'</b> · ' : '' ?>
          <?= $esc($event['title_at_event']) ?>
        </li>
      <?php endforeach; ?></ul>
    </div>
  <?php else: ?>
    <details class="nai-details"><summary>Sự cố đang mở · <?= $esc(count($events)) ?></summary>
      <ul class="nai-ev-list"><?php foreach ($events as $event): ?>
        <li><b><?= $esc($severity($event['severity'] ?? null)) ?></b> · <?= $event['hosts'] ? $esc(implode(' / ', $event['hosts'])).' · ' : '' ?><?= $esc($event['title_at_event']) ?></li>
      <?php endforeach; ?></ul>
    </details>
  <?php endif; ?>
<?php endif; ?>
