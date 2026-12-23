<?php
$incident = $report['incident'] ?? [];
$eventHosts = array_column($incident['hosts'] ?? [], 'name');
$timeline = $report['timeline'] ?? ['opened' => null, 'closed' => null];
$series = [];
$seenAfter = false;
foreach ($report['evidence'] as $item) {
    if ($item['kind'] === 'evidence' && isset($item['metric'])) {
        $series[] = $item;
    } elseif ($item['kind'] === 'recovery_evidence' && !empty($item['post_close_sample_present'])) {
        $seenAfter = true;
    }
}
?>
<div class="nai-incident">
  <h4><?= $esc(($incident['name'] ?? '') === 'Linux: Number of installed packages has been changed'
      ? 'Số gói phần mềm đã cài thay đổi' : ($incident['name'] ?? 'Sự kiện Zabbix')) ?></h4>
  <p><?= $esc($eventHosts ? implode(' / ', $eventHosts) : 'Chưa xác định thiết bị') ?> ·
    <?= $esc($severity($incident['severity'] ?? null)) ?> · Event <?= $esc($report['event_id']) ?></p>
</div>
<ol class="nai-timeline">
  <li><b>Ghi nhận sự cố</b><span><?= $esc($shortTime($timeline['opened'])) ?></span></li>
  <li><b>Zabbix ghi nhận kết thúc</b><span><?= $esc($shortTime($timeline['closed'])) ?></span></li>
  <?php if ($timeline['closed']): ?>
    <li><b>Mẫu đo sau khi đóng</b><span><?= $seenAfter ? 'Có mẫu trong dữ liệu báo cáo' : 'Chưa có mẫu được xác nhận' ?></span></li>
  <?php endif; ?>
</ol>
<?php if ($series): ?>
  <?php $boundary = array_values(array_filter($series, static fn($item) => isset($item['boundary_delta']))); ?>
  <?php if ($boundary && isset($boundary[0]['before_event']['last'], $boundary[0]['from_event']['first'])): ?>
    <?php $sample = $boundary[0]; $unit = $sample['metric']['units'] ?? ''; ?>
    <p class="nai-fact">
      <b><?= $esc($metricTitle($sample['metric']['name'] ?? null, $sample['metric']['key'] ?? null)) ?>:</b>
      <?= $esc($measure($sample['before_event']['last'], $unit)) ?> ở mẫu cuối trước sự kiện,
      <?= $esc($measure($sample['from_event']['first'], $unit)) ?> ở mẫu đầu kể từ sự kiện.
      <?php if (isset($sample['boundary_gap_seconds'])): ?>Hai mẫu cách nhau <?= $esc($num($sample['boundary_gap_seconds'])) ?> giây.<?php endif; ?>
    </p>
  <?php endif; ?>
  <details class="nai-details">
    <summary>Mẫu đo quanh sự kiện</summary>
    <div class="nai-table"><table class="nai-responsive">
      <thead><tr><th scope="col">Chỉ số</th><th scope="col">Mẫu cuối trước sự kiện</th>
        <th scope="col">Mẫu đầu từ sự kiện</th><th scope="col">Chênh lệch giữa hai mẫu</th></tr></thead>
      <tbody><?php foreach ($series as $item): ?>
        <?php $metric = $item['metric']; $before = $item['before_event'] ?? []; $after = $item['from_event'] ?? []; $unit = $metric['units'] ?? ''; ?>
        <tr><th scope="row"><?= $esc($metricTitle($metric['name'] ?? null, $metric['key'] ?? null)) ?></th>
          <td data-label="Mẫu trước sự kiện"><?= $esc($measure($before['last'] ?? null, $unit)) ?><small><?= $esc($sampleTime($before['last_time'] ?? null)) ?></small></td>
          <td data-label="Mẫu kể từ sự kiện"><?= $esc($measure($after['first'] ?? null, $unit)) ?><small><?= $esc($sampleTime($after['first_time'] ?? null)) ?></small></td>
          <td data-label="Chênh lệch"><?= $esc($measure($item['boundary_delta'] ?? null, $unit === '%' ? 'điểm %' : $unit)) ?>
            <?php if (isset($item['boundary_gap_seconds'])): ?><small>Cách nhau <?= $esc($num($item['boundary_gap_seconds'])) ?> giây</small><?php endif; ?></td>
        </tr>
      <?php endforeach; ?></tbody>
    </table></div>
  </details>
<?php endif; ?>
