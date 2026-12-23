<?php
$proof = $page['proof'] ?? null;
$pairsByRef = array_column($report['trend_rows'] ?? [], null, 'ref');
$evidenceByRef = array_column($report['evidence'] ?? [], null, 'ref');
$labels = [
    'context' => 'Bối cảnh và dữ liệu Zabbix đã chuẩn hóa',
    'facts' => 'Số liệu kiểm tra được Python tính',
    'request' => 'Nội dung yêu cầu gửi mô hình',
    'response' => 'Phản hồi mô hình được lưu (chỉ phục vụ đối soát kỹ thuật — chưa qua lọc hiển thị)',
    'audit' => 'Nhật ký kiểm toán lượt phân tích',
];
$descriptions = [
    'context' => 'Các mục còn lưu trong báo cáo gồm mã bằng chứng, máy, sự kiện, mục đo và thông tin lịch sử đã trích.',
    'facts' => 'Chỉ có khi phiên bản của báo cáo lưu riêng phần tính toán. Với dự báo, phần này có cửa sổ, số mẫu và sai số từng chỉ số.',
    'request' => match ($proof['source'] ?? 'unavailable') {
        'captured' => 'Thân yêu cầu HTTP đã lưu. Giao diện che trường có dấu hiệu xác thực.',
        'verified_replay' => 'Hai thông điệp dựng lại và khớp fingerprint của báo cáo. Header và thân HTTP ban đầu chưa được lưu.',
        default => 'Chưa đối chiếu được nội dung yêu cầu ban đầu với dấu vết lưu trong báo cáo.',
    },
    'response' => ($proof['response_source'] ?? '') === 'http_body'
        ? 'Thân phản hồi HTTP đã lưu. Giao diện che mục có dấu hiệu xác thực.'
        : 'Dữ liệu đã được adapter đọc và lưu từ phản hồi. Byte HTTP ban đầu chưa được lưu.',
    'audit' => 'Các mốc bắt đầu, kết thúc, trạng thái, thông tin sử dụng và lỗi được ghi cho lượt này.',
];
?>
<article class="nai-panel nai-proof">
  <?php if ($proof && $report): ?>
    <?php $backEvId = (string) ($report['event_id'] ?? ($selectedEventId ?? '')); ?>
    <header class="nai-head">
      <div><h3><?= $esc($names[$mode]) ?> · Báo cáo #<?= $esc($report['run_id']) ?></h3>
        <p class="nai-muted"><?= $esc($shortTime($report['analyzed_at'])) ?> · UTC+7</p></div>
      <a href="<?= $esc($url($mode, (int) $report['run_id'], false, false, $backEvId, $selectedHost ?? '', $selectedWindow ?? '')) ?>">Quay lại báo cáo</a>
    </header>
    <dl class="nai-proof-meta">
      <div><dt>Phiên bản prompt</dt><dd><?= $esc($report['prompt_version']) ?></dd></div>
      <div><dt>Mô hình</dt><dd><?= $esc($proof['model']) ?></dd></div>
      <div><dt>Thời gian API</dt><dd><?= $esc($measure($report['response_time'], 'giây')) ?></dd></div>
      <div><dt>Token đã ghi nhận</dt><dd><?= $esc($num($report['total_tokens'])) ?></dd></div>
      <div><dt>Chi phí ước tính theo giá cao điểm</dt><dd><?= $proof['estimate_nusd'] === null ? 'Chưa xác định' : $esc(number_format($proof['estimate_nusd'] / 1e9, 9, ',', '.').' USD') ?></dd></div>
      <div><dt>Kiểm tra cấu trúc và tham chiếu</dt><dd><?= $esc($report['validation']) ?> / <?= $esc($report['recheck']) ?></dd></div>
      <?php
        $dm = (string) ($report['display_mode'] ?? ($report['usable'] ? 'full' : 'blocked'));
        $dmLabel = $dm === 'full' ? 'Hiển thị đầy đủ' : ($dm === 'partial' ? 'Hiển thị một phần (Một số nhận định cần đối chiếu)' : 'Bị chặn hiển thị — dùng tổng hợp Zabbix');
      ?>
      <div><dt>Trạng thái hiển thị</dt><dd><?= $esc($dmLabel) ?></dd></div>
    </dl>
    <?php
      $dr = is_array($report['display_review'] ?? null) ? $report['display_review'] : null;
      if ($dr && (!empty($dr['quarantined_items']) || !empty($dr['review_items']))):
    ?>
      <details class="nai-details" open>
        <summary>Tóm tắt lọc hiển thị an toàn (loại bỏ <?= $esc(count($dr['quarantined_items'] ?? [])) ?> mục · cần đối chiếu <?= $esc(count($dr['review_items'] ?? [])) ?> mục)</summary>
        <table>
          <thead><tr><th>Mục</th><th>Mức xử lý</th><th>Lý do &amp; Số liệu Theo Zabbix</th></tr></thead>
          <tbody>
            <?php foreach (($dr['quarantined_items'] ?? []) as $qi): ?>
              <tr>
                <td><?= $esc($qi['section'] ?? '') ?></td>
                <td>Đã loại bỏ</td>
                <td><?= $esc($qi['reason'] ?? '') ?><?php if (!empty($qi['zabbix_fact'])): ?><br><small><b>Theo Zabbix:</b> <?= $esc($qi['zabbix_fact']) ?></small><?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
            <?php foreach (($dr['review_items'] ?? []) as $ri): ?>
              <tr>
                <td><?= $esc($ri['section'] ?? '') ?></td>
                <td>Cần đối chiếu</td>
                <td><?= $esc($ri['reason'] ?? '') ?><?php if (!empty($ri['zabbix_fact'])): ?><br><small><b>Theo Zabbix:</b> <?= $esc($ri['zabbix_fact']) ?></small><?php endif; ?></td>
              </tr>
            <?php endforeach; ?>
          </tbody>
        </table>
      </details>
    <?php endif; ?>
    <?php if ($proof['request_sha256']): ?><p class="nai-muted">Fingerprint <code><?= $esc($proof['request_sha256']) ?></code></p><?php endif; ?>
    <?php if (!empty($report['normalization_applied'])): ?>
      <p class="nai-muted">Đã áp dụng chuẩn hóa trình bày an toàn (<?= $esc(count($report['normalization_applied'])) ?> mục, không thay đổi số liệu hay phản hồi gốc).</p>
    <?php endif; ?>
    <?php if (!$report['usable'] && !empty($report['validation_error'])): ?><p class="nai-notice"><?= $esc($report['validation_error']) ?></p><?php endif; ?>
    <?php if (!empty($proof['sources'])): ?>
      <details class="nai-details" data-proof-index>
        <summary>Tra mã bằng chứng và ID trong Zabbix</summary>
        <div class="nai-table">
          <table class="nai-responsive">
            <thead><tr><th scope="col">Mã</th><th scope="col">Bằng chứng</th><th scope="col">ID đã lưu</th></tr></thead>
            <tbody><?php foreach ($proof['sources'] as $entry): ?>
              <tr id="nai-source-<?= $esc($entry['ref']) ?>" tabindex="-1">
                <th scope="row"><a href="#nai-source-<?= $esc($entry['ref']) ?>"><?= $esc($entry['ref']) ?></a></th>
                <td data-label="Bằng chứng"><?= $esc($entry['label']) ?>
                  <?php if (isset($pairsByRef[$entry['ref']])): ?>
                    <?php $pair = $pairsByRef[$entry['ref']]; ?>
                    <small><?= $esc($pair['host']) ?> · <?= $esc($pair['horizon'] ?? 'Chưa rõ tầm dự báo') ?></small>
                    <details data-source-values>
                      <summary>Đối chiếu số liệu <?= $esc($entry['ref']) ?></summary>
                      <small>Mẫu đã đo · <?= $esc($measure($pair['actual'], $pair['units'])) ?>
                        <?php if ($pair['actual'] !== null && !empty($pair['actual_at'])): ?> · <?= $esc($pair['actual_at']) ?><?php endif; ?></small>
                      <?php if ($pair['state'] === 'ready'): ?>
                        <small>Dự báo · <?= $esc($measure($pair['forecast'], $pair['units'])) ?>
                          <?php if (!empty($pair['target_at'])): ?> · <?= $esc($pair['target_at']) ?><?php endif; ?></small>
                      <?php else: ?><small>Chưa đủ dữ kiện để hiển thị giá trị dự báo.</small><?php endif; ?>
                      <?php foreach ($sampleCounts($pair['backtest']) as $line): ?><small><?= $esc($line) ?></small><?php endforeach; ?>
                      <?php if (isset($pair['backtest']['forecast_error']['mae'])): ?><small>Sai số tuyệt đối trung bình ·
                        <?= $esc($measure($pair['backtest']['forecast_error']['mae'], $pair['units'] === '%' ? 'điểm %' : $pair['units'])) ?></small><?php endif; ?>
                    </details>
                  <?php elseif (isset($evidenceByRef[$entry['ref']])): ?>
                    <?php $source = $evidenceByRef[$entry['ref']]; require __DIR__.'/source-values.php'; ?>
                  <?php endif; ?>
                </td>
                <td data-label="ID đã lưu" class="nai-zbx-ids">
                  <?php
                    $firstTrigger = $entry['trigger_ids'][0] ?? null;
                    $firstHost = $entry['host_ids'][0] ?? null;
                  ?>
                  <?php if (isset($entry['actual_item_id'])): ?>
                    <small><a href="history.php?action=showgraph&amp;itemids[]=<?= $esc($entry['actual_item_id']) ?>" target="_blank" rel="noopener">Mục đo gốc · <?= $esc($entry['actual_item_id']) ?> ↗</a></small>
                  <?php endif; ?>
                  <?php if (isset($entry['forecast_item_id'])): ?>
                    <small><a href="history.php?action=showgraph&amp;itemids[]=<?= $esc($entry['forecast_item_id']) ?>" target="_blank" rel="noopener">Mục dự báo · <?= $esc($entry['forecast_item_id']) ?> ↗</a></small>
                  <?php endif; ?>
                  <?php
                    $extraItems = array_diff($entry['item_ids'] ?? [], [$entry['actual_item_id'] ?? null, $entry['forecast_item_id'] ?? null]);
                    if ($extraItems): ?>
                    <small>Item: <?php foreach ($extraItems as $idx => $iid): ?><?= $idx ? ', ' : '' ?><a href="history.php?action=showgraph&amp;itemids[]=<?= $esc($iid) ?>" target="_blank" rel="noopener">#<?= $esc($iid) ?> (Biểu đồ)</a> · <a href="history.php?action=showvalues&amp;itemids[]=<?= $esc($iid) ?>" target="_blank" rel="noopener">Mẫu ↗</a><?php endforeach; ?></small>
                  <?php endif; ?>
                  <?php if (!empty($entry['event_ids'])): ?>
                    <small>Event: <?php foreach ($entry['event_ids'] as $idx => $eid): ?><?= $idx ? ', ' : '' ?><?php if ($firstTrigger): ?><a href="tr_events.php?triggerid=<?= $esc($firstTrigger) ?>&amp;eventid=<?= $esc($eid) ?>" target="_blank" rel="noopener">#<?= $esc($eid) ?> ↗</a><?php elseif ($firstHost): ?><a href="zabbix.php?action=problem.view&amp;filter_set=1&amp;hostids[]=<?= $esc($firstHost) ?>&amp;show=2" target="_blank" rel="noopener">#<?= $esc($eid) ?> ↗</a><?php else: ?>#<?= $esc($eid) ?><?php endif; ?><?php endforeach; ?></small>
                  <?php endif; ?>
                  <?php if (!empty($entry['trigger_ids'])): ?>
                    <small>Trigger: <?php foreach ($entry['trigger_ids'] as $idx => $tid): ?><?= $idx ? ', ' : '' ?><a href="zabbix.php?action=problem.view&amp;filter_set=1&amp;triggerids[]=<?= $esc($tid) ?>&amp;show=2" target="_blank" rel="noopener">#<?= $esc($tid) ?> ↗</a><?php endforeach; ?></small>
                  <?php endif; ?>
                  <?php if (!empty($entry['host_ids'])): ?>
                    <small>Thiết bị: <?php foreach ($entry['host_ids'] as $idx => $hid): ?><?= $idx ? ', ' : '' ?><a href="zabbix.php?action=latest.view&amp;filter_set=1&amp;hostids[]=<?= $esc($hid) ?>" target="_blank" rel="noopener">#<?= $esc($hid) ?> (Latest data) ↗</a><?php endforeach; ?></small>
                  <?php endif; ?>
                </td>
              </tr>
            <?php endforeach; ?></tbody>
          </table>
        </div>
      </details>
    <?php endif; ?>
    <?php foreach ($labels as $key => $label): ?>
      <details class="nai-details">
        <summary><?= $esc($label) ?></summary>
        <p class="nai-muted"><?= $esc($descriptions[$key]) ?></p>
        <?php if ($proof['sections'][$key] !== null): ?><pre><?= $esc($proof['sections'][$key]) ?></pre>
        <?php else: ?><p>Chưa có bản lưu có thể hiển thị cho mục này.</p><?php endif; ?>
      </details>
    <?php endforeach; ?>
    <details class="nai-details">
      <summary>Mẫu lịch sử và log nguyên bản</summary>
      <p>Khi có, phần bối cảnh lưu mẫu cuối, mẫu đầu và số liệu tổng hợp. Chuỗi mẫu đầy đủ nằm ở lịch sử Zabbix nếu còn trong thời hạn lưu. Báo cáo này không chứa log nguồn nguyên bản.</p>
      <?php if ($mode === 'incident'): ?>
        <p>Trong Monitoring → Problems, tìm sự kiện <?= $esc($report['event_id']) ?> theo thiết bị và thời điểm mở. Mở chi tiết sự kiện để xem thao tác đã ghi. Trong Reports → Action log, đối chiếu thông báo theo Action và thời điểm gửi.</p>
      <?php elseif ($mode === 'system'): ?>
        <p>Trong Monitoring → Latest data, chọn thiết bị và mục đo, mở History quanh thời điểm thu thập. Với bản ghi sự cố, đối chiếu Event ID trong Monitoring → Problems, kể cả sự kiện đã đóng.</p>
      <?php else: ?>
        <p>Trong Monitoring → Latest data, mở History của mục đo gốc và mục dự báo trên cùng thiết bị. Đối chiếu đúng cửa sổ của báo cáo và thời điểm mục tiêu của dự báo.</p>
      <?php endif; ?>
    </details>
  <?php else: ?>
    <h3>Chưa mở được hồ sơ bằng chứng</h3>
    <p><a href="<?= $esc($url($mode)) ?>">Về báo cáo gần nhất</a></p>
  <?php endif; ?>
</article>
