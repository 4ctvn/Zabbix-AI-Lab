<?php
/**
 * NativeAI — 1-Screen Shadow DOM Console (AI-First, Modal-driven, 100% isolated from Zabbix CSS).
 * Falls back cleanly to partials/proof.php when viewing full audit proof (?proof=1).
 */
require __DIR__.'/partials/format.php';

$mode = $data['mode'] === 'incident' ? 'incident' : 'system';
$page = $data['page'];
$extra = $data['extra'] ?? [];
$proofRequested = is_array($page) && array_key_exists('proof', $page);

if ($proofRequested && $page) {
    $names = ['system' => 'Phân tích hệ thống', 'incident' => 'Phân tích sự cố', 'trend' => 'Xu hướng & dự báo'];
    $report = $page['report'] ?? null;
    $selectedEventId = trim((string) ($data['event_id'] ?? ($page['selected_event_id'] ?? ($report['event_id'] ?? ''))));
    $selectedHost = array_key_exists('effective_host', $page)
        ? trim((string) $page['effective_host'])
        : trim((string) ($data['host'] ?? ''));
    $selectedWindow = !empty($page['effective_window'])
        ? (string) $page['effective_window']
        : (string) ($data['window'] ?? '1h');
    ob_start();
    echo '<style>
      .nai-proof-wrap{max-width:1360px;margin:0 auto;padding:12px 16px 36px;color:#e6edf3;font:14px/1.6 Inter,"Segoe UI",system-ui,sans-serif}
      .nai-proof-wrap a{color:#38bdf8;text-decoration:none;font-weight:600}.nai-proof-wrap a:hover{text-decoration:underline}
      .nai-proof-wrap .nai-panel,.nai-proof-wrap .nai-details{background:#151b23;border:1px solid #263242;border-radius:10px;padding:16px 20px;margin-bottom:12px}
      .nai-proof-wrap header.nai-head{background:transparent!important;padding:0 0 12px!important;margin:0 0 14px;border-bottom:1px solid #263242;display:flex;justify-content:space-between;align-items:center;gap:12px;width:100%}
      .nai-proof-wrap header.nai-head h3{margin:0;font-size:17px;color:#f8fafc!important;text-transform:none!important;letter-spacing:normal}
      .nai-proof-wrap .nai-muted{color:#94a3b8;font-size:13px;margin:4px 0 0}
      .nai-proof-wrap .nai-proof-meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:0 0 14px;padding:0}
      .nai-proof-wrap .nai-proof-meta>div{background:#10151c;border:1px solid #243040;border-radius:8px;padding:10px 12px}
      .nai-proof-wrap .nai-proof-meta dt{font-size:11.5px;color:#8a9bb0;margin:0 0 3px}
      .nai-proof-wrap .nai-proof-meta dd{font-size:14px;font-weight:650;color:#f1f5f9;margin:0}
      .nai-proof-wrap details summary{cursor:pointer;font-weight:650;color:#7dd3fc;padding:2px 0}
      .nai-proof-wrap pre{background:#0b0f14;border:1px solid #263242;border-radius:8px;padding:12px;overflow:auto;max-height:440px;font-size:12px;line-height:1.5;color:#cbd5e1}
      .nai-proof-wrap table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13px}
      .nai-proof-wrap th,.nai-proof-wrap td{padding:8px 10px;border-bottom:1px solid #243040;text-align:left;vertical-align:top}
      .nai-proof-wrap th{color:#8a9bb0;font-weight:600}
      .nai-proof-wrap td.nai-zbx-ids small{display:block;margin:2px 0;color:#cbd5e1}
      .nai-proof-wrap code{background:rgba(255,255,255,.07);padding:2px 6px;border-radius:4px;font-size:12px}
    </style>';
    echo '<div class="nai nai-proof-wrap">';
    echo '<p style="margin:0 0 12px"><a href="'.$esc($url($mode, null, false, false, $selectedEventId, $selectedHost, $selectedWindow)).'">← Quay lại Phân tích AI</a></p>';
    require __DIR__.'/partials/proof.php';
    echo '</div>';
    $html = ob_get_clean();
    (new CHtmlPage())->setTitle('Hồ sơ bằng chứng · Phân tích AI')->addItem(new CObject($html))->show();
    return;
}

$selectedEventId = trim((string) ($data['event_id'] ?? ''));
if ($selectedEventId === '' && !empty($page['selected_event_id'])) {
    $selectedEventId = trim((string) $page['selected_event_id']);
}
$selectedHost = (is_array($page) && array_key_exists('effective_host', $page))
    ? trim((string) $page['effective_host'])
    : trim((string) ($data['host'] ?? ''));
if ($selectedHost === '' && !empty($page['live']['scope_host'])) {
    $selectedHost = trim((string) $page['live']['scope_host']);
}
$selectedWindow = (is_array($page) && !empty($page['effective_window']))
    ? (string) $page['effective_window']
    : (string) ($data['window'] ?? ($page['live']['window'] ?? '1h'));
$report = $page['report'] ?? null;
$info = $extra['info'] ?? null;
$state = (string) ($extra['state'] ?? '');
$freshRun = !empty($extra['fresh_run']);

$payload = [
    'mode' => $mode,
    'selected_event_id' => $selectedEventId,
    'selected_host' => $selectedHost,
    'selected_window' => $selectedWindow,
    'state' => $state,
    'fresh_run' => $freshRun,
    'confirmation' => is_array($info) ? (string) ($info['confirmation'] ?? '') : '',
    'prepare_info' => $info,
    'csrf_name' => CSRF_TOKEN_NAME,
    'csrf_prepare' => CCsrfTokenHelper::get('securitylab.ai.prepare'),
    'csrf_execute' => CCsrfTokenHelper::get('securitylab.ai.execute'),
    'urls' => [
        'system' => $url('system', null, false, false, '', $selectedHost, $selectedWindow),
        'incident' => $url('incident', null, false, false, $selectedEventId),
        'latest' => $url($mode, null, false, false, $mode === 'incident' ? $selectedEventId : '', $mode === 'system' ? $selectedHost : '', $mode === 'system' ? $selectedWindow : ''),
        'latest_valid' => !empty($page['latest_valid_run_id'])
            ? $url($mode, (int) $page['latest_valid_run_id'], false, false, $mode === 'incident' ? $selectedEventId : '', $mode === 'system' ? $selectedHost : '', $mode === 'system' ? $selectedWindow : '')
            : '',
        'problems' => 'zabbix.php?action=problem.view',
        'proof' => ($report && isset($report['run_id']))
            ? $url($mode, (int) $report['run_id'], false, true, $selectedEventId, $selectedHost, $selectedWindow)
            : '',
    ],
    'page' => $page,
];

$json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
$cssPath = dirname(__DIR__).'/assets/css/native-ai.css';
$shadowCss = is_file($cssPath) ? file_get_contents($cssPath) : '';

$node = (new CDiv('Đang tải giao diện Phân tích AI… Nếu trang chưa hiển thị, hãy nhấn Ctrl + F5 để làm mới bộ nhớ đệm.'))
    ->setId('nai-app-root')
    ->setAttribute('data-payload', base64_encode($json ?: '{}'))
    ->setAttribute('data-css', base64_encode($shadowCss ?: ''));

(new CHtmlPage())->setTitle('Phân tích AI')->addItem($node)->show();
