<?php
namespace Modules\NativeAI\Actions;
require_once __DIR__.'/Base.php';
use CAccessDeniedException;

class ConsolePrepare extends Base {
    protected function checkInput(): bool {
        $ret = ($_SERVER['REQUEST_METHOD'] === 'POST') && $this->validateInput([
            'mode' => 'required|in incident,system',
            'event_id' => 'string',
            'host' => 'string',
            'window' => 'in 1h,6h,24h',
        ]);
        if (!$ret) {
            throw new CAccessDeniedException();
        }
        return $ret;
    }

    protected function doAction(): void {
        $mode = $this->requestMode();
        $eventId = trim($this->getInput('event_id', ''));
        $host = trim($this->getInput('host', ''));
        $window = $this->getInput('window', '1h');
        if ($mode === 'incident' && !preg_match('/^[1-9][0-9]{0,18}$/D', $eventId)) {
            $this->displayV3($mode, ['state' => 'invalid_event'], null, '', $host, $window);
            return;
        }
        try {
            $req = [
                'op' => 'prepare',
                'mode' => $mode,
                'event_id' => $mode === 'incident' ? $eventId : '',
                'host' => $mode === 'system' ? $host : '',
                'window' => $mode === 'system' ? $window : '1h',
                'session' => $this->sessionKey(),
            ];
            $result = $this->bridge($req);
        } catch (\Throwable $e) {
            $result = ['state' => 'bridge_unavailable'];
        }
        $runId = ($result['state'] ?? '') === 'reused' && isset($result['run_id']) ? (int) $result['run_id'] : null;
        $this->displayV3($mode, $result, $runId, $eventId, $host, $window);
    }
}
