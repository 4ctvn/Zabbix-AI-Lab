<?php
namespace Modules\NativeAI\Actions;
require_once __DIR__.'/Base.php';
use CAccessDeniedException;

class ConsoleExecute extends Base {
    protected function checkInput(): bool {
        $ret = ($_SERVER['REQUEST_METHOD'] === 'POST') && $this->validateInput([
            'mode' => 'required|in incident,system',
            'confirmation' => 'required|string',
            'approve' => 'required|in yes',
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
        $token = $this->getInput('confirmation');
        $eventId = trim($this->getInput('event_id', ''));
        $host = trim($this->getInput('host', ''));
        $window = $this->getInput('window', '1h');
        if (!preg_match('/^[A-Za-z0-9_-]{43}$/D', $token)) {
            $this->displayV3($mode, ['state' => 'expired'], null, $eventId, $host, $window);
            return;
        }
        try {
            $result = $this->bridge([
                'op' => 'execute',
                'mode' => $mode,
                'confirmation' => $token,
                'approve' => true,
                'host' => $mode === 'system' ? $host : '',
                'window' => $mode === 'system' ? $window : '1h',
                'event_id' => $mode === 'incident' ? $eventId : '',
                'session' => $this->sessionKey(),
            ]);
        } catch (\Throwable $e) {
            $result = ['state' => 'needs_review'];
        }
        // NEVER silently substitute an old report when a new request fails validation or API call!
        $state = $result['state'] ?? 'error';
        $id = isset($result['run_id']) ? (int) $result['run_id'] : null;
        if ($state === 'completed') {
            $result['fresh_run'] = true;
        }
        $this->displayV3($mode, $result, $id, $eventId, $host, $window);
    }
}
