<?php
namespace Modules\NativeAI\Actions;
require_once __DIR__.'/Base.php';
use CAccessDeniedException;

class ConsoleView extends Base {
    public function init(): void { $this->disableCsrfValidation(); }

    protected function checkInput(): bool {
        $ret = ($_SERVER['REQUEST_METHOD'] === 'GET') && $this->validateInput([
            'mode' => 'in incident,system,trend',
            'run_id' => 'int32|ge 1',
            'event_id' => 'string',
            'host' => 'string',
            'window' => 'in 1h,6h,24h',
            'events' => 'in 1',
            'proof' => 'in 1',
        ]);
        $eid = trim($this->getInput('event_id', ''));
        if (!$ret || ($eid !== '' && !preg_match('/^[1-9][0-9]{0,18}$/D', $eid))
                || ($this->hasInput('proof') && (!$this->hasInput('run_id') || $this->hasInput('events')))) {
            throw new CAccessDeniedException();
        }
        return $ret;
    }

    protected function doAction(): void {
        $mode = $this->requestMode();
        if ($mode === 'trend') {
            $mode = 'system';
        }
        $eid = trim($this->getInput('event_id', ''));
        if ($eid !== '') {
            $mode = 'incident';
        }
        $id = $this->hasInput('run_id') ? (int) $this->getInput('run_id') : null;
        $host = trim($this->getInput('host', ''));
        $window = $this->getInput('window', '1h');
        $this->displayV3($mode, [], $id, $eid, $host, $window, $this->hasInput('events'), $this->hasInput('proof'));
    }
}
