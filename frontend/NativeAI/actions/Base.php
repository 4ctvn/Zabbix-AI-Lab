<?php
namespace Modules\NativeAI\Actions;
use CAccessDeniedException, CController, CControllerResponseData, CWebUser;

abstract class Base extends CController {
    protected function checkPermissions(): bool {
        return CWebUser::isLoggedIn() && $this->getUserType() == USER_TYPE_SUPER_ADMIN;
    }

    protected function requestMode(): string {
        $mode = $this->getInput('mode', 'system');
        if ($mode === 'trend') {
            return 'system';
        }
        if (!in_array($mode, ['system', 'incident'], true)) {
            throw new CAccessDeniedException();
        }
        return $mode;
    }

    protected function sessionKey(): string {
        $id = CWebUser::$data['sessionid'] ?? '';
        if (!is_string($id) || $id === '') {
            throw new CAccessDeniedException();
        }
        return hash('sha256', (string) CWebUser::$data['userid'].'|'.$id);
    }

    protected function bridge(array $request): array {
        $socket = @stream_socket_client('unix:///run/zabbix-ai-native/bridge.sock', $errno, $errstr, 3);
        if (!$socket) {
            throw new \RuntimeException('Bridge unavailable');
        }
        try {
            stream_set_timeout($socket, $request['op'] === 'execute' ? 170 : 30);
            fwrite($socket, json_encode($request, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR)."\n");
            $line = '';
            while (!feof($socket)) {
                $chunk = fread($socket, 65536);
                if ($chunk === false) {
                    throw new \RuntimeException('Bridge read failed');
                }
                $line .= $chunk;
                if (strlen($line) > 4194304) {
                    throw new \RuntimeException('Bridge response too large');
                }
                if (str_contains($line, "\n")) {
                    break;
                }
            }
            $data = json_decode(trim($line), true, 64, JSON_THROW_ON_ERROR);
            if (!is_array($data)) {
                throw new \RuntimeException('Malformed bridge response');
            }
            return $data;
        } finally {
            fclose($socket);
        }
    }

    protected function displayV3(
        string $mode,
        array $extra = [],
        ?int $runId = null,
        string $eventId = '',
        string $host = '',
        string $window = '1h',
        bool $events = false,
        bool $proof = false
    ): void {
        try {
            $req = ['op' => 'view', 'mode' => $mode];
            if ($runId !== null) {
                $req['run_id'] = $runId;
            }
            if ($eventId !== '') {
                $req['event_id'] = $eventId;
            }
            if ($mode === 'system') {
                if ($host !== '') {
                    $req['host'] = $host;
                }
                $req['window'] = $window;
            }
            if ($events && $mode === 'incident') {
                $req['events'] = true;
            }
            if ($proof && $runId !== null) {
                $req['proof'] = true;
            }
            $page = $this->bridge($req);
            if (($page['state'] ?? '') === 'error') {
                $page = null;
                $extra += ['state' => 'error'];
            }
        } catch (\Throwable $e) {
            $page = null;
            $extra += ['state' => 'bridge_unavailable'];
        }
        $response = new CControllerResponseData([
            'mode' => $mode,
            'page' => $page,
            'extra' => $extra,
            'event_id' => $eventId,
            'host' => $host,
            'window' => $window,
        ]);
        $response->setTitle('Phân tích AI');
        $this->setResponse($response);
    }

    protected function display(string $mode, array $extra = [], ?int $runId = null, bool $events = false, bool $proof = false): void {
        $this->displayV3($mode, $extra, $runId, '', '', '1h', $events, $proof);
    }
}
