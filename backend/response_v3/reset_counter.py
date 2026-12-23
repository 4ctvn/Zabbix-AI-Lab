"""Manual lab demo helper: reset L2 repeat-offense counter without deleting any audit ledger history."""
import argparse
import json
import sys
import time
from pathlib import Path

from response_v3 import config, targets


def reset_counters(scenarios: list[str], *, state_dir: Path | None = None, send_trapper: bool = True) -> dict:
    if state_dir is None or send_trapper:
        raise RuntimeError("Explicit simulation directory and disabled Trapper required")
    sdir = Path(state_dir)
    sdir.mkdir(parents=True, exist_ok=True)
    rfile = sdir / "repeat_reset.json"
    data = {}
    if rfile.is_file():
        try:
            data = json.loads(rfile.read_text(encoding="utf-8"))
        except Exception:
            data = {}
    now_ts = int(time.time())
    target_list = list(config.REPEAT_TRAPPER_KEYS.keys()) if "all" in scenarios else scenarios
    results = {}
    for sc in target_list:
        if sc not in config.REPEAT_TRAPPER_KEYS:
            raise ValueError(f"Kịch bản không hợp lệ: {sc} (chọn: dos, rdp, defender, all)")
        data[sc] = now_ts
        host, key = config.REPEAT_TRAPPER_KEYS[sc]
        trap = targets.zabbix_trapper_send(host, key, 0) if send_trapper else {"ok": True, "skipped": True}
        results[sc] = {"reset_ts": now_ts, "host": host, "key": key, "trapper": trap}
    rfile.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        rfile.chmod(0o600)
    except OSError:
        pass
    return results


def main():
    parser = argparse.ArgumentParser(description="Đặt lại bộ đếm tái phạm Cấp 2 cho thực nghiệm (giữ nguyên toàn bộ lịch sử SQLite).")
    parser.add_argument("scenarios", nargs="+", choices=["dos", "rdp", "defender", "all"])
    args = parser.parse_args()
    res = reset_counters(args.scenarios)
    for sc, info in res.items():
        ok = info["trapper"].get("ok")
        print(f"[OK] Đã đặt lại bộ đếm tái phạm '{sc}' về 0 ({info['host']}:{info['key']}, trapper_ok={ok}). Lịch sử xử lý gốc vẫn được giữ nguyên.")


if __name__ == "__main__":
    raise SystemExit("Reference only. See docs/CONFIGURATION.md")
