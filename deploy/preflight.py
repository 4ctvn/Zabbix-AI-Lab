"""Verify an unmodified source tree and resolve hosts before creating any files."""
import hashlib
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(root):
    expected = set()
    for line in (root / 'SHA256SUMS').read_text().splitlines():
        digest, name = line.split('  ', 1)
        path = root / name
        if (name in expected or not path.resolve().is_relative_to(root) or
                path.is_symlink() or not path.is_file() or
                hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise ValueError("Check source manifest")
        expected.add(name)
    actual = set()
    for folder in ('backend', 'frontend', 'deploy', 'tests', 'config'):
        if (root / folder).is_symlink():
            raise ValueError("Unexpected directory symlink")
        for path in (root / folder).rglob('*'):
            if path.is_symlink():
                raise ValueError("Unexpected symlink")
            if path.is_file():
                actual.add(path.relative_to(root).as_posix())
    if actual - expected:
        raise ValueError("Unexpected files. Use a clean checkout and keep settings outside it.")


def check_forecasts(rows):
    from analysis_context import forecast_mapping
    from zabbix_semantics import fixed_seconds
    for item in rows:
        if item["key_"].startswith(("lab.risk.", "lab.timeleft.")) and item["value_type"] not in ("0","3"):
            raise ValueError("Non-numeric warning item")
    pairs, missing = forecast_mapping({"items": rows})
    if not pairs or missing:
        raise ValueError("Missing forecast item or source")
    for pair in pairs:
        source, forecast = pair["source"], pair["forecast"]
        for field in ("history_window", "forecast_horizon"):
            seconds = fixed_seconds(pair[field])
            if seconds is None or seconds > 86400:
                raise ValueError("Forecast window and horizon must be positive and at most 24 hours")
        expected = ('forecast(//' + source["key_"] + ',' + pair["history_window"]
                    + ',' + pair["forecast_horizon"] + ',"linear","value")')
        if (source["units"] != forecast["units"] or forecast["params"] != expected or
                any(r["status"] != "0" or r["value_type"] not in ("0", "3")
                    for r in (source, forecast))):
            raise ValueError("Check forecast formula, units, status and type")
    return len(pairs)


def main():
    verify(ROOT)
    sys.path.insert(0, str(ROOT / 'backend'))
    from site_config import parse, resolve
    import zabbix_data
    site = Path.home() / '.config/zabbix-ai/site.json'
    for path in (site, zabbix_data.TOKEN_FILE):
        if (path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077
                or not path.stat().st_size):
            raise SystemExit("Expected a private non-empty file (0600): " + path.name)
    try:
        config = parse(site)
    except (ValueError, OSError):
        raise SystemExit("Invalid site.json. Check JSON syntax, four roles and media_types in docs/CONFIGURATION.md") from None
    try:
        rows = zabbix_data.api('host.get', {'output': ['hostid', 'host', 'name', 'status']})
    except Exception:
        raise SystemExit("Check local Zabbix API, token and host permissions") from None
    try:
        mapping = resolve(config, rows)
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    try:
        items = zabbix_data.api("item.get", {
            "hostids": list(mapping["hosts"].values()), "webitems": True,
            "output": ["itemid", "hostid", "key_", "params", "units", "status", "state", "lastclock", "value_type"]})
        for role, ident in mapping["hosts"].items():
            group = [row for row in items if str(row["hostid"]) == ident]
            active = [r for r in group if r["status"] == "0" and r.get("state") == "0"]
            if not active or not any(int(r.get("lastclock") or 0) for r in active):
                print("WARNING:", role, "has no collected samples on supported enabled items.")
            if not any(r["key_"].startswith("lab.forecast.") for r in active):
                print("WARNING:", role, "has no supported enabled forecast item.")
    except Exception:
        raise SystemExit("Check item.get access to all four hosts") from None
    try:
        count = check_forecasts(items)
    except ValueError as exc:
        raise SystemExit(f"Forecast configuration: {exc}. See docs/CONFIGURATION.md") from None
    except Exception:
        raise SystemExit("Check item.get access, lab.forecast keys, units and formula. See docs/CONFIGURATION.md") from None
    print("Preflight OK. Four active hosts.", count, "forecast pairs. No paid call.")


if __name__ == '__main__':
    main()
