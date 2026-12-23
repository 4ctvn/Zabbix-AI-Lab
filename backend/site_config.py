"""Bind the four dashboard roles to a new installation, without credentials."""
import json
import re
from pathlib import Path

ROLES = ("Zabbix server", "WEB-SRV", "WIN-CLIENT", "pfSense Firewall")
MEDIA = {"telegram": "Telegram", "auto_l2": "Phản ứng tự động cấp 2",
         "audit": "Nhật ký cảnh báo nội bộ"}


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def valid_id(value):
    return isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value)


def parse(path, *, installed=False):
    config = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(config, dict) or set(config) != {"hosts", "media_types"}:
        raise ValueError("Expected hosts and media_types only")
    hosts, media = config["hosts"], config["media_types"]
    if not isinstance(hosts, dict) or set(hosts) != set(ROLES):
        raise ValueError("Expected all four roles")
    for role, name in hosts.items():
        if (not isinstance(name, str) or not name or name != name.strip() or
                not name.isprintable() or (installed and not valid_id(name)) or
                (name in ROLES and name != role)):
            raise ValueError("Invalid host mapping for " + role)
    if len(set(hosts.values())) != len(ROLES):
        raise ValueError("Duplicate host mapping")
    if (not isinstance(media, dict) or not set(media) <= MEDIA.keys() or
            not all(valid_id(v) for v in media.values()) or len(set(media.values())) != len(media)):
        raise ValueError("Check media_types keys and numeric string IDs")
    return config


def resolve(config, rows):
    bindings = {}
    for role in ROLES:
        name = config["hosts"][role]
        matches = [r for r in rows if name in (r["host"], r["name"])]
        if len(matches) != 1 or str(matches[0]["status"]) != "0":
            raise ValueError("Missing, ambiguous or disabled host for " + role)
        ident = str(matches[0]["hostid"])
        if not valid_id(ident) or ident in bindings.values():
            raise ValueError("Invalid or repeated host ID")
        bindings[role] = ident
    return {"hosts": bindings, "media_types": config["media_types"]}


def load():
    path = Path(__file__).with_name("site.local.json")
    if path.is_symlink():
        raise ValueError("Unexpected binding symlink")
    if not path.exists():
        return {}, {}
    cfg = parse(path, installed=True)
    return ({cfg["hosts"][r]: r for r in ROLES},
            {v: MEDIA[k] for k, v in cfg["media_types"].items()})


def map_roles(method, rows, mapping):
    if not mapping or not isinstance(rows, list):
        return rows
    for row in rows:
        if not isinstance(row, dict):
            continue
        for host in ([row] if method == "host.get" else row.get("hosts") or []):
            role = mapping.get(str(host.get("hostid")))
            if role:
                host["name"] = role
    return rows
