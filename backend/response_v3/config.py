"""Example topology and immutable safety whitelist (never derived from sample docs)."""
import ipaddress
import os
from pathlib import Path

STATE_DIR = Path(os.environ.get("ZBX_V3_STATE", str(Path.home() / "zabbix-v3-state")))
LEDGER_DB = STATE_DIR / "actions.sqlite3"
LOCK_FILE = STATE_DIR / "engine.lock"
TOKEN_FILE = STATE_DIR / "responder.token"
REPEAT_RESET_FILE = STATE_DIR / "repeat_reset.json"
TELEGRAM_CRED_FILE = STATE_DIR / "telegram.json"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8787

# Synthetic IDs used only by simulated tests
HOST_IDS = {
    "Zabbix server": "90001",
    "pfSense Firewall": "90004",
    "WEB-SRV": "90002",
    "WIN-CLIENT": "90003",
}
HOST_BY_ID = {v: k for k, v in HOST_IDS.items()}

ZABBIX_SERVER_IP = "192.168.110.10"
WEB_SRV_IP = "192.168.120.10"
WIN_CLIENT_IP = "192.168.130.10"
PFSENSE_MGMT_IP = "192.168.110.254"

# Hardcoded immutable protection whitelist (management, monitoring, gateways, servers)
WHITELIST_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("192.168.110.0/24"),   # MGMT + Zabbix Server + Admin workstation
    ipaddress.ip_network("192.168.120.10/32"),  # WEB-SRV
    ipaddress.ip_network("192.168.120.254/32"), # pfSense DMZ gateway
    ipaddress.ip_network("192.168.130.10/32"),  # WIN-CLIENT
    ipaddress.ip_network("192.168.130.254/32"), # pfSense LAN gateway
    ipaddress.ip_network("192.168.140.254/32"), # pfSense TEST gateway
)

# Only sources in the authorized lab TEST zone may be blocked
AUTHORIZED_BLOCK_NETWORKS = (
    ipaddress.ip_network("192.168.140.0/24"),
)

SCENARIO_HOSTS = {
    "dos": "90002",       # WEB-SRV
    "rdp": "90003",       # WIN-CLIENT
    "defender": "90003",  # WIN-CLIENT
}

SSH_BASE = [
    "ssh", "-n",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "BatchMode=yes",
    "-o", "IdentitiesOnly=yes",
    "-o", "ConnectTimeout=7",
    "-o", "ForwardAgent=no",
    "-o", "ClearAllForwardings=yes",
]
WEB_SSH_KEY = Path.home() / ".ssh" / "id_ed25519_lab_web"
WIN_SSH_KEY = Path.home() / ".ssh" / "id_ed25519_lab_win"
WEB_SSH_USER = "labweb"
WIN_SSH_USER = "labwin"

# Clock skew tolerance (seconds) between VMs
CLOCK_SKEW_SECONDS = 30
L2_TEMP_BLOCK_SECONDS = 180
L3_FAILSAFE_SECONDS = 1800  # 30-min dead-man fail-safe so host never locks permanently
# 0s: Undo removes the specific rule without blinding L2 against brand-new attack waves (same-event dedup still prevents loop)
UNDO_AUTO_SUPPRESS_SECONDS = 0

ZABBIX_TRAPPER_HOST = "127.0.0.1"
ZABBIX_TRAPPER_PORT = 10051
REPEAT_TRAPPER_KEYS = {
    "dos": ("WEB-SRV", "v3.dos.l2.blocks"),
    "rdp": ("WIN-CLIENT", "v3.rdp.l2.blocks"),
    "defender": ("WIN-CLIENT", "v3.def.l2.restores"),
}
L3_TRIGGER_IDS = {
    "dos": "91013",
    "rdp": "91016",
    "defender": "91019",
}
REPEAT_WINDOW_SECONDS = 300
REPEAT_ESCALATE_THRESHOLD = 2
REPEAT_DISARM_DELAY_SECONDS = 2.0


def is_whitelisted(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True  # Fail-closed: never block invalid IP
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in WHITELIST_NETWORKS)


def is_blockable_lab_ip(ip_str: str) -> bool:
    if is_whitelisted(ip_str):
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in AUTHORIZED_BLOCK_NETWORKS)
