#!/usr/bin/env bash
# Fresh installation only. Do not run against an existing system.
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")/.."
src="$PWD"
lab=/home/zbxlab/zabbix-ai-lab
mod=/usr/share/zabbix/modules/NativeAI
unit=/etc/systemd/system/zabbix-ai-native.service
fail() { printf '%s\n' "$1" >&2; exit 1; }
[[ $(id -un) == zbxlab && "$HOME" == /home/zbxlab ]] || fail "Run as zbxlab without sudo"
[[ $# == 1 && "$1" == --new ]] || fail "Use bash deploy/install.sh --new on a NEW server"
[[ -d /usr/share/zabbix/modules && -d /run/systemd/system ]] || fail "Check frontend path and systemd"
for path in "$lab" "$mod" "$unit" "$unit.d" /run/zabbix-ai-native; do
    [[ ! -e "$path" && ! -L "$path" ]] || fail "Already exists: $path"
done
[[ $(systemctl show -p LoadState --value zabbix-ai-native.service) == not-found ]] || fail "Service exists"
for exe in php python3 sudo sha256sum getent install mktemp; do command -v "$exe" >/dev/null || fail "Missing $exe"; done
getent passwd www-data >/dev/null && getent group www-data >/dev/null || fail "Missing www-data"
python3 -IB -c 'import sqlite3, sys, venv; sys.exit(sys.version_info < (3,12))' || fail "Use Python 3.12 with sqlite3 and venv"
php -r 'exit(PHP_VERSION_ID >= 80200 ? 0 : 1);' || fail "Use PHP CLI 8.2 or newer"
[[ -s "$HOME/.config/zabbix-ai/zabbix-api.token" ]] || fail "Configure the read-only API token first"
sha256sum --quiet -c SHA256SUMS
python3 -IB deploy/preflight.py
[[ -z $(find backend frontend deploy -type l -print -quit) ]] || fail "Symlinks are not allowed"
while IFS= read -r -d '' f; do php -l "$f" >/dev/null; done < <(find frontend -name '*.php' -print0)
# Until publication, keep partial files for diagnosis outside the installation path.
keep_partial() {
    local rc=$? hold
    if ((rc != 0)) && [[ -d "$lab" && ! -L "$lab" && $(stat -c '%d:%i' "$lab") == "$created" ]]; then
        hold=$(mktemp -d "$HOME/.nativeai-incomplete.XXXXXXXX") || return "$rc"
        mv -T -- "$lab" "$hold/backend" && printf 'Incomplete private installation saved at %s\n' "$hold" >&2
    fi
    return "$rc"
}
mkdir -m 700 -- "$lab"
created=$(stat -c '%d:%i' "$lab")
trap keep_partial EXIT
while read -r hash path; do
    if [[ "$path" == backend/* ]]; then
        install -D -m 0600 -- "$path" "$lab/${path#backend/}"
    fi
done < SHA256SUMS
python3 -IB -m venv --without-pip "$lab/.venv"
"$lab/.venv/bin/python" -IB tests/offline.py
"$lab/.venv/bin/python" -IB deploy/bootstrap.py --new
"$lab/.venv/bin/python" -IB deploy/check.py
sudo -v
trap - EXIT
trap 'echo "Check module and unit paths in docs/OPERATIONS.md before retrying." >&2' ERR
sudo mkdir -m 0755 -- "$mod"
sudo install -d -m 0755 -o root -g root "$mod/actions" "$mod/views" "$mod/views/partials" "$mod/assets" "$mod/assets/js" "$mod/assets/css"
while IFS= read -r -d '' f; do
    rel=${f#frontend/NativeAI/}
    sudo install -D -o root -g root -m 0644 -- "$src/$f" "$mod/$rel"
done < <(find frontend/NativeAI -type f -print0)
sudo install -o root -g root -m 0644 deploy/zabbix-ai-native.service "$unit"
sudo systemctl daemon-reload
sudo systemctl enable --now zabbix-ai-native.service
for _ in {1..30}; do
    if [[ -S /run/zabbix-ai-native/bridge.sock ]] && systemctl is-active --quiet zabbix-ai-native; then
        echo "NativeAI ready. Enable the frontend module as described in docs/INSTALL.md."
        exit 0
    fi
    sleep 1
done
fail "Bridge did not start. Inspect service status."
