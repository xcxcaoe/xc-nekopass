#!/bin/sh
# Nekopass native installer (Linux systemd & Alpine OpenRC). No containers and no remote shell evaluation.
if [ -z "${BASH_VERSION:-}" ]; then
 if ! command -v bash >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ] && command -v apk >/dev/null 2>&1; then
   printf '[nekopass] Installing bash on Alpine Linux...\n'
   apk add --no-cache bash >/dev/null || exit 1
  else
   printf '[nekopass] ERROR: bash is required; install bash (e.g. apk add --no-cache bash) and re-run\n' >&2
   exit 1
  fi
 fi
 exec bash "$0" "$@"
fi
set -Eeuo pipefail
umask 077

# Release packaging embeds the manager here; repository runs use the sibling file.
write_manager_payload() { return 1; }
# PACKAGED_MANAGER
write_updater_payload() { return 1; }
# PACKAGED_UPDATER

SERVER=''; TOKEN=''; TOKEN_FILE=''; PANEL_URL=''; INSTALL_TOKEN=''
DOWNLOAD_BASE='https://github.com/xcxcaoe/xc-nekopass/releases/download'
VERSION='v0.20.4'; ARCH='auto'; BINARY_URL=''
SERVICE='nekopass-agent'
NO_START=0; DRY_RUN=0; WORK=''; CHANGED=0; WAS_ACTIVE=0; WAS_ENABLED=0; STATE_BACKUP=''; RESET_STATE=0
INIT_SYSTEM=''
usage() {
 cat <<'HELP'
Nekopass Agent installer (Linux systemd & Alpine OpenRC, run as root)

Direct mode:
  sh install-agent.sh -s https://panel.example.com:9443 -t NODE_TOKEN \
    -d https://github.com/xcxcaoe/xc-nekopass/releases/download -v v0.20.4

Legacy / group installation credential:
  sh install-agent.sh -p https://panel.example.com -i INSTALL_TOKEN

  -s, --server URL             https://host:port for public TLS; http://host:port for test h2c
  -t, --token TOKEN            Node token, never a global management API key
      --token-file PATH       Read node token from a file
  -p, --panel-url URL          Install-token API root; unused with --server/--token
  -i, --install-token TOKEN    Node or ingress-group installation credential
  -d, --download-base URL      HTTPS release directory
  -v, --version VERSION        Release directory name; default v0.20.4
  -a, --arch ARCH              auto, amd64 or arm64
      --binary-url URL        Override architecture binary download URL
      --service-name NAME     Default nekopass-agent; isolated suffix allowed
      --no-start              Install files only; do not enable/start the service
      --dry-run               Print non-secret plan; no downloads or changes
  -h, --help                  Show this help

New hosts install normally; existing services overwrite the binary and agent.env.
Supplied --server/--token values replace old connection settings. Local accounting
state is retained when using the same credentials. No bandwidth/port/resource flags are needed:
those settings are delivered by the control panel.
Supports Debian/Ubuntu/RHEL (systemd) and Alpine Linux (OpenRC).
The release installer also installs the service menu: nekopassctl
HELP
}
die() { printf '[nekopass] ERROR: %s\n' "$*" >&2; exit 1; }
log() { printf '[nekopass] %s\n' "$*"; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "Missing value for $1"; }
while (($#)); do
 case "$1" in
  -h|--help) usage; exit 0;;
  -s|--server) need_value "$@"; SERVER=$2; shift 2;;
  -t|--token) need_value "$@"; TOKEN=$2; shift 2;;
  --token-file) need_value "$@"; TOKEN_FILE=$2; shift 2;;
  -p|--panel-url) need_value "$@"; PANEL_URL=${2%/}; shift 2;;
  -i|--install-token) need_value "$@"; INSTALL_TOKEN=$2; shift 2;;
  -d|--download-base) need_value "$@"; DOWNLOAD_BASE=${2%/}; shift 2;;
  -v|--version) need_value "$@"; VERSION=$2; shift 2;;
  -a|--arch) need_value "$@"; ARCH=$2; shift 2;;
  --binary-url) need_value "$@"; BINARY_URL=$2; shift 2;;
  --service-name) need_value "$@"; SERVICE=$2; shift 2;;
  --upgrade) shift;; # Compatibility with old copied commands; installation is automatic.
  --no-start) NO_START=1; shift;;
  --dry-run) DRY_RUN=1; shift;;
  *) die "Unknown option: $1 (use --help)";;
 esac
done
[[ "$SERVICE" =~ ^nekopass-agent(-[a-z0-9]{1,16})?$ ]] || die 'Invalid service name'
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ && "$VERSION" != *..* ]] || die 'Invalid version'
case "$(uname -m)" in x86_64|amd64) MACHINE=amd64;; aarch64|arm64) MACHINE=arm64;; *) die 'Only Linux amd64/arm64 are supported';; esac
[[ "$(uname -s)" == Linux ]] || die 'Linux is required'
[[ "$ARCH" != auto ]] || ARCH=$MACHINE
[[ "$ARCH" == "$MACHINE" ]] || die 'Selected architecture does not match this machine'
if ((DRY_RUN)); then
 log "Dry run: architecture=$ARCH service=$SERVICE version=$VERSION"
 if [[ -n "$INSTALL_TOKEN" ]]; then log 'Configuration would be redeemed from the panel; no credential consumed.'; else log 'Direct installation; secrets are not displayed.'; fi
 exit 0
fi
[[ $(id -u) -eq 0 ]] || die 'Run this script as root'

if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
 INIT_SYSTEM='systemd'
elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
 INIT_SYSTEM='openrc'
else
 die 'A running systemd or OpenRC (Alpine Linux) host is required'
fi
log "Detected init system: $INIT_SYSTEM"

svc_is_active() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl is-active --quiet "$1"
 else
  rc-service "$1" status >/dev/null 2>&1
 fi
}
svc_is_enabled() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl is-enabled --quiet "$1" 2>/dev/null
 else
  rc-update show default 2>/dev/null | awk '{print $1}' | grep -qx "$1"
 fi
}
svc_stop() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl stop "$1" >/dev/null 2>&1 || true
 else
  rc-service "$1" stop >/dev/null 2>&1 || true
 fi
}
svc_start() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl start "$1"
 else
  rc-service "$1" start
 fi
}
svc_restart() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl restart "$1"
 else
  rc-service "$1" restart
 fi
}
svc_enable() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl enable "$1" >/dev/null
 else
  rc-update add "$1" default >/dev/null 2>&1 || true
 fi
}
svc_disable() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl disable "$1" >/dev/null 2>&1 || true
 else
  rc-update del "$1" default >/dev/null 2>&1 || true
 fi
}
svc_reload() {
 if [[ "$INIT_SYSTEM" == systemd ]]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
 fi
}

NEED_DEPS=0
if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1 || ! realpath -m / >/dev/null 2>&1; then
 NEED_DEPS=1
fi
if [[ "$INIT_SYSTEM" == openrc ]] && ! command -v setcap >/dev/null 2>&1; then
 NEED_DEPS=1
fi
if ((NEED_DEPS)); then
 log 'Installing curl, CA certificates, Python 3 and core utilities'
 if command -v apt-get >/dev/null 2>&1; then export DEBIAN_FRONTEND=noninteractive; apt-get update; apt-get install -y curl ca-certificates python3 coreutils
 elif command -v dnf >/dev/null 2>&1; then dnf install -y curl ca-certificates python3 coreutils
 elif command -v yum >/dev/null 2>&1; then yum install -y curl ca-certificates python3 coreutils
 elif command -v apk >/dev/null 2>&1; then apk add --no-cache bash curl ca-certificates python3 coreutils libcap openrc
 else die 'Install curl, ca-certificates, python3 and coreutils first'; fi
fi

if [[ "$SERVICE" == nekopass-agent ]]; then
 BIN=/opt/nekopass/bin/nekopass-agent; CONFIG_DIR=/etc/nekopass
else
 BIN="/opt/$SERVICE/bin/nekopass-agent"; CONFIG_DIR="/etc/$SERVICE"
fi
ENV_FILE="$CONFIG_DIR/agent.env"; STATE_DIR="/var/lib/$SERVICE"
if [[ "$INIT_SYSTEM" == systemd ]]; then
 UNIT="/etc/systemd/system/$SERVICE.service"
 UNIT_DIR="/etc/systemd/system"
else
 UNIT="/etc/init.d/$SERVICE"
 UNIT_DIR="/etc/init.d"
fi
for target in "$(dirname "$BIN")" "$CONFIG_DIR" "$STATE_DIR" "$UNIT_DIR"; do
 [[ "$(realpath -m "$target")" == "$target" ]] || die "Refusing symlinked installation directory: $target"
done
for target in "$BIN" "$ENV_FILE" "$UNIT"; do [[ ! -L "$target" ]] || die "Refusing symlink: $target"; done
WORK=$(mktemp -d /tmp/nekopass-install.XXXXXXXX)
[[ "$WORK" == /tmp/nekopass-install.* ]] || die 'Invalid temporary directory'
MANAGER_SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/nekopassctl.sh"
UPDATER_SOURCE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/nekopass-update.py"
if ! write_updater_payload > "$WORK/nekopass-update"; then
 [[ -f "$UPDATER_SOURCE" ]] || die 'Use the GitHub release installer (updater payload missing)'
 cp "$UPDATER_SOURCE" "$WORK/nekopass-update"
fi
if ! write_manager_payload > "$WORK/nekopassctl"; then
 if [[ -f "$MANAGER_SOURCE" ]]; then
  tr -d '\r' < "$MANAGER_SOURCE" > "$WORK/nekopassctl"
 else
  rm -f "$WORK/nekopassctl"
  log 'CLI companion missing. Use the packaged installer to install nekopassctl automatically.'
 fi
fi
cleanup() {
 local status=$?
 trap - EXIT
 if ((status != 0 && CHANGED)); then
  log 'Installation failed; stopping the service'
  svc_stop "$SERVICE"
  if [[ ! -f "$WORK/backup-env" ]]; then
   # The Agent may already have registered its durable identity. Keep its
   # credentials alongside that state so a fresh command can safely retry.
   svc_disable "$SERVICE"
   log "New installation files retained at $CONFIG_DIR; retry without deleting state."
   rm -rf -- "$WORK"
   exit "$status"
  fi
  if [[ -n "$STATE_BACKUP" && -f "$STATE_BACKUP" ]]; then
   if [[ -f "$STATE_DIR/state.db" ]]; then
    mv -- "$STATE_DIR/state.db" "$STATE_DIR/state.db.failed-install-$(date +%Y%m%d%H%M%S)-$$"
   fi
   mv -- "$STATE_BACKUP" "$STATE_DIR/state.db"
  fi
  log 'Restoring previous installation files'
  for key in binary env unit; do
   case "$key" in binary) dest=$BIN;; env) dest=$ENV_FILE;; unit) dest=$UNIT;; esac
   if [[ -f "$WORK/backup-$key" ]]; then cp -p "$WORK/backup-$key" "$dest"; else rm -f -- "$dest"; fi
  done
  svc_reload
  if ((WAS_ENABLED)); then svc_enable "$SERVICE" || true; else svc_disable "$SERVICE"; fi
  if ((WAS_ACTIVE)); then svc_start "$SERVICE" >/dev/null 2>&1 || true; fi
 fi
 rm -rf -- "$WORK"
 exit "$status"
}
trap cleanup EXIT
read_env() {
 python3 - "$ENV_FILE" "$1" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1])
if p.exists():
 for line in p.read_text().splitlines():
  if line.startswith(sys.argv[2]+'='):
   value=line.split('=',1)[1].strip()
   if len(value)>1 and value[0]==value[-1] and value[0] in "\"'":value=value[1:-1]
   print(value,end='');break
PY
}
OLD_TOKEN=$(read_env NEKOPASS_NODE_TOKEN); OLD_SERVER=$(read_env NEKOPASS_SERVER)
if [[ -n "$TOKEN_FILE" ]]; then [[ -f "$TOKEN_FILE" ]] || die 'Token file missing'; TOKEN=$(cat "$TOKEN_FILE"); fi
[[ -n "$TOKEN" ]] || TOKEN=$OLD_TOKEN
[[ -n "$SERVER" ]] || SERVER=$OLD_SERVER
check_url() { python3 - "$1" <<'PY'
import sys,urllib.parse
u=urllib.parse.urlsplit(sys.argv[1])
if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or any(c in sys.argv[1] for c in '\r\n\0'):sys.exit('HTTPS URL required')
PY
}
fetch() { check_url "$1"; curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --retry 3 "$1" -o "$2"; }
if [[ -n "$PANEL_URL" ]]; then check_url "${PANEL_URL/#http:\/\//https:\/\/}"; fi
if [[ -n "$INSTALL_TOKEN" ]]; then
 [[ -n "$PANEL_URL" ]] || die '--panel-url is required with --install-token'
 check_url "${PANEL_URL/#http:\/\//https:\/\/}"; [[ "$INSTALL_TOKEN" =~ ^[a-fA-F0-9]{64}$ ]] || die 'Invalid install token'
 if [[ -n "$TOKEN" ]]; then [[ "$TOKEN" =~ ^[A-Za-z0-9_-]{8,128}$ ]] || die 'Invalid existing node token'; fi
 printf 'header = "Authorization: Bearer %s"\n' "$INSTALL_TOKEN" > "$WORK/auth.conf"
 printf '%s' "$TOKEN" > "$WORK/token"
 python3 - "$WORK/token" "$WORK/request.json" <<'PY'
import json,pathlib,sys
pathlib.Path(sys.argv[2]).write_text(json.dumps({'current_token':pathlib.Path(sys.argv[1]).read_text()}))
PY
 log 'Redeeming node-specific installation credential'
 code=$(curl --silent --show-error --proto '=http,https' --tlsv1.2 --connect-timeout 15 --max-time 30 --config "$WORK/auth.conf" -H 'Content-Type: application/json' --data-binary "@$WORK/request.json" "$PANEL_URL/api/v1/node-install/redeem" -o "$WORK/bootstrap.json" -w '%{http_code}')
 if [[ "$code" != 200 ]]; then python3 - "$WORK/bootstrap.json" <<'PY'
import json,sys
try:print('[nekopass] '+str(json.load(open(sys.argv[1])).get('error','Installation credential rejected')),file=sys.stderr)
except Exception:print('[nekopass] Panel rejected installation',file=sys.stderr)
PY
  exit 1
 fi
 python3 - "$WORK/bootstrap.json" "$WORK" "$ARCH" <<'PY'
import json,pathlib,sys
v=json.load(open(sys.argv[1]));root=pathlib.Path(sys.argv[2]);arch=sys.argv[3]
for key in ['server','token','version','download_base']:
 value=v.get(key,'')
 if not isinstance(value,str) or any(c in value for c in '\r\n\0'):raise ValueError('Invalid bootstrap field')
 (root/key).write_text(value)

PY
 SERVER=$(cat "$WORK/server"); TOKEN=$(cat "$WORK/token"); VERSION=$(cat "$WORK/version"); DOWNLOAD_BASE=$(cat "$WORK/download_base")

fi
[[ "$TOKEN" =~ ^[A-Za-z0-9_-]{8,128}$ ]] || die 'A valid node token is required'
python3 - "$SERVER" <<'PY'
import re,sys,urllib.parse
raw=sys.argv[1]
if any(c in raw for c in '\r\n\0'):sys.exit('Invalid server endpoint')
v=urllib.parse.urlsplit(raw if '://' in raw else '//'+raw)
try:port=v.port
except ValueError:sys.exit('Invalid server port')
if v.scheme not in ('','http','https') or not v.hostname or not port or not 1<=port<=65535 or v.path not in ('','/') or v.query or v.fragment or v.username or v.password:sys.exit('Use https://host:port or http://host:port')
PY
[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ && "$VERSION" != *..* ]] || die 'Invalid release version'
if [[ -z "$BINARY_URL" ]]; then
 [[ -n "$DOWNLOAD_BASE" ]] || die 'Configure --download-base or the panel download settings'
 check_url "$DOWNLOAD_BASE"
 [[ "$DOWNLOAD_BASE" != *YOUR-OSS.example.com* ]] || die 'Configure a real download URL via --download-base or panel settings'
fi
# A different key/controller must not use cached policies or accounting from
# the previous connection. Archive its state and let the controller restore it.
if [[ -f "$STATE_DIR/state.db" ]]; then
 if [[ -z "$OLD_TOKEN" || "$TOKEN" != "$OLD_TOKEN" ]]; then RESET_STATE=1
 elif [[ "$SERVER" != "$OLD_SERVER" ]]; then
  if ! python3 - "$OLD_SERVER" "$SERVER" <<'PY_COMPARE_ENDPOINTS'
import sys,urllib.parse
def authority(raw):
 u=urllib.parse.urlsplit(raw if '://' in raw else '//'+raw)
 return (u.hostname,u.port)
sys.exit(0 if authority(sys.argv[1])==authority(sys.argv[2]) else 1)
PY_COMPARE_ENDPOINTS
  then RESET_STATE=1; fi
 fi
fi
FILE="nekopass-agent-linux-$ARCH"
if [[ -z "$BINARY_URL" ]]; then
 if [[ "$VERSION" == latest && "$DOWNLOAD_BASE" == https://github.com/xcxcaoe/xc-nekopass/releases/download ]]; then
  BINARY_URL="https://github.com/xcxcaoe/xc-nekopass/releases/latest/download/$FILE"
 else BINARY_URL="$DOWNLOAD_BASE/$VERSION/$FILE"; fi
fi

log "Downloading Agent $VERSION for linux/$ARCH"
fetch "$BINARY_URL" "$WORK/agent"; chmod 700 "$WORK/agent"
"$WORK/agent" -version > "$WORK/version-check" || die 'Downloaded binary cannot run on this machine'
grep -q '^nekopass-agent ' "$WORK/version-check" || die 'Unexpected agent binary'
REPORTED_VERSION=$(awk '{print $2}' "$WORK/version-check")
[[ "$REPORTED_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die 'Unexpected release version'
[[ "$VERSION" == latest || "$VERSION" == "$REPORTED_VERSION" ]] || die 'Downloaded binary version mismatch'
VERSION=$REPORTED_VERSION
if ! id -u "$SERVICE" >/dev/null 2>&1; then
 if command -v useradd >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin "$SERVICE"
 elif command -v adduser >/dev/null 2>&1; then
  addgroup -S "$SERVICE" 2>/dev/null || true
  adduser -S -D -H -s /sbin/nologin -G "$SERVICE" "$SERVICE"
 else
  die "Cannot create service account $SERVICE"
 fi
fi
install -d -m 755 "$(dirname "$BIN")" "$CONFIG_DIR"
for key in binary env unit; do
 case "$key" in binary) src=$BIN;; env) src=$ENV_FILE;; unit) src=$UNIT;; esac
 [[ ! -f "$src" ]] || cp -p "$src" "$WORK/backup-$key"
done
if svc_is_active "$SERVICE"; then WAS_ACTIVE=1; fi
if svc_is_enabled "$SERVICE"; then WAS_ENABLED=1; fi
CHANGED=1
svc_stop "$SERVICE"
if ((RESET_STATE)); then
 STATE_BACKUP="$STATE_DIR/state.db.before-reconfigure-$(date +%Y%m%d%H%M%S)-$$"
 mv -- "$STATE_DIR/state.db" "$STATE_BACKUP"
 log 'Connection settings changed; previous accounting state archived for recovery.'
fi
install -m 755 "$WORK/agent" "$BIN"
printf 'NEKOPASS_SERVER=%s\nNEKOPASS_NODE_TOKEN=%s\n' "$SERVER" "$TOKEN" > "$WORK/agent.env"
install -m 600 "$WORK/agent.env" "$ENV_FILE"
install -m 755 "$WORK/nekopass-update" "$(dirname "$BIN")/nekopass-update"

if [[ "$INIT_SYSTEM" == systemd ]]; then
 cat > "$WORK/agent.service" <<UNIT
[Unit]
Description=Nekopass TCP forwarding agent
After=network-online.target
Wants=network-online.target
ConditionPathExists=$ENV_FILE

[Service]
Type=simple
User=$SERVICE
Group=$SERVICE
EnvironmentFile=$ENV_FILE
ExecStart=$BIN -state $STATE_DIR/state.db
Restart=on-failure
RestartSec=3
TimeoutStopSec=30
StateDirectory=$SERVICE
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=true
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
 install -m 644 "$WORK/agent.service" "$UNIT"
 cat > "$WORK/update.service" <<UNIT
[Unit]
Description=Nekopass Agent release updater
[Service]
Type=oneshot
ExecStart=$(dirname "$BIN")/nekopass-update --service $SERVICE --request
TimeoutStartSec=600
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=$(dirname "$(dirname "$BIN")") $STATE_DIR /run/lock
UNIT
 cat > "$WORK/update.path" <<UNIT
[Unit]
Description=Watch Nekopass Agent update requests
[Path]
PathExists=$STATE_DIR/update-request.json
Unit=$SERVICE-update.service
[Install]
WantedBy=multi-user.target
UNIT
 install -m 644 "$WORK/update.service" "/etc/systemd/system/$SERVICE-update.service"
 install -m 644 "$WORK/update.path" "/etc/systemd/system/$SERVICE-update.path"
 systemctl daemon-reload
 systemctl enable --now "$SERVICE-update.path" >/dev/null
else
 install -d -m 700 "$STATE_DIR"
 install -d -m 755 /run/lock /var/log
 RUN_USER="$SERVICE"
 RUN_GROUP="$SERVICE"
 if command -v setcap >/dev/null 2>&1 && setcap 'cap_net_bind_service,cap_net_raw,cap_net_admin=+ep' "$BIN" >/dev/null 2>&1; then
  chown -R "$SERVICE:$SERVICE" "$STATE_DIR"
  chown "root:$SERVICE" "$ENV_FILE"
  chmod 640 "$ENV_FILE"
 else
  RUN_USER='root'
  RUN_GROUP='root'
  chown -R "$SERVICE:$SERVICE" "$STATE_DIR" 2>/dev/null || true
  log 'setcap unavailable in this environment; OpenRC service will run as root to allow low-port binding.'
 fi
 # Respect container/host hard NOFILE ceiling (e.g. unprivileged LXC) to avoid RC_ULIMIT errors.
 OPENRC_NOFILE=1048576
 HARD_NOFILE="$(ulimit -Hn 2>/dev/null || echo 65536)"
 case "$HARD_NOFILE" in
  unlimited) OPENRC_NOFILE=1048576 ;;
  ''|*[!0-9]*) OPENRC_NOFILE=65536 ;;
  *) if ((HARD_NOFILE < OPENRC_NOFILE)); then OPENRC_NOFILE=$HARD_NOFILE; fi ;;
 esac
 # Pre-create log file owned by the runtime user so supervise-daemon can open stdout/stderr after dropping privileges.
 touch "/var/log/${SERVICE}.log"
 chown "${RUN_USER}:${RUN_GROUP}" "/var/log/${SERVICE}.log" 2>/dev/null || true
 chmod 640 "/var/log/${SERVICE}.log"
 # Wrapper script loads agent.env reliably inside the supervised child without exposing secrets in process args.
 RUNNER_BIN="$(dirname "$BIN")/${SERVICE}-run"
 cat > "$WORK/agent-run.sh" <<WRAPPER
#!/bin/sh
set -eu
set -a
. "$ENV_FILE"
set +a
exec "$BIN" -state "$STATE_DIR/state.db"
WRAPPER
 install -m 755 "$WORK/agent-run.sh" "$RUNNER_BIN"
 cat > "$WORK/agent.openrc" <<OPENRC
#!/sbin/openrc-run
name="$SERVICE"
description="Nekopass forwarding agent"
supervisor="supervise-daemon"
command="$RUNNER_BIN"
command_user="${RUN_USER}:${RUN_GROUP}"
respawn_delay=3
respawn_max=0
rc_ulimit="-n ${OPENRC_NOFILE}"
output_log="/var/log/${SERVICE}.log"
error_log="/var/log/${SERVICE}.log"

depend() {
 need net
 after firewall
}

start_pre() {
 if [ ! -f "$ENV_FILE" ]; then
  eerror "Missing configuration file: $ENV_FILE"
  return 1
 fi
 mkdir -p "$STATE_DIR"
 chown "${RUN_USER}:${RUN_GROUP}" "$STATE_DIR" 2>/dev/null || true
 chmod 700 "$STATE_DIR"
 touch "/var/log/${SERVICE}.log"
 chown "${RUN_USER}:${RUN_GROUP}" "/var/log/${SERVICE}.log" 2>/dev/null || true
 chmod 640 "/var/log/${SERVICE}.log"
}
OPENRC
 install -m 755 "$WORK/agent.openrc" "$UNIT"

 # Lightweight OpenRC updater watcher so panel one-click updates also work on Alpine.
 cat > "$WORK/update-watcher.sh" <<WATCHER
#!/bin/sh
while true; do
 if [ -f "$STATE_DIR/update-request.json" ]; then
  "$(dirname "$BIN")/nekopass-update" --service "$SERVICE" --request || true
 fi
 sleep 3
done
WATCHER
 install -m 755 "$WORK/update-watcher.sh" "$(dirname "$BIN")/nekopass-update-watcher"
 cat > "$WORK/update.openrc" <<OPENRC_UPD
#!/sbin/openrc-run
name="${SERVICE}-update"
description="Nekopass Agent release updater watcher"
supervisor="supervise-daemon"
command="$(dirname "$BIN")/nekopass-update-watcher"
respawn_delay=5
respawn_max=0

depend() {
 need net
}
OPENRC_UPD
 install -m 755 "$WORK/update.openrc" "/etc/init.d/${SERVICE}-update"
 rc-update add "${SERVICE}-update" default >/dev/null 2>&1 || true
 rc-service "${SERVICE}-update" restart >/dev/null 2>&1 || true
fi

if ((!NO_START)); then
 svc_enable "$SERVICE"
 svc_restart "$SERVICE"
 sleep 2
 svc_is_active "$SERVICE" || die 'Agent failed to start; previous installation will be restored'
fi
if [[ -f "$WORK/nekopassctl" ]]; then
 bash -n "$WORK/nekopassctl"
 install -d -m 755 /usr/local/bin
 install -m 755 "$WORK/nekopassctl" /usr/local/bin/nekopassctl
 log 'Service menu installed. Run: nekopassctl'
fi
CHANGED=0
log "Installed $VERSION ($INIT_SYSTEM). Configuration: $ENV_FILE"
if [[ "$INIT_SYSTEM" == systemd ]]; then
 log "State preserved at $STATE_DIR. Check: journalctl -u $SERVICE -n 50 --no-pager"
 if ((NO_START)); then log "Files installed only. Start with: systemctl enable --now $SERVICE";else log 'Service running. Confirm the node is online and synchronized in the panel.';fi
else
 log "State preserved at $STATE_DIR. Check: tail -n 50 /var/log/${SERVICE}.log"
 if ((NO_START)); then log "Files installed only. Start with: rc-update add $SERVICE default && rc-service $SERVICE start";else log 'Service running on OpenRC. Confirm the node is online and synchronized in the panel.';fi
fi
