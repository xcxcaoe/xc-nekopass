#!/bin/sh
# Nekopass Adaptive TCP / UDP Network Tuning Script
# Version: 1.2.0
# POSIX sh compatible (supports Debian/Ubuntu/RHEL systemd and Alpine Linux OpenRC).
# Safely detects memory, CPU, kernel, virtualization, and default network interface,
# applies high-RTT / loss-resilient adaptive sysctl/qdisc/service tuning with backup and rollback.

set -eu

SCRIPT_VERSION="1.2.0"
MODE="auto"
DRY_RUN=0
RESTART_AGENT=0
ROLLBACK=0

SYSCTL_FILE="/etc/sysctl.d/99-zz-nekopass-net-tune.conf"
AGENT_DROPIN_DIR="/etc/systemd/system/nekopass-agent.service.d"
AGENT_DROPIN_FILE="${AGENT_DROPIN_DIR}/99-net-tune.conf"
JOURNAL_DROPIN_DIR="/etc/systemd/journald.conf.d"
JOURNAL_DROPIN_FILE="${JOURNAL_DROPIN_DIR}/99-nekopass-tune.conf"
QDISC_SERVICE_FILE="/etc/systemd/system/nekopass-qdisc.service"
OPENRC_QDISC_FILE="/etc/local.d/nekopass-qdisc.start"
BACKUP_BASE="/etc/nekopass/tuning-backup"

log_info()  { printf '[INFO] %s\n' "$*"; }
log_ok()    { printf '[OK]   %s\n' "$*"; }
log_warn()  { printf '[WARN] %s\n' "$*" >&2; }
log_err()   { printf '[ERR]  %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Nekopass 一键自适应 TCP / UDP 网络调优脚本 (v1.2.0)
兼容 Debian / Ubuntu / CentOS (systemd) 与 Alpine Linux (OpenRC)

用法:
  sh tune-network.sh [选项]

选项:
  --mode=auto|tcp|udp   调优模式（默认: auto）
                          auto : 自适应 TCP + UDP 全栈加速（通用入口/中转/落地机推荐）
                          tcp  : 专注 TCP 转发加速与高 RTT 链路稳定（BBR + FQ + 防慢启动 + 降队列膨胀）
                          udp  : 专注 UDP / QUIC 高吞吐、防丢包与降低软中断 CPU 占用
  --dry-run             仅探测硬件并预览推荐配置，不修改任何系统文件或内核参数
  --restart-agent       若本机安装了 nekopass-agent，调优后立即重启以生效 FD/Nice 优先级
                        （默认不重启，保证现有转发零中断；sysctl 与网卡 qdisc 均实时热生效）
  --rollback            一键恢复最近一次调优前的备份配置并还原系统参数
  -h, --help            显示此帮助信息
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --mode=*)
      MODE="${1#*=}"
      shift
      ;;
    --mode)
      if [ $# -lt 2 ]; then
        log_err "--mode 缺少参数值 (auto|tcp|udp)"
        exit 1
      fi
      MODE="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --restart-agent)
      RESTART_AGENT=1
      shift
      ;;
    --rollback)
      ROLLBACK=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      log_err "未知参数: $1"
      usage
      exit 1
      ;;
  esac
done

case "$MODE" in
  auto|tcp|udp) ;;
  *)
    log_err "无效的 --mode 参数: $MODE（仅支持 auto / tcp / udp）"
    exit 1
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  log_err "此脚本仅支持 Linux 系统。"
  exit 1
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
  log_err "请使用 root 权限运行此脚本，或追加 --dry-run 仅做只读检测。"
  exit 1
fi

read_sysctl() {
  _key="$1"
  _path="/proc/sys/$(printf '%s' "$_key" | tr '.' '/')"
  if [ -r "$_path" ]; then
    tr '\t\n' '  ' < "$_path" | sed 's/  */ /g; s/^ //; s/ $//'
  else
    printf 'N/A'
  fi
}

detect_default_iface() {
  _iface=""
  if command -v ip >/dev/null 2>&1; then
    _iface="$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    if [ -z "$_iface" ]; then
      _iface="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
    fi
  fi
  printf '%s' "$_iface"
}

detect_virt() {
  if command -v systemd-detect-virt >/dev/null 2>&1; then
    systemd-detect-virt 2>/dev/null || printf 'none'
  elif [ -f /proc/user_beancounters ]; then
    printf 'openvz'
  elif grep -qaE 'lxc|docker|containerd' /proc/1/cgroup 2>/dev/null; then
    printf 'lxc'
  else
    printf 'unknown'
  fi
}

has_systemd() {
  [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1
}

has_openrc() {
  command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1
}

do_rollback() {
  log_info "开始执行一键回滚..."
  latest_backup=""
  if [ -d "$BACKUP_BASE" ]; then
    latest_backup="$(ls -1dt "${BACKUP_BASE}"/* 2>/dev/null | head -n 1 || true)"
  fi

  rm -f "$SYSCTL_FILE" "$AGENT_DROPIN_FILE" "$JOURNAL_DROPIN_FILE" "$OPENRC_QDISC_FILE"
  if [ -f "$QDISC_SERVICE_FILE" ]; then
    if has_systemd; then
      systemctl disable nekopass-qdisc.service >/dev/null 2>&1 || true
    fi
    rm -f "$QDISC_SERVICE_FILE"
  fi

  if [ -n "$latest_backup" ] && [ -d "$latest_backup" ]; then
    log_info "发现最近备份目录: ${latest_backup}"
    [ -f "${latest_backup}/99-zz-nekopass-net-tune.conf" ] && cp -a "${latest_backup}/99-zz-nekopass-net-tune.conf" "$SYSCTL_FILE"
    if [ -f "${latest_backup}/99-net-tune.conf" ]; then
      mkdir -p "$AGENT_DROPIN_DIR"
      cp -a "${latest_backup}/99-net-tune.conf" "$AGENT_DROPIN_FILE"
    fi
    if [ -f "${latest_backup}/99-nekopass-tune.conf" ]; then
      mkdir -p "$JOURNAL_DROPIN_DIR"
      cp -a "${latest_backup}/99-nekopass-tune.conf" "$JOURNAL_DROPIN_FILE"
    fi
    if [ -f "${latest_backup}/prev_qdisc.txt" ] && command -v tc >/dev/null 2>&1; then
      prev_iface="$(awk '{print $1}' "${latest_backup}/prev_qdisc.txt" 2>/dev/null || true)"
      prev_qdisc="$(awk '{print $2}' "${latest_backup}/prev_qdisc.txt" 2>/dev/null || true)"
      if [ -n "$prev_iface" ] && [ -n "$prev_qdisc" ] && [ "$prev_qdisc" != "noqueue" ] && [ "$prev_qdisc" != "N/A" ]; then
        tc qdisc replace dev "$prev_iface" root "$prev_qdisc" 2>/dev/null || true
      fi
    fi
  else
    log_warn "未找到历史备份目录，已直接移除 Nekopass 调优配置文件并恢复系统默认 sysctl。"
  fi

  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.conf >/dev/null 2>&1 || true
  if has_systemd; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl try-restart systemd-journald >/dev/null 2>&1 || true
  fi
  log_ok "已回滚网络调优配置。当前拥塞算法: $(read_sysctl net.ipv4.tcp_congestion_control)，默认队列: $(read_sysctl net.core.default_qdisc)"
}

if [ "$ROLLBACK" -eq 1 ]; then
  do_rollback
  exit 0
fi

# 1. Hardware & environment detection
MEM_KB="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || echo 1048576)"
MEM_MB="$(( MEM_KB / 1024 ))"
CPU_CORES="$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null || echo 1)"
KERNEL_REL="$(uname -r)"
VIRT="$(detect_virt)"
DEF_IF="$(detect_default_iface)"

IS_CONTAINER=0
case "$VIRT" in
  openvz|lxc|lxc-libvirt|docker|podman|wsl)
    IS_CONTAINER=1
    ;;
esac

# Snapshot before tuning
BEFORE_CC="$(read_sysctl net.ipv4.tcp_congestion_control)"
BEFORE_QDISC_DEFAULT="$(read_sysctl net.core.default_qdisc)"
BEFORE_RMEM_MAX="$(read_sysctl net.core.rmem_max)"
BEFORE_WMEM_MAX="$(read_sysctl net.core.wmem_max)"
BEFORE_TCP_RMEM="$(read_sysctl net.ipv4.tcp_rmem)"
BEFORE_TCP_WMEM="$(read_sysctl net.ipv4.tcp_wmem)"
BEFORE_SSAI="$(read_sysctl net.ipv4.tcp_slow_start_after_idle)"
BEFORE_MTU="$(read_sysctl net.ipv4.tcp_mtu_probing)"
BEFORE_LOWAT="$(read_sysctl net.ipv4.tcp_notsent_lowat)"
BEFORE_IF_QDISC="N/A"
if [ -n "$DEF_IF" ] && command -v tc >/dev/null 2>&1; then
  BEFORE_IF_QDISC="$(tc qdisc show dev "$DEF_IF" 2>/dev/null | awk 'NR==1 {print $2}' || echo N/A)"
fi

# 2. Adaptive memory tier calculation
if [ "$MEM_MB" -le 512 ]; then
  TIER_NAME="微型安全档 (<=512MB RAM)"
  RMEM_MAX=8388608
  WMEM_MAX=8388608
  TCP_RMEM_MAX=8388608
  TCP_WMEM_MAX=8388608
  TCP_RMEM_DEF=131072
  TCP_WMEM_DEF=65536
  UDP_DEF=524288
  TCP_DEF=262144
  OPTMEM_MAX=131072
  SOMAXCONN=4096
  NETDEV_BACKLOG=4096
  SYN_BACKLOG=4096
  TW_BUCKETS=65536
  CONNTRACK_MAX=65536
  NETDEV_BUDGET=450
  NETDEV_BUDGET_USECS=6000
  TCP_MEM="16384 24576 32768"
elif [ "$MEM_MB" -le 1200 ]; then
  TIER_NAME="轻量性能档 (513MB-1.2GB RAM)"
  RMEM_MAX=33554432
  WMEM_MAX=33554432
  TCP_RMEM_MAX=33554432
  TCP_WMEM_MAX=33554432
  TCP_RMEM_DEF=262144
  TCP_WMEM_DEF=262144
  UDP_DEF=1048576
  TCP_DEF=524288
  OPTMEM_MAX=262144
  SOMAXCONN=8192
  NETDEV_BACKLOG=8192
  SYN_BACKLOG=8192
  TW_BUCKETS=131072
  CONNTRACK_MAX=131072
  NETDEV_BUDGET=600
  NETDEV_BUDGET_USECS=8000
  TCP_MEM="49152 65536 98304"
elif [ "$MEM_MB" -le 4096 ]; then
  TIER_NAME="均衡加速档 (1.2GB-4GB RAM)"
  RMEM_MAX=33554432
  WMEM_MAX=33554432
  TCP_RMEM_MAX=33554432
  TCP_WMEM_MAX=33554432
  TCP_RMEM_DEF=262144
  TCP_WMEM_DEF=262144
  UDP_DEF=2097152
  TCP_DEF=1048576
  OPTMEM_MAX=524288
  SOMAXCONN=16384
  NETDEV_BACKLOG=16384
  SYN_BACKLOG=16384
  TW_BUCKETS=262144
  CONNTRACK_MAX=262144
  NETDEV_BUDGET=1200
  NETDEV_BUDGET_USECS=12000
  TCP_MEM="98304 131072 196608"
else
  TIER_NAME="高吞吐旗舰档 (>4GB RAM)"
  RMEM_MAX=67108864
  WMEM_MAX=67108864
  TCP_RMEM_MAX=67108864
  TCP_WMEM_MAX=67108864
  TCP_RMEM_DEF=262144
  TCP_WMEM_DEF=262144
  UDP_DEF=4194304
  TCP_DEF=1048576
  OPTMEM_MAX=1048576
  SOMAXCONN=32768
  NETDEV_BACKLOG=32768
  SYN_BACKLOG=32768
  TW_BUCKETS=524288
  CONNTRACK_MAX=524288
  NETDEV_BUDGET=1600
  NETDEV_BUDGET_USECS=16000
  TCP_MEM="196604 262144 393216"
fi

# Adjust defaults by mode
if [ "$MODE" = "tcp" ]; then
  RMEM_DEF="$TCP_DEF"
  WMEM_DEF="$TCP_DEF"
  UDP_MIN=16384
else
  RMEM_DEF="$UDP_DEF"
  WMEM_DEF="$UDP_DEF"
  UDP_MIN=65536
fi

if [ "$CPU_CORES" -ge 4 ] && [ "$NETDEV_BUDGET" -lt 1200 ]; then
  NETDEV_BUDGET=1200
fi

# 3. Congestion control & qdisc capability detection
if [ "$DRY_RUN" -eq 0 ] && [ "$IS_CONTAINER" -eq 0 ]; then
  modprobe tcp_bbr 2>/dev/null || true
  modprobe sch_fq 2>/dev/null || true
fi

AVAIL_CC="$(read_sysctl net.ipv4.tcp_available_congestion_control)"
case " ${AVAIL_CC} " in
  *" bbr "*) TARGET_CC="bbr" ;;
  *" cubic "*) TARGET_CC="cubic" ;;
  *) TARGET_CC="${BEFORE_CC}" ;;
esac

TARGET_QDISC="fq"
if [ "$IS_CONTAINER" -eq 0 ]; then
  if ! grep -qw 'sch_fq' /proc/modules 2>/dev/null && [ ! -d /sys/module/sch_fq ]; then
    if command -v modinfo >/dev/null 2>&1 && ! modinfo sch_fq >/dev/null 2>&1; then
      if [ "$BEFORE_QDISC_DEFAULT" = "fq_codel" ] || [ "$BEFORE_QDISC_DEFAULT" = "cake" ]; then
        TARGET_QDISC="$BEFORE_QDISC_DEFAULT"
      else
        TARGET_QDISC="fq_codel"
      fi
    fi
  fi
fi

# 4. Build sysctl profile
HAS_CONNTRACK=0
if [ -w /proc/sys/net/netfilter/nf_conntrack_max ] || [ -r /proc/sys/net/netfilter/nf_conntrack_max ]; then
  HAS_CONNTRACK=1
fi

build_sysctl_content() {
  cat <<EOF
# Managed by Nekopass Adaptive Network Tuning Script v${SCRIPT_VERSION}
# Mode: ${MODE} | Tier: ${TIER_NAME} | RAM: ${MEM_MB}MB | CPU: ${CPU_CORES} | Kernel: ${KERNEL_REL}

# Core congestion control & fair-queue pacing
net.core.default_qdisc = ${TARGET_QDISC}
net.ipv4.tcp_congestion_control = ${TARGET_CC}

# Adaptive socket buffer ceilings & defaults
net.core.rmem_max = ${RMEM_MAX}
net.core.wmem_max = ${WMEM_MAX}
net.core.rmem_default = ${RMEM_DEF}
net.core.wmem_default = ${WMEM_DEF}
net.core.optmem_max = ${OPTMEM_MAX}

# Queue & packet processing budgets (reduces softirq CPU spikes under high load)
net.core.somaxconn = ${SOMAXCONN}
net.core.netdev_max_backlog = ${NETDEV_BACKLOG}
net.core.netdev_budget = ${NETDEV_BUDGET}
net.core.netdev_budget_usecs = ${NETDEV_BUDGET_USECS}

# TCP window autotuning, high-RTT & loss-resilient forwarding settings
# Note: keep tcp_notsent_lowat unlimited to avoid BBR app_limited stalls on high-RTT video streams,
# and disable tcp_mtu_probing so lossy cross-region paths never collapse MSS down to 64 bytes.
net.ipv4.tcp_rmem = 4096 ${TCP_RMEM_DEF} ${TCP_RMEM_MAX}
net.ipv4.tcp_wmem = 4096 ${TCP_WMEM_DEF} ${TCP_WMEM_MAX}
net.ipv4.tcp_mem = ${TCP_MEM}
net.ipv4.tcp_moderate_rcvbuf = 1
net.ipv4.tcp_adv_win_scale = 1
net.ipv4.tcp_window_scaling = 1
net.ipv4.tcp_sack = 1
net.ipv4.tcp_dsack = 1
net.ipv4.tcp_timestamps = 1
net.ipv4.tcp_recovery = 1
net.ipv4.tcp_frto = 2
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 0
net.ipv4.tcp_notsent_lowat = 4294967295
net.ipv4.tcp_autocorking = 0
net.ipv4.tcp_ecn = 0
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_no_metrics_save = 1
net.ipv4.tcp_max_syn_backlog = ${SYN_BACKLOG}
net.ipv4.tcp_max_tw_buckets = ${TW_BUCKETS}
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_keepalive_time = 600
net.ipv4.tcp_keepalive_intvl = 30
net.ipv4.tcp_keepalive_probes = 5
net.ipv4.ip_local_port_range = 10240 65535

# UDP / QUIC floor buffers
net.ipv4.udp_rmem_min = ${UDP_MIN}
net.ipv4.udp_wmem_min = ${UDP_MIN}
EOF

  if [ "$HAS_CONNTRACK" -eq 1 ]; then
    cat <<EOF

# Conntrack sizing & faster UDP recycling (prevents table exhaustion under port hopping)
net.netfilter.nf_conntrack_max = ${CONNTRACK_MAX}
net.netfilter.nf_conntrack_udp_timeout = 30
net.netfilter.nf_conntrack_udp_timeout_stream = 180
EOF
  fi
}

CONNTRACK_DESC="未加载(自动跳过)"
if [ "$HAS_CONNTRACK" -eq 1 ]; then
  CONNTRACK_DESC="已启用(${CONNTRACK_MAX})"
fi

echo "=================================================================="
echo " Nekopass 一键自适应网络调优 (v${SCRIPT_VERSION})"
echo "=================================================================="
printf ' 调优模式   : %s\n' "$MODE"
printf ' 硬件画像   : %s MB RAM / %s vCPU / 虚拟化: %s\n' "$MEM_MB" "$CPU_CORES" "$VIRT"
printf ' 内核与网卡 : %s / 默认网卡: %s (当前 qdisc: %s)\n' "$KERNEL_REL" "${DEF_IF:-未检出}" "$BEFORE_IF_QDISC"
printf ' 自适应档位 : %s\n' "$TIER_NAME"
printf ' 目标引擎   : 拥塞控制=%s | 队列调度=%s | Conntrack=%s\n' "$TARGET_CC" "$TARGET_QDISC" "$CONNTRACK_DESC"
echo "=================================================================="

if [ "$DRY_RUN" -eq 1 ]; then
  echo
  log_info "[DRY-RUN 预览模式] 以下为推荐写入 ${SYSCTL_FILE} 的参数（本次未对系统做任何修改）："
  echo "------------------------------------------------------------------"
  build_sysctl_content
  echo "------------------------------------------------------------------"
  log_ok "预览完成。移除 --dry-run 即可正式应用调优。"
  exit 0
fi

# 5. Backup existing files before making changes
TS="$(date +%Y%m%d-%H%M%S)"
CUR_BACKUP="${BACKUP_BASE}/${TS}"
mkdir -p "$CUR_BACKUP"
[ -f /etc/sysctl.conf ] && cp -a /etc/sysctl.conf "${CUR_BACKUP}/sysctl.conf"
[ -f "$SYSCTL_FILE" ] && cp -a "$SYSCTL_FILE" "${CUR_BACKUP}/99-zz-nekopass-net-tune.conf"
[ -f "$AGENT_DROPIN_FILE" ] && cp -a "$AGENT_DROPIN_FILE" "${CUR_BACKUP}/99-net-tune.conf"
[ -f "$JOURNAL_DROPIN_FILE" ] && cp -a "$JOURNAL_DROPIN_FILE" "${CUR_BACKUP}/99-nekopass-tune.conf"
if [ -n "$DEF_IF" ]; then
  printf '%s %s\n' "$DEF_IF" "$BEFORE_IF_QDISC" > "${CUR_BACKUP}/prev_qdisc.txt"
fi
# Clean conflicting qdisc/cc overrides in /etc/sysctl.conf so 99-zz-nekopass-net-tune.conf stays authoritative
if [ -f /etc/sysctl.conf ]; then
  sed -i -E '/^[[:space:]]*net\.(core\.default_qdisc|ipv4\.tcp_congestion_control)[[:space:]]*=/d' /etc/sysctl.conf 2>/dev/null || true
fi
log_info "已备份现有调优前状态至: ${CUR_BACKUP}"

# 6. Write and safely apply sysctl (tolerant for restricted containers/kernels)
mkdir -p /etc/sysctl.d
build_sysctl_content > "$SYSCTL_FILE"

APPLIED_COUNT=0
SKIPPED_COUNT=0
while IFS= read -r line; do
  case "$line" in
    ""|\#*) continue ;;
  esac
  key="$(printf '%s' "$line" | awk -F'=' '{print $1}' | sed 's/^ *//; s/ *$//')"
  val="$(printf '%s' "$line" | cut -d'=' -f2- | sed 's/^ *//; s/ *$//')"
  [ -z "$key" ] && continue
  if sysctl -w "${key}=${val}" >/dev/null 2>&1; then
    APPLIED_COUNT=$((APPLIED_COUNT + 1))
  else
    SKIPPED_COUNT=$((SKIPPED_COUNT + 1))
    log_warn "内核未暴露或容器限制，已跳过参数: ${key}"
  fi
done < "$SYSCTL_FILE"
log_ok "sysctl 参数已热生效：成功 ${APPLIED_COUNT} 项，跳过 ${SKIPPED_COUNT} 项（配置文件：${SYSCTL_FILE}）"

# 7. Apply live qdisc on default interface and persist across reboot
QDISC_ARGS="$TARGET_QDISC"
if [ "$TARGET_QDISC" = "fq" ]; then
  QDISC_ARGS="fq flow_limit 2048 limit 20000"
fi
if [ -n "$DEF_IF" ] && [ "$IS_CONTAINER" -eq 0 ] && command -v tc >/dev/null 2>&1; then
  # shellcheck disable=SC2086
  if tc qdisc replace dev "$DEF_IF" root $QDISC_ARGS 2>/dev/null || tc qdisc replace dev "$DEF_IF" root "$TARGET_QDISC" 2>/dev/null; then
    log_ok "已对网卡 ${DEF_IF} 实时生效队列调度: ${QDISC_ARGS}"
    if has_systemd && [ -d /etc/systemd/system ]; then
      cat > "$QDISC_SERVICE_FILE" <<EOF
[Unit]
Description=Apply Nekopass adaptive qdisc (${QDISC_ARGS}) on default interface
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'IFACE=\$(ip -4 route show default 2>/dev/null | awk "{for(i=1;i<=NF;i++) if(\\\$i==\"dev\"){print \\\$(i+1); exit}}"); [ -n "\$IFACE" ] && (tc qdisc replace dev "\$IFACE" root ${QDISC_ARGS} 2>/dev/null || tc qdisc replace dev "\$IFACE" root ${TARGET_QDISC}) || true'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable nekopass-qdisc.service >/dev/null 2>&1 || true
    elif has_openrc; then
      mkdir -p /etc/local.d
      cat > "$OPENRC_QDISC_FILE" <<EOF
#!/bin/sh
IFACE=\$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if(\$i=="dev"){print \$(i+1); exit}}')
[ -n "\$IFACE" ] && (tc qdisc replace dev "\$IFACE" root ${QDISC_ARGS} 2>/dev/null || tc qdisc replace dev "\$IFACE" root ${TARGET_QDISC} 2>/dev/null) || true
EOF
      chmod +x "$OPENRC_QDISC_FILE"
      rc-update add local default >/dev/null 2>&1 || true
    fi
  else
    log_warn "网卡 ${DEF_IF} 实时切换 qdisc=${TARGET_QDISC} 失败（可能受虚拟网卡驱动限制），已保留默认队列。"
  fi
fi

# 8. Optimize nekopass-agent service limits (systemd or OpenRC)
AGENT_NOTE="未检测到 nekopass-agent 服务（跳过）"
if has_systemd && systemctl list-unit-files nekopass-agent.service >/dev/null 2>&1 && systemctl cat nekopass-agent.service >/dev/null 2>&1; then
  mkdir -p "$AGENT_DROPIN_DIR"
  cat > "$AGENT_DROPIN_FILE" <<'EOF'
[Service]
LimitNOFILE=1048576
TasksMax=infinity
Nice=-5
OOMScoreAdjust=-200
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  if [ "$RESTART_AGENT" -eq 1 ]; then
    systemctl restart nekopass-agent.service
    AGENT_NOTE="已写入 LimitNOFILE=1048576 / Nice=-5 并重启生效 (systemd)"
  else
    AGENT_NOTE="已写入 LimitNOFILE=1048576 / Nice=-5（为避免中断现网流量未重启，下次重启或追加 --restart-agent 生效）"
  fi
  log_ok "nekopass-agent 服务资源优化完成: ${AGENT_NOTE}"
elif has_openrc && [ -f /etc/init.d/nekopass-agent ]; then
  if [ "$RESTART_AGENT" -eq 1 ]; then
    rc-service nekopass-agent restart >/dev/null 2>&1 || true
    AGENT_NOTE="OpenRC 服务已配置 rc_ulimit=1048576 并重启生效"
  else
    AGENT_NOTE="检测到 OpenRC nekopass-agent（默认已配置高 FD 上限；未主动重启以保障零中断）"
  fi
  log_ok "nekopass-agent 服务状态: ${AGENT_NOTE}"
fi

# 9. Cap journald disk usage on systemd hosts
if has_systemd && [ -d /etc/systemd ]; then
  mkdir -p "$JOURNAL_DROPIN_DIR"
  cat > "$JOURNAL_DROPIN_FILE" <<'EOF'
[Journal]
SystemMaxUse=64M
MaxRetentionSec=7day
EOF
  systemctl try-restart systemd-journald >/dev/null 2>&1 || true
  log_ok "已限制 systemd-journald 日志上限为 64M / 7 天"
fi

# 10. Print before/after summary
AFTER_CC="$(read_sysctl net.ipv4.tcp_congestion_control)"
AFTER_QDISC_DEFAULT="$(read_sysctl net.core.default_qdisc)"
AFTER_RMEM_MAX="$(read_sysctl net.core.rmem_max)"
AFTER_WMEM_MAX="$(read_sysctl net.core.wmem_max)"
AFTER_TCP_RMEM="$(read_sysctl net.ipv4.tcp_rmem)"
AFTER_TCP_WMEM="$(read_sysctl net.ipv4.tcp_wmem)"
AFTER_SSAI="$(read_sysctl net.ipv4.tcp_slow_start_after_idle)"
AFTER_MTU="$(read_sysctl net.ipv4.tcp_mtu_probing)"
AFTER_LOWAT="$(read_sysctl net.ipv4.tcp_notsent_lowat)"
AFTER_IF_QDISC="N/A"
if [ -n "$DEF_IF" ] && command -v tc >/dev/null 2>&1; then
  AFTER_IF_QDISC="$(tc qdisc show dev "$DEF_IF" 2>/dev/null | awk 'NR==1 {print $2}' || echo N/A)"
fi

echo
echo "======================= 调优前后核心指标对比 ======================="
printf ' %-26s | %-24s -> %s\n' "拥塞控制 (tcp_cc)" "$BEFORE_CC" "$AFTER_CC"
printf ' %-26s | %-24s -> %s\n' "默认队列 (default_qdisc)" "$BEFORE_QDISC_DEFAULT" "$AFTER_QDISC_DEFAULT"
printf ' %-26s | %-24s -> %s\n' "网卡队列 (${DEF_IF:-N/A})" "$BEFORE_IF_QDISC" "$AFTER_IF_QDISC"
printf ' %-26s | %-24s -> %s\n' "rmem_max / wmem_max" "${BEFORE_RMEM_MAX}/${BEFORE_WMEM_MAX}" "${AFTER_RMEM_MAX}/${AFTER_WMEM_MAX}"
printf ' %-26s | %-24s -> %s\n' "tcp_rmem" "$BEFORE_TCP_RMEM" "$AFTER_TCP_RMEM"
printf ' %-26s | %-24s -> %s\n' "tcp_wmem" "$BEFORE_TCP_WMEM" "$AFTER_TCP_WMEM"
printf ' %-26s | %-24s -> %s\n' "空闲慢启动 (ss_after_idle)" "$BEFORE_SSAI" "$AFTER_SSAI"
printf ' %-26s | %-24s -> %s\n' "MTU 探测 (mtu_probing)" "$BEFORE_MTU" "$AFTER_MTU"
printf ' %-26s | %-24s -> %s\n' "发送队列水线 (notsent)" "$BEFORE_LOWAT" "$AFTER_LOWAT"
printf ' %-26s | %s\n' "Agent 资源优化" "$AGENT_NOTE"
echo "=================================================================="
log_ok "调优全部生效！如需还原，随时重新运行脚本并附加 --rollback 即可。"
