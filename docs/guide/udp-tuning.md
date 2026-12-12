# UDP / QUIC 性能调优与批量运维

在大流量 UDP / QUIC 转发场景（尤其是 1 核低配 VPS 或高并发突发业务）中，默认内核缓冲过小或频繁的系统调用会引发 `UdpRcvbufErrors` 丢包与 CPU 飙升。本文汇总 `xc-nekopass` 的引擎优化机制、Linux 入口机内核调优方案以及多节点批量更新流程。

## 引擎级性能优化（`v0.21.7+`）

从 `v0.21.7` 起，Agent 的 UDP / QUIC 转发热路径完成了系统性重构：

- **零分配缓冲池**：使用 `sync.Pool` 复用 `2048 B` 数据报缓冲区，大幅减少高 PPS 下的堆内存分配与 GC 停顿。
- **读写锁快路径与原子活跃标记**：QUIC 路由表改用 `sync.RWMutex` 读锁快路径，活跃时间戳改用原子标志位，消除逐包 `time.Now()` 与写锁竞争。
- **批量无锁流量计费**：每个会话 goroutine 持有本地 `60 KiB` 批量流量配额缓存，避免每个 UDP 包争抢全局账号互斥锁；无限速账号直接跳过令牌桶锁检查。
- **大缓冲区与定时器消除**：直连 UDP 自动向内核申请 `4 MB`（监听）/ `8 MB`（回源）Socket 缓冲（Linux 内核自动加倍至上限），移除直连 `*net.UDPConn` 上逐包 `SetWriteDeadline` 定时器开销。

## Linux 入口机内核与系统调优

在入口服务器上执行调优前，建议先备份现有内核参数：

```bash
sysctl -a > /root/sysctl-backup-$(date +%Y%m%d-%H%M%S).conf 2>/dev/null || true
```

### 1. 持久化 `sysctl` 网络参数

创建 `/etc/sysctl.d/99-zz-nekopass-udp.conf`（文件名以 `99-zz-` 开头以确保覆盖系统默认配置）：

```ini
# 拥塞控制与轻量化队列（单核 VPS 推荐 fq + bbr，CPU 开销远低于 cake）
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

# 扩大 UDP / TCP 收发缓冲区（防止突发流量触发 UdpRcvbufErrors 丢包）
# 2 GB 及以上内存机器 default 可设 4194304 (4 MB)；1 GB 内存小鸡建议设 2097152 (2 MB)
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152

# 提升网卡软中断接收队列与端口范围
net.core.netdev_max_backlog = 16384
net.core.netdev_budget = 600
net.ipv4.ip_local_port_range = 10240 65535

# 对齐连接跟踪表与 UDP 流超时（建议与面板「UDP 会话空闲超时」保持一致，如 180 秒）
net.netfilter.nf_conntrack_max = 131072
net.netfilter.nf_conntrack_udp_timeout = 60
net.netfilter.nf_conntrack_udp_timeout_stream = 180
```

应用并检查当前主网卡队列是否已切换为 `fq`：

```bash
sysctl --system
# 如有需要，立即将默认网卡队列切换为 fq（替换 eth0 为实际网卡名）
tc qdisc replace dev eth0 root fq
```

同时建议在管理后台 **「节点管理 → 编辑节点 → 转发设置」** 中，将 **「UDP 会话空闲超时」** 从默认 `60` 秒调整为 **`180`** 秒，与 `nf_conntrack_udp_timeout_stream` 保持对齐，减少长连接空闲重握手。

### 2. Systemd 进程优先级与文件句柄

为 `nekopass-agent` 添加独立的 drop-in 配置，提升高负载调度优先级并放开文件句柄上限：

```bash
mkdir -p /etc/systemd/system/nekopass-agent.service.d
cat > /etc/systemd/system/nekopass-agent.service.d/99-udp-perf.conf <<'EOF'
[Service]
Nice=-5
LimitNOFILE=1048576
EOF
systemctl daemon-reload
systemctl restart nekopass-agent
```

### 3. 限制 `systemd-journald` 日志占用（推荐 1 GB 内存小鸡配置）

部分长期运行的轻量 VPS 默认不限制系统日志体积，可能导致内存缓存与磁盘被占满：

```bash
mkdir -p /etc/systemd/journald.conf.d
cat > /etc/systemd/journald.conf.d/99-limit.conf <<'EOF'
[Journal]
SystemMaxUse=64M
RuntimeMaxUse=32M
EOF
journalctl --vacuum-size=64M
systemctl restart systemd-journald
```

### 4. 验证内核缓冲与丢包指标

调优并运行业务后，可通过以下命令核验优化效果：

```bash
# 1) 观察 10 秒内 UDP 接收缓冲溢出增量（理想值为 0）
grep -E 'Udp:' /proc/net/snmp
sleep 10
grep -E 'Udp:' /proc/net/snmp

# 2) 查看 Agent 实际分配的 Socket 缓冲区大小（skmem 中 rb/tb 应达 8M–16M）
ss -unmp | grep nekopass | head -n 10

# 3) 核验防火墙已放行主端口及完整跳跃端口段（以 ufw 为例）
ufw status
# 示例：ufw allow 20530:20580/udp
```

## Linux 入口机 TCP 晚高峰抗抖动调优（适用纯 TCP / 混合入口）

在晚高峰高延迟、偶发丢包的跨境链路上，即使启用了 BBR，若默认缓冲仅 `208 KB`、队列停留在 `fq_codel` 或开启了空闲重置慢启动，仍会出现早晚速度落差大、交互卡顿。可在纯 TCP 入口机写入 `/etc/sysctl.d/99-zz-nekopass-tcp.conf`：

```ini
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr

net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 131072 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216

# 取消短暂停顿后重走慢启动、开启 PMTU 黑洞探测、抑制发送队列积压抖动
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15
net.core.somaxconn = 8192
net.ipv4.tcp_max_syn_backlog = 8192
net.core.netdev_max_backlog = 16384
```

应用并立即将主网卡队列切换为 `fq`（替换 `eth0` 为实际默认网卡名）：

```bash
sysctl -p /etc/sysctl.d/99-zz-nekopass-tcp.conf
tc qdisc replace dev eth0 root fq
```

> **两跳加密隧道的低 CPU 选型**：若在 x86 节点间启用「全随机加密」，支持 AES-NI 硬件指令集的服务器优先选择 **`AES-256-GCM`**（硬件加速开销远低于纯软件 `ChaCha20-Poly1305`）。

## 节点检查更新与批量更新

管理后台 **「节点管理」** 提供完整的版本检测与批量更新能力：

1. **检查更新**：点击右上角 **「检查更新」**，主控自动从 GitHub Releases 拉取最新正式版本并对比所有在线节点。若检测到可更新节点，会直接弹出确认框提示一键升级。
2. **一键更新全部在线节点**：当存在低版本在线节点时，工具栏自动出现 **「一键更新在线节点 (N)」** 按钮，点击即可并发下发更新任务。
3. **勾选批量更新**：通过节点列表左侧复选框勾选部分目标节点（例如先灰度更新某一个入口负载组），点击 **「批量更新选中 (N)」** 精准升级。
4. **滚动更新建议**：多入口负载组建议先勾选一半节点更新并确认恢复在线、状态「已同步」后，再更新另一半节点，确保业务持续可用。
