# 一键自适应 TCP / UDP 网络调优

`xc-nekopass` 控制面内置了自适应 Linux 网络调优脚本（由面板 `/tune-network.sh` 直接提供，无需依赖外部下载源）。管理员可在「管理后台 → 节点管理 / 节点组管理 → 一键网络调优」中按机器用途一键生成命令，在入口机、中转机或落地机以 `root` 执行即可。

## 为什么需要自适应调优

默认 Linux 发行版镜像的 `net.core.rmem_max` / `wmem_max` 通常仅约 `208 KB`，且默认开启空闲慢启动（`tcp_slow_start_after_idle = 1`）、未开启路径 MTU 探测、发送队列水线无限制。在高 RTT 跨地域链路或高并发 UDP / QUIC 场景下，容易出现以下瓶颈：

- **单连接跑不满带宽**：Socket 缓冲上限过小，窗口被 BDP（带宽时延积）限制。
- **晚高峰抖动与空闲后卡顿**：发送队列堆积引发 Bufferbloat，连接短暂空闲后又重新退回慢启动。
- **高吞吐 UDP 软中断 CPU 偏高**：默认 `netdev_budget` 与接收缓冲过小，导致频繁丢包与高 `softirq` 占用。
- **盲套大内存模板导致小机 OOM**：在 512MB–1GB 内存机器上硬套 64MB/128MB 参数容易触发内存溢出。

本脚本在执行时自动探测目标服务器的**内存总量、CPU 核数、内核版本、虚拟化类型与默认公网网卡**，按档位下发安全参数，并在修改前自动备份，支持一键无损回滚。

## 快速上手

1. 打开面板 **「节点管理」** 或 **「节点组管理」**，点击右上角 **「一键网络调优」**。
2. 按目标机器用途选择调优模式：
   - **`auto`（自适应 TCP + UDP，默认推荐）**：同时应用 TCP 加速与 UDP / QUIC 高并发优化，适合双栈混合转发或通用服务器。
   - **`tcp`（仅优化 TCP）**：专注 TCP 转发加速与高 RTT 晚高峰稳定性，同时保持轻量 UDP 默认缓冲以节省内存。
   - **`udp`（仅优化 UDP / QUIC）**：专注 QUIC / UDP 高吞吐、低丢包与降低软中断 CPU 占用。
3. （可选）首次运行可先勾选 **`--dry-run`** 仅探测并预览推荐参数，不修改任何系统文件。
4. 复制生成的一键命令，在目标 Linux 服务器以 `root` 权限粘贴运行：

```bash
# 通用自适应（TCP + UDP）
curl -fsSL 'https://panel.example.com/tune-network.sh' | sh -s -- --mode=auto

# 纯 TCP 入口机加速
curl -fsSL 'https://panel.example.com/tune-network.sh' | sh -s -- --mode=tcp

# 纯 UDP / QUIC 入口机或落地机加速
curl -fsSL 'https://panel.example.com/tune-network.sh' | sh -s -- --mode=udp

# 仅检测硬件并预览参数（不修改系统）
curl -fsSL 'https://panel.example.com/tune-network.sh' | sh -s -- --mode=auto --dry-run

# 一键回滚至调优前状态
curl -fsSL 'https://panel.example.com/tune-network.sh' | sh -s -- --rollback
```

> 脚本采用纯 POSIX `sh` 编写，同时兼容 Debian / Ubuntu / CentOS（systemd）与 Alpine Linux（OpenRC）。若系统未预装 `curl`，可在弹窗勾选「使用 `wget` 替代 `curl`」，或在弹窗底部点击「下载脚本 (.sh)」手动上传执行。

## 四档内存自适应策略

| 内存档位 | 适用规格 | `rmem_max` / `wmem_max` | `tcp_rmem` / `tcp_wmem` 上限 | `somaxconn` / `backlog` | `nf_conntrack_max` | `netdev_budget` |
| --- | --- | --- | --- | --- | --- | --- |
| 微型安全档 | `≤ 512 MB` | `8 MB` | `8 MB` | `4096` | `65536` | `450` |
| 轻量性能档 | `513 MB – 1.2 GB` | `32 MB` | `32 MB` | `8192` | `131072` | `600` |
| 均衡加速档 | `1.2 GB – 4 GB` | `32 MB` | `32 MB` | `16384` | `262144` | `1200` |
| 高吞吐旗舰档 | `> 4 GB` | `64 MB` | `64 MB` | `32768` | `524288` | `1600` |

## 核心优化项说明

- **拥塞控制与大流 Pacing**：自动检测并启用 `bbr`（不可用时自动降级 `cubic`）+ `fq flow_limit 2048 limit 20000` 队列调度（解除默认 `flow_limit 100p` 对高 RTT 大视频流的限流）；自动清理 `/etc/sysctl.conf` 冲突项，并通过 `tc qdisc replace` 对默认公网网卡实时生效，同时注册持久化启动项（systemd / OpenRC）防止重启被重置。
- **高 RTT / 抗丢包 TCP 转发专项**：关闭 `tcp_slow_start_after_idle`（消除空闲重发慢启动卡顿）、保持 `tcp_notsent_lowat=4294967295`（彻底避免代理转发在高 RTT 大带宽流上触发 BBR `app_limited` 锁速）、关闭 `tcp_mtu_probing=0` / `tcp_autocorking=0` / `tcp_ecn=0`（避免高丢包链路误判 MTU 黑洞导致 MSS 崩塌与中间路由丢包）、启用 RACK-TLP 快速恢复（`tcp_recovery=1` / `tcp_dsack=1` / `tcp_frto=2`）与双向 TFO（`tcp_fastopen=3`），并扩展临时出站端口范围至 `10240-65535`。
- **UDP / QUIC 吞吐与软中断优化**：按档位提升 `rmem`/`wmem`/`optmem_max` 与 `udp_rmem_min`/`udp_wmem_min`，合理增大 `netdev_budget` 与 `netdev_budget_usecs` 降低高并发收发包 CPU 占用；若内核已加载 `nf_conntrack`，同步调大连接跟踪表并缩短 `nf_conntrack_udp_timeout=30` / `nf_conntrack_udp_timeout_stream=180` 防止端口跳跃期间表项耗尽。
- **Agent 资源与磁盘保护**：检测到 `nekopass-agent.service` 时自动写入 `LimitNOFILE=1048576`、`TasksMax=infinity`、`Nice=-5`、`OOMScoreAdjust=-200`（默认不主动重启服务以保证现网零中断，追加 `--restart-agent` 可立即重启生效）；同时限制 `systemd-journald` 日志上限为 `64M / 7 天`。

## 安全与回滚

- **容器与旧内核兼容**：自动识别 KVM / 物理机 / OpenVZ / LXC 等环境，宿主机内核未暴露的参数逐项试写并安全跳过，不会中途失败。
- **自动备份与无损回滚**：每次正式调优前自动将既有配置与原网卡 `qdisc` 备份至 `/etc/nekopass/tuning-backup/<时间戳>/`，执行 `--rollback` 即可一键清理调优配置并还原系统状态。
