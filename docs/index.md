---
layout: home
hero:
  image:
    src: /logo.svg
    alt: xc-nekopass
  name: xc-nekopass
  text: 面板使用与架构文档
  tagline: 多入口负载均衡、TLS / QUIC SNI 防扫描、纯用户态端口跳跃与三选一入站协议管控。
  actions:
    - theme: brand
      text: 增强特性总览
      link: /guide/ingress-groups
    - theme: alt
      text: 安装面板
      link: /guide/panel
    - theme: alt
      text: 实战示例
      link: /examples/multi-ingress-quic
features:
  - title: 入口负载组与多入口 DNS
    details: 多台入口机共享同一套转发规则，支持组安装命令一键扩容、单机规则无损迁移，以及手动多 IP / 自动 DNS 同步。
    link: /guide/ingress-groups
  - title: 入站转发协议模式（3 秒热更新）
    details: 单机与入口负载组均支持「TCP + UDP 全部转发 / 仅转发 TCP / 仅转发 UDP」三选一，组内统一管控、新机自动继承，附防误切二次确认。
    link: /guide/protocol-modes
  - title: QUIC SNI 共享入站与端口跳跃
    details: 共享防扫描主端口同时支持 TCP/TLS 与 UDP/QUIC 零私钥 SNI 白名单分流；纯用户态端口跳跃与 DCID 无感迁移，绝不修改宿主机 iptables。
    link: /security/quic-hopping
  - title: 高性能 UDP 引擎与批量更新
    details: 零分配缓冲池、读写锁快路径与 16 MB 内核缓冲调优方案，配合面板一键更新与勾选批量更新，轻松应对高并发多机集群。
    link: /guide/udp-tuning
  - title: 全协议转发与加密隧道
    details: 支持直转与多出口容灾中转，涵盖 raw(tcp)、raw(udp)、h2、HTTP/3 与明文、TLS、全随机加密及 Brutal 拥塞控制。
    link: /protocols/
  - title: 完整运营与日常管理
    details: 内置套餐配额、流量倍率、探针监控、DDNS、自动换 IP、工单商城、Telegram Bot 与一键部署运维命令。
    link: /guide/manage
---
