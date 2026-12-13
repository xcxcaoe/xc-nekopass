export interface BalanceStrategyOption {
  value: 'least_traffic' | 'ip_hash' | 'failover' | 'least_connections' | 'round_robin' | 'random'
  label: string
  shortLabel: string
  tag?: string
  howItWorks: string
  recommendedFor: string
}

export const BALANCE_STRATEGIES: BalanceStrategyOption[] = [
  {
    value: 'least_traffic',
    label: '真实流量均衡（推荐 · 按实际吞吐与累计流量分摊）',
    shortLabel: '真实流量均衡',
    tag: '推荐',
    howItWorks: '实时统计各目标的近期转发吞吐速率（30 秒半衰期衰减）与累计转发字节，结合当前活跃连接防扎堆，将新连接优先分配给实际流量负载最低的落地机。',
    recommendedFor: '多台落地机分摊 4K 视频、大文件下载或高并发大流量，真正压平各机带宽与月流量包消耗，避免单条大流量连接把某台机器打满。',
  },
  {
    value: 'ip_hash',
    label: '源 IP 粘滞 / 会话保持（防流媒体与账号风控）',
    shortLabel: '源 IP 粘滞',
    tag: '防风控',
    howItWorks: '对客户端源 IP 计算稳定 FNV-1a 哈希，将同一用户的连接固定转发到同一台落地机，不同用户之间自动分散；当固定目标故障或熔断时自动平滑顺延到下一个健康目标。',
    recommendedFor: '流媒体解锁（Netflix / Disney+）、AI 服务（ChatGPT / Claude）、游戏与金融登录等严禁同一用户出口 IP 频繁切换的场景。',
  },
  {
    value: 'failover',
    label: '主备容灾（顺序优先 · 主机故障秒切备机）',
    shortLabel: '主备容灾',
    tag: '高可用',
    howItWorks: '严格按目标地址填写顺序，平时 100% 走第 1 台主目标；当主目标连续建连失败触发自动熔断冷却（15–60 秒）后，0ms 跳过坏机秒切至第 2、3 台备用目标，主目标恢复后自动切回。',
    recommendedFor: '1 台主力低延迟/解锁落地机 + 1–2 台备用兜底机，平时不消耗备用机流量，主线路故障时业务无感兜底。',
  },
  {
    value: 'least_connections',
    label: '最少连接（按活跃并发连接数分摊）',
    shortLabel: '最少连接',
    howItWorks: '实时统计每个目标当前的活跃并发连接数，新连接优先派发给当前连接最少且健康的目标。',
    recommendedFor: '多台同配置落地机承载大量中短连接（网页浏览、API 代理、常规并发场景）。',
  },
  {
    value: 'round_robin',
    label: '轮询（按顺序依次循环分配）',
    shortLabel: '轮询',
    howItWorks: '按目标填写顺序 1 → 2 → 3 → 1 严格循环派发每个新连接（自动跳过处于故障冷却中的目标）。',
    recommendedFor: '目标服务器规格完全一致、且单连接流量大小比较接近的均分场景。',
  },
  {
    value: 'random',
    label: '随机（等概率随机抽取目标）',
    shortLabel: '随机',
    howItWorks: '每个新连接从当前健康目标中等概率随机抽取一台进行转发。',
    recommendedFor: '简单无状态多目标分流或单目标默认配置。',
  },
]

const strategyMap = new Map<string, BalanceStrategyOption>(BALANCE_STRATEGIES.map(item => [item.value, item]))

export function balanceStrategyInfo(value?: string): BalanceStrategyOption {
  return strategyMap.get(value || 'random') || strategyMap.get('random')!
}

export interface EgressStrategyOption {
  value: 'least_traffic' | 'ip_hash' | 'least_connections' | 'round_robin' | 'random'
  label: string
  howItWorks: string
  recommendedFor: string
}

export const EGRESS_GROUP_STRATEGIES: EgressStrategyOption[] = [
  {
    value: 'least_traffic',
    label: '加权真实流量均衡（推荐 · 按权重与实际吞吐分摊）',
    howItWorks: '实时统计各出口节点的近期转发吞吐（30 秒半衰期）与累计字节，按配置权重归一化后优先选择流量负载最低的健康出口（全部主出口故障时自动切入热备出口）。',
    recommendedFor: '多台带宽/流量包规格不同的出口中转机分摊 4K 视频、下载或高并发大流量，避免某台出口被打满。',
  },
  {
    value: 'ip_hash',
    label: '源 IP 粘滞 / 会话保持（同用户固定出口）',
    howItWorks: '对客户端源 IP 按出口权重做稳定 FNV-1a 哈希，同一用户始终走同一台出口节点，不同用户自动分散；该出口健康探测异常时自动平滑切到其他健康出口。',
    recommendedFor: '多出口中转配合解锁流媒体、AI 服务或游戏账号登录，防止同一用户的出口 IP 频繁切换触发风控。',
  },
  {
    value: 'least_connections',
    label: '加权最少连接（按权重与活跃连接数分摊）',
    howItWorks: '按各出口节点的活跃并发连接数与权重比值，优先选择当前并发压力最低的健康出口节点。',
    recommendedFor: '多台出口节点承载大量中短连接（网页、API 与常规代理并发）。',
  },
  {
    value: 'round_robin',
    label: '加权轮询（按权重平滑循环分配）',
    howItWorks: '采用平滑加权轮询，严格按各出口节点设置的权重比例依次分配新连接。',
    recommendedFor: '各出口节点网络质量接近、按固定比例（如 2:1）均分连接数的场景。',
  },
  {
    value: 'random',
    label: '加权随机（按权重随机抽取）',
    howItWorks: '按各健康出口节点的权重比例随机抽取一台进行中转。',
    recommendedFor: '简单无状态多出口分流场景。',
  },
]

const egressMap = new Map<string, EgressStrategyOption>(EGRESS_GROUP_STRATEGIES.map(item => [item.value, item]))

export function egressStrategyInfo(value?: string): EgressStrategyOption {
  return egressMap.get(value || 'least_connections') || egressMap.get('least_connections')!
}
