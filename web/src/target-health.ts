export type TargetHealthItem = {
  target: string
  status: 'ok' | 'error' | 'unknown' | string
  error_code: string
  error_message: string
  latency_ms: number
  checked_at?: string
  node_id?: number
  node_name?: string
}

export type TargetCheckResult = {
  probe_status: 'ok' | 'node_offline' | 'upgrade_required' | 'timeout' | string
  message?: string
  node_id?: number
  node_name?: string
  protocol?: 'tcp' | 'udp' | string
  shared_sni?: boolean
  summary?: 'ok' | 'degraded' | 'unreachable' | 'unknown' | 'pending' | string
  results: TargetHealthItem[]
}

export type FirewallCommandItem = {
  id: string
  label: string
  hint: string
  command: string
}

export type FirewallGuidance = {
  hasPortIssue: boolean
  ports: string[]
  protocol: 'tcp' | 'udp'
  commands: FirewallCommandItem[]
  ingressCommands: FirewallCommandItem[]
  advisories: string[]
}

export function isFirewallActionableError(code?: string): boolean {
  return code === 'port_refused' || code === 'timeout' || code === 'unreachable' || code === 'dial_failed'
}

export function targetHealthShortLabel(item: TargetHealthItem): string {
  if (item.status === 'ok') return item.latency_ms > 0 ? `可达 ${item.latency_ms}ms` : '可达'
  if (item.status === 'unknown') {
    if (item.error_code === 'udp_silent') return 'UDP 静默'
    return '待确认'
  }
  switch (item.error_code) {
    case 'dns_failed': return 'DNS 失败'
    case 'port_refused': return '端口拒绝'
    case 'timeout': return '连接超时'
    case 'unreachable': return '网络不可达'
    case 'policy_denied': return '网段禁止'
    case 'invalid': return '格式无效'
    default: return '目标异常'
  }
}

export function targetHealthReason(item: TargetHealthItem): string {
  if (item.error_message) return item.error_message
  if (item.status === 'ok') return item.latency_ms > 0 ? `目标端口连通正常，实测延迟 ${item.latency_ms} ms` : '目标端口连通正常'
  if (item.error_code === 'udp_silent') return 'DNS 解析正常 · 未收到端口拒绝或回包（静默 UDP 协议无法仅凭探测确认应用存活）'
  return targetHealthShortLabel(item)
}

export function parseTargetPortSpec(raw: string): { host: string; portSpec: string; isRange: boolean; isIPv6: boolean } | null {
  const value = String(raw || '').trim()
  if (!value) return null
  let host = ''
  let portPart = ''
  let isIPv6 = false
  if (value.startsWith('[')) {
    const end = value.indexOf(']')
    if (end <= 1 || value[end + 1] !== ':') return null
    host = value.slice(1, end)
    portPart = value.slice(end + 2)
    isIPv6 = host.includes(':')
  } else {
    const colon = value.lastIndexOf(':')
    if (colon <= 0) return null
    host = value.slice(0, colon)
    portPart = value.slice(colon + 1)
    if (host.includes(':')) return null
  }
  const single = /^([1-9][0-9]{0,4})$/.exec(portPart)
  if (single) {
    const p = Number(single[1])
    if (p < 1 || p > 65535) return null
    return { host, portSpec: String(p), isRange: false, isIPv6 }
  }
  const range = /^([1-9][0-9]{0,4})-([1-9][0-9]{0,4})$/.exec(portPart)
  if (range) {
    const a = Number(range[1])
    const b = Number(range[2])
    if (a < 1 || b > 65535 || a > b) return null
    return { host, portSpec: `${a}-${b}`, isRange: true, isIPv6 }
  }
  return null
}

function toColonRange(spec: string): string {
  return spec.replace('-', ':')
}

function buildPortCommandsForList(proto: 'tcp' | 'udp', ports: string[], includeV6: boolean, isTarget: boolean): FirewallCommandItem[] {
  if (!ports.length) return []
  const ufw = ports.map(p => `ufw allow ${toColonRange(p)}/${proto}`).join(' && ')
  const firewalld = `${ports.map(p => `firewall-cmd --permanent --add-port=${p}/${proto}`).join(' && ')} && firewall-cmd --reload`
  const iptRules = ports.map(p => `iptables -I INPUT -p ${proto} --dport ${toColonRange(p)} -j ACCEPT`)
  if (includeV6) {
    iptRules.push(...ports.map(p => `ip6tables -I INPUT -p ${proto} --dport ${toColonRange(p)} -j ACCEPT`))
  }
  const items: FirewallCommandItem[] = [
    {
      id: `${isTarget ? 'target' : 'ingress'}-ufw`,
      label: 'UFW（Debian / Ubuntu）',
      hint: '放行对应端口入站',
      command: ufw
    },
    {
      id: `${isTarget ? 'target' : 'ingress'}-firewalld`,
      label: 'firewalld（CentOS / Rocky / RHEL）',
      hint: '永久放行并重载',
      command: firewalld
    },
    {
      id: `${isTarget ? 'target' : 'ingress'}-iptables`,
      label: includeV6 ? 'iptables / ip6tables（通用 / Alpine）' : 'iptables（通用 / Alpine）',
      hint: '立即插入放行规则',
      command: iptRules.join(' && ')
    }
  ]
  if (isTarget) {
    const singlePorts = ports.filter(p => !p.includes('-'))
    const ssFlag = proto === 'udp' ? '-lunp' : '-ltnp'
    const ssCmd = singlePorts.length
      ? `ss ${ssFlag} | grep -E ':(${singlePorts.join('|')})\\b'`
      : `ss ${ssFlag}`
    items.push({
      id: 'target-listen-check',
      label: '服务监听自检',
      hint: '确认落地机程序已实际监听该端口',
      command: ssCmd
    })
  }
  return items
}

export function buildFirewallGuidance(
  protocol: string | undefined,
  items: TargetHealthItem[] | undefined,
  ingress?: { listenPort?: number; quicHopPorts?: string }
): FirewallGuidance {
  const proto: 'tcp' | 'udp' = protocol === 'udp' ? 'udp' : 'tcp'
  const list = items || []
  const ports: string[] = []
  const seen = new Set<string>()
  let includeV6 = false
  let hasDNS = false
  let hasPolicyDenied = false

  for (const item of list) {
    if (item.status !== 'error') continue
    if (item.error_code === 'dns_failed') {
      hasDNS = true
      continue
    }
    if (item.error_code === 'policy_denied') {
      hasPolicyDenied = true
      continue
    }
    if (!isFirewallActionableError(item.error_code)) continue
    const parsed = parseTargetPortSpec(item.target)
    if (!parsed) continue
    if (parsed.isIPv6) includeV6 = true
    if (!seen.has(parsed.portSpec)) {
      seen.add(parsed.portSpec)
      ports.push(parsed.portSpec)
    }
  }

  const advisories: string[] = []
  if (hasDNS) {
    advisories.push('存在域名解析失败的目标：请先检查该域名的 A / AAAA DNS 解析记录是否已生效，再重新检测。')
  }
  if (hasPolicyDenied) {
    advisories.push('存在命中管理员禁止网段的目标：请更换为允许的公网地址，或联系管理员在「转发安全」调整限制网段。')
  }
  if (ports.length) {
    const protoUpper = proto.toUpperCase()
    advisories.push(`如落地机位于阿里云、腾讯云、AWS、甲骨文等云平台，除系统防火墙外，还需在云控制台「安全组 / 防火墙」同步放行入站 ${protoUpper} ${ports.join(', ')}。`)
  }

  const ingressPorts: string[] = []
  if (ports.length && ingress) {
    if (ingress.listenPort && ingress.listenPort > 0 && ingress.listenPort <= 65535) {
      ingressPorts.push(String(ingress.listenPort))
    }
    if (proto === 'udp' && ingress.quicHopPorts) {
      for (const seg of ingress.quicHopPorts.split(',').map(s => s.trim()).filter(Boolean)) {
        if (/^[1-9][0-9]{0,4}(?:-[1-9][0-9]{0,4})?$/.test(seg) && !ingressPorts.includes(seg)) {
          ingressPorts.push(seg)
        }
      }
    }
  }

  return {
    hasPortIssue: ports.length > 0,
    ports,
    protocol: proto,
    commands: buildPortCommandsForList(proto, ports, includeV6, true),
    ingressCommands: buildPortCommandsForList(proto, ingressPorts, false, false),
    advisories
  }
}
