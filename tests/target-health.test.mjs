import test from 'node:test'
import assert from 'node:assert/strict'
import {
  buildFirewallGuidance,
  buildHysteriaClientSummary,
  isFirewallActionableError,
  parseTargetPortSpec,
  randomHighPort,
  randomSecureKey,
  targetHealthShortLabel,
  tlsWarningAdvice,
  tlsWarningLabel
} from '../web/src/target-health.ts'

test('parseTargetPortSpec parses ipv4, domain, ipv6 and udp ranges', () => {
  assert.deepEqual(parseTargetPortSpec('target.example.com:31821'), {
    host: 'target.example.com',
    portSpec: '31821',
    isRange: false,
    isIPv6: false
  })
  assert.deepEqual(parseTargetPortSpec('[2001:db8::1]:20501'), {
    host: '2001:db8::1',
    portSpec: '20501',
    isRange: false,
    isIPv6: true
  })
  assert.deepEqual(parseTargetPortSpec('1.2.3.4:20001-23001'), {
    host: '1.2.3.4',
    portSpec: '20001-23001',
    isRange: true,
    isIPv6: false
  })
  assert.equal(parseTargetPortSpec('bad-address'), null)
  assert.equal(parseTargetPortSpec('1.2.3.4:99999'), null)
})

test('buildFirewallGuidance generates exact ufw, firewalld, iptables and ss commands for refused UDP port', () => {
  const g = buildFirewallGuidance(
    'udp',
    [{ target: 'target.example.com:31821', status: 'error', error_code: 'port_refused', error_message: 'UDP 端口拒绝连接', latency_ms: 0 }],
    { listenPort: 25001 }
  )
  assert.equal(g.hasPortIssue, true)
  assert.deepEqual(g.ports, ['31821'])
  const byId = Object.fromEntries(g.commands.map(c => [c.id, c.command]))
  assert.equal(byId['target-ufw'], 'ufw allow 31821/udp')
  assert.equal(byId['target-firewalld'], 'firewall-cmd --permanent --add-port=31821/udp && firewall-cmd --reload')
  assert.equal(byId['target-iptables'], 'iptables -I INPUT -p udp --dport 31821 -j ACCEPT')
  assert.equal(byId['target-listen-check'], "ss -lunp | grep -E ':(31821)\\b'")
  const ingById = Object.fromEntries(g.ingressCommands.map(c => [c.id, c.command]))
  assert.equal(ingById['ingress-ufw'], 'ufw allow 25001/udp')
})

test('buildFirewallGuidance converts port ranges and handles ipv6 + dns_failed separation', () => {
  const g = buildFirewallGuidance('udp', [
    { target: '1.2.3.4:20001-23001', status: 'error', error_code: 'timeout', error_message: '超时', latency_ms: 0 },
    { target: '[2001:db8::2]:443', status: 'error', error_code: 'port_refused', error_message: '拒绝', latency_ms: 0 },
    { target: 'dead.invalid:443', status: 'error', error_code: 'dns_failed', error_message: 'DNS 失败', latency_ms: 0 }
  ])
  assert.equal(g.hasPortIssue, true)
  const byId = Object.fromEntries(g.commands.map(c => [c.id, c.command]))
  assert.equal(byId['target-ufw'], 'ufw allow 20001:23001/udp && ufw allow 443/udp')
  assert.equal(byId['target-firewalld'], 'firewall-cmd --permanent --add-port=20001-23001/udp && firewall-cmd --permanent --add-port=443/udp && firewall-cmd --reload')
  assert.match(byId['target-iptables'], /iptables -I INPUT -p udp --dport 20001:23001 -j ACCEPT/)
  assert.match(byId['target-iptables'], /ip6tables -I INPUT -p udp --dport 443 -j ACCEPT/)
  assert.ok(g.advisories.some(a => a.includes('域名解析失败')))
  assert.equal(isFirewallActionableError('dns_failed'), false)
  assert.equal(targetHealthShortLabel({ target: 'a:1', status: 'ok', error_code: 'ok', error_message: '', latency_ms: 32 }), '可达 32ms')
})

test('tlsWarning helpers and Hysteria2 client summary format correctly', () => {
  assert.equal(tlsWarningLabel('self_signed_mismatch'), '自签且域名错配')
  assert.equal(tlsWarningLabel('expired'), '证书已过期')
  assert.equal(tlsWarningLabel(''), '')
  const advice = tlsWarningAdvice({
    target: 'origin.example.com:443',
    status: 'ok',
    error_code: 'ok',
    error_message: '',
    latency_ms: 25,
    tls_warning: 'self_signed_mismatch',
    tls_cert_subject: 'self.example.net'
  })
  assert.match(advice, /self\.example\.net/)
  assert.match(advice, /Reality/)

  const snippet = buildHysteriaClientSummary({
    server: 'entry.example.com',
    port: 35681,
    hopPorts: '35682-35700',
    sni: 'updates.cdn-apple.com',
    obfsMode: 'required',
    obfsKey: 'secret-key-example'
  })
  assert.match(snippet, /server: entry\.example\.com/)
  assert.match(snippet, /ports: 35681,35682-35700/)
  assert.match(snippet, /obfs: salamander/)
  assert.match(snippet, /obfs-password: secret-key-example/)

  const key = randomSecureKey(28)
  assert.equal(key.length, 28)
  const port = randomHighPort()
  assert.ok(port >= 20000 && port <= 59999)
})
