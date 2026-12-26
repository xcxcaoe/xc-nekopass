<script setup lang="ts">
import { copyText } from './clipboard'
import { ref, reactive, watch,computed,onMounted } from 'vue'
import {consumeCreateIntent} from './page'
import { ElMessage, ElMessageBox } from 'element-plus'
import { api, APIError, type IngressProtocolMode, type QUICObfsMode, type Node, type NodeInput, type NodeGroup, type NodeGroupMember, type GroupDNSConfig, type GroupDNSStatus, type Rule, type BatchUpdateResult } from './api'
import { randomSecureKey, randomHighPort } from './target-health'
import Icon from './Icon.vue'
import LimitInput from './LimitInput.vue'
import NodeProtocolsDialog from './NodeProtocolsDialog.vue'
import NodeSecurityDialog from './NodeSecurityDialog.vue'
import NodeConnectionFields from './NodeConnectionFields.vue'
import TLSInboundsDialog from './TLSInboundsDialog.vue'
import type {NodeTransportInput,NodeSecurityInput} from './node-protocol'
import {nodeTLSDefaults as tlsDefaults,nodeTLSConfig as tlsConfig,applyNodeTransport,applyNodeSecurity} from './node-protocol'
import { BALANCE_STRATEGIES, balanceStrategyInfo, EGRESS_GROUP_STRATEGIES, egressStrategyInfo } from './balance-strategies'
const props=withDefaults(defineProps<{ nodes: Node[]; groups: NodeGroup[]; view?: 'nodes' | 'groups' }>(), {view:'nodes'})
const nodeScope=ref(new URLSearchParams(location.search).get('status')==='offline'?'offline':'')
const visibleNodes=computed(()=>nodeScope.value==='offline'?props.nodes.filter(n=>n.enabled&&!n.online):props.nodes)
function clearNodeScope(){nodeScope.value='';const url=new URL(location.href);url.searchParams.delete('status');history.replaceState(null,'',url.pathname+url.search)}
onMounted(()=>{
  if(props.view==='nodes'&&consumeCreateIntent())editNode()
  api<{latest:{version:string}}>('admin/updates').then(d=>{if(d?.latest?.version)latestVersion.value=d.latest.version}).catch(()=>{})
  api<{settings:{agent_transport?:string}}>('admin/settings').then(d=>{plainAgentTransport.value=d?.settings?.agent_transport==='plain'}).catch(()=>{})
})
const emit = defineEmits<{ refresh: [] }>()
const latestVersion=ref(''),checkingUpdate=ref(false),updatingNode=ref(0),batchUpdating=ref(false),plainAgentTransport=ref(false)
const selectedNodes=ref<Node[]>([])
function onNodeSelection(rows:Node[]){selectedNodes.value=rows||[]}
function isNewerVersion(target?:string,current?:string):boolean{
  const mA=/^v(\d+)\.(\d+)\.(\d+)$/.exec((target||'').trim())
  if(!mA)return false
  const mB=/^v(\d+)\.(\d+)\.(\d+)$/.exec((current||'').trim())
  if(!mB)return true
  for(let i=1;i<=3;i++){const a=Number(mA[i]),b=Number(mB[i]);if(a!==b)return a>b}
  return false
}
function isUpdating(n:Node):boolean{return ['queued','running'].includes(n.update_status?.state||'')}
function isUpdatable(n:Node):boolean{return !!(n.enabled&&n.online&&n.update_supported&&latestVersion.value&&isNewerVersion(latestVersion.value,n.agent_version)&&!isUpdating(n))}
const outdatedOnlineNodes=computed(()=>props.nodes.filter(isUpdatable))
const selectedUpdatableNodes=computed(()=>selectedNodes.value.filter(isUpdatable))
async function runBatchUpdate(targets:Node[],title:string){
  if(!targets.length){ElMessage.info('当前没有可更新的在线节点');return}
  if(!latestVersion.value)await checkUpdates(true)
  if(!latestVersion.value)return
  const names=targets.slice(0,8).map(n=>`${n.name} (${n.agent_version||'未知'})`).join('、')+(targets.length>8?` 等 ${targets.length} 台`:'')
  try{
    await ElMessageBox.confirm(`将向以下 ${targets.length} 台在线节点下发更新至 ${latestVersion.value}：${names}。更新期间节点会短暂重启并中断现有连接，是否继续？`,title,{confirmButtonText:'立即批量更新',cancelButtonText:'取消',type:'warning'})
    batchUpdating.value=true
    const res=await api<BatchUpdateResult>('admin/nodes/batch-update','POST',{version:latestVersion.value,node_ids:targets.map(n=>n.id)})
    const skipTip=res.skipped?.length?`（跳过 ${res.skipped.length} 台）`:''
    ElMessage.success(`已向 ${res.queued_count} 台节点下发 ${res.version} 更新任务${skipTip}`)
    emit('refresh')
  }catch(e){if(e instanceof Error)ElMessage.error(e.message)}finally{batchUpdating.value=false}
}
async function checkUpdates(silentPrompt=false){
  checkingUpdate.value=true
  try{
    const data=await api<{latest:{version:string};outdated_online_count?:number}>('admin/updates')
    latestVersion.value=data.latest.version
    const updatable=outdatedOnlineNodes.value
    if(silentPrompt)return
    if(updatable.length>0){
      await runBatchUpdate(updatable,`发现最新版本 ${latestVersion.value}`)
    }else{
      ElMessage.success(`已是最新版本：${latestVersion.value}（全部在线节点均为最新）`)
    }
  }catch(e){if(e instanceof Error)ElMessage.error(e.message)}finally{checkingUpdate.value=false}
}
async function updateNode(n:Node){if(!n.update_supported){ElMessage.warning('请先重新运行新版节点安装命令，以安装更新服务');return}if(!latestVersion.value)await checkUpdates(true);if(!latestVersion.value)return;if(!isNewerVersion(latestVersion.value,n.agent_version)){ElMessage.info('该节点已是最新版本');return}try{await ElMessageBox.confirm(`更新到 ${latestVersion.value} 将重启节点并中断现有转发连接。`,'更新节点',{confirmButtonText:'更新',cancelButtonText:'取消'});updatingNode.value=n.id;await api(`admin/nodes/${n.id}/update`,'POST',{version:latestVersion.value});ElMessage.success('更新任务已下发');emit('refresh')}catch(e){if(e instanceof Error)ElMessage.error(e.message)}finally{updatingNode.value=0}}
const updateStates:Record<string,string>={queued:'等待更新',running:'更新中',completed:'已更新',failed:'更新失败',unconfirmed:'更新结果未确认'}
const nodeDialog = ref(false), groupDialog = ref(false), editID = ref(0), groupID = ref(0), busy = ref(false), interfaces = ref('')
const installDialog = ref(false), installCommand = ref(''), installExisting = ref(false), installIsGroup = ref(false)
async function installation(id: number) { await act(async () => { const data = await api<{command: string; existing_node: boolean}>(`admin/nodes/${id}/install-command`, 'POST', {}); installCommand.value = data.command; installExisting.value = data.existing_node; installIsGroup.value = false; installDialog.value = true }) }
async function groupInstallation(id: number) { await act(async () => { const data = await api<{command: string}>(`admin/node-groups/${id}/install-command`, 'POST', {}); installCommand.value = data.command; installExisting.value = false; installIsGroup.value = true; installDialog.value = true }) }
const dnsDialog = ref(false), dnsGroupID = ref(0), dnsGroupName = ref('')
const defaultDNS = (): GroupDNSConfig => ({ enabled: false, provider: 'cloudflare', record_name: '', domain: '', zone_id: '', token: '', secret_id: '', secret_key: '', region: 'cn-north-4', line: '默认', webhook_url: '', ipv4: true, ipv6: true, ttl: 60, offline_seconds: 20 })
const dnsForm = reactive<GroupDNSConfig>(defaultDNS())
const dnsStatus = ref<GroupDNSStatus | null>(null)
async function openGroupDNS(g: NodeGroup) {
  await act(async () => {
    const data = await api<{ config: GroupDNSConfig; status: GroupDNSStatus }>(`admin/node-groups/${g.id}/dns`)
    dnsGroupID.value = g.id
    dnsGroupName.value = g.name
    Object.assign(dnsForm, defaultDNS(), data.config, { token: '', secret_key: '' })
    dnsStatus.value = data.status || null
    dnsDialog.value = true
  })
}
async function saveGroupDNS() {
  await act(async () => {
    const data = await api<{ config: GroupDNSConfig; status: GroupDNSStatus }>(`admin/node-groups/${dnsGroupID.value}/dns`, 'PUT', dnsForm)
    Object.assign(dnsForm, defaultDNS(), data.config, { token: '', secret_key: '' })
    dnsStatus.value = data.status || null
    ElMessage.success('节点组 DNS 配置已保存')
  })
}
async function syncGroupDNSNow() {
  await act(async () => {
    const data = await api<{ config: GroupDNSConfig; status: GroupDNSStatus }>(`admin/node-groups/${dnsGroupID.value}/dns/sync`, 'POST', {})
    dnsStatus.value = data.status || null
    ElMessage.success('已触发 DNS 同步')
  })
}
async function copyInstall() { try { await copyText(installCommand.value); ElMessage.success('安装命令已复制') } catch { ElMessage.warning('复制失败，请手动选择复制') } }
const tuneDialog = ref(false), tuneLoading = ref(false), tuneError = ref(''), tuneVersion = ref('1.2.0'), tuneScriptURL = ref('')
const tuneMode = ref<'auto' | 'tcp' | 'udp'>('auto'), tuneDryRun = ref(false), tuneRestartAgent = ref(false), tuneRollback = ref(false), tuneUseWget = ref(false)
function shellSingleQuote(s: string): string { return "'" + s.replace(/'/g, "'\"'\"'") + "'" }
const tuneArgs = computed(() => {
  if (tuneRollback.value) return '--rollback'
  const parts = [`--mode=${tuneMode.value}`]
  if (tuneDryRun.value) parts.push('--dry-run')
  if (tuneRestartAgent.value) parts.push('--restart-agent')
  return parts.join(' ')
})
const tuneCommand = computed(() => {
  const url = tuneScriptURL.value || `${location.origin}/tune-network.sh`
  const q = shellSingleQuote(url)
  if (tuneUseWget.value) return `wget -qO- ${q} | sh -s -- ${tuneArgs.value}`
  return `curl -fsSL ${q} | sh -s -- ${tuneArgs.value}`
})
async function openNetworkTuning() {
  tuneDialog.value = true
  tuneLoading.value = true
  tuneError.value = ''
  try {
    const data = await api<{ version: string; script_url: string }>('admin/network-tuning')
    tuneVersion.value = data.version || '1.0.0'
    tuneScriptURL.value = data.script_url || `${location.origin}/tune-network.sh`
  } catch (e) {
    tuneScriptURL.value = `${location.origin}/tune-network.sh`
    tuneError.value = e instanceof Error ? `读取系统配置失败（已回退当前面板地址）：${e.message}` : '读取系统配置失败，已回退当前面板地址'
  } finally {
    tuneLoading.value = false
  }
}
async function copyTuneCommand() {
  try { await copyText(tuneCommand.value); ElMessage.success('一键调优命令已复制') } catch { ElMessage.warning('复制失败，请手动选择复制') }
}
async function copyToken(value:string) { try { await copyText(value);ElMessage.success('节点密钥已复制') } catch { ElMessage.warning('复制失败，请手动选择复制') } }
async function copyIP(label: string, value: string) { try { await copyText(value); ElMessage.success(`${label} 已复制`) } catch { ElMessage.warning('复制失败，请手动选择复制') } }
const groupKindLabels: Record<string, string> = { ingress: '入口负载组', egress: '出口负载组', hybrid: '混合组' }
const protocolModeLabels: Record<string, string> = { both: 'TCP + UDP', tcp_only: '仅转发 TCP', udp_only: '仅转发 UDP' }
const protocolModeShort: Record<string, string> = { both: 'TCP+UDP', tcp_only: '仅 TCP', udp_only: '仅 UDP' }
function resolveNodeMode(n?: { ingress_protocol_mode?: IngressProtocolMode; deny_tcp_ingress?: boolean; deny_udp_ingress_creation?: boolean } | null): IngressProtocolMode {
  if (n?.ingress_protocol_mode === 'tcp_only' || n?.ingress_protocol_mode === 'udp_only' || n?.ingress_protocol_mode === 'both') return n.ingress_protocol_mode
  if (n?.deny_tcp_ingress) return 'udp_only'
  if (n?.deny_udp_ingress_creation) return 'tcp_only'
  return 'both'
}
function nodeTunnelSummary(n: Node): string {
  if (!n.tunnel_exit_enabled) return '仅入口 / 直转'
  const tr = ({ raw_tcp: 'raw(tcp)', h2: 'h2', h3: 'HTTP/3', raw_udp: 'raw(udp)' } as Record<string, string>)[n.tunnel_transport] || n.tunnel_transport
  const sec = n.tunnel_security === 'tls' ? 'TLS' : n.tunnel_security === 'random' ? `全随机(${n.random?.cipher === 'aes-256-gcm' ? 'AES-256-GCM' : 'ChaCha20'})` : '不加密'
  return `${tr} · ${sec}`
}
function groupMemberRole(nodeID: number): string {
  return groupForm.members.find(m => m.node_id === nodeID)?.role || 'active'
}
function setGroupMemberRole(nodeID: number, role: string) {
  const m = groupForm.members.find(x => x.node_id === nodeID)
  if (m) m.role = role
  else groupForm.members.push({ node_id: nodeID, role, weight: 1 })
}
const securityAuditItems = computed(() => {
  const items: { level: 'warning' | 'info'; title: string; detail: string }[] = []
  if (plainAgentTransport.value) {
    items.push({ level: 'warning', title: '主控控制面仍为明文 HTTP', detail: '建议为面板配置 HTTPS 反向代理或公共 CA 证书，将节点控制连接平滑升级为 https://，隐藏控制端口特征。' })
  }
  const singleIngressGroups = props.groups.filter(g => g.enabled && g.group_kind === 'ingress' && (g.ingress_count || 0) < 2)
  if (singleIngressGroups.length) {
    items.push({ level: 'info', title: `${singleIngressGroups.length} 个入口负载组为单节点运行`, detail: `涉及：${singleIngressGroups.map(g => g.name).join('、')}。建议至少保持 2 台不同机房入口（或 1 主 + 1 热备），避免单点链路抖动。` })
  }
  const manualDNSGroups = props.groups.filter(g => g.enabled && g.group_kind === 'ingress' && !g.dns_enabled)
  if (manualDNSGroups.length) {
    items.push({ level: 'info', title: `${manualDNSGroups.length} 个入口负载组未开启 DNS 自动同步`, detail: `涉及：${manualDNSGroups.map(g => g.name).join('、')}。开启后支持节点离线/连通性异常自动摘除与热备入口顶上。` })
  }
  const plainExits = props.nodes.filter(n => n.enabled && n.tunnel_exit_enabled && n.tunnel_security === 'none')
  if (plainExits.length) {
    items.push({ level: 'warning', title: `${plainExits.length} 台出口节点隧道未开启加密`, detail: `涉及：${plainExits.map(n => n.name).join('、')}。建议在出口配置底部切换为 TLS 或全随机加密（x86 推荐 AES-256-GCM 硬件加速低 CPU）。` })
  }
  return items
})
const groupRules = ref<Rule[]>([])
const groupAdvanced = ref<string[]>([])
const groupFallbackRules = computed(() => groupRules.value.filter(r => r.ingress_group_id === groupID.value && r.protocol === 'tcp' && (r.sni_names?.length || 0) > 0))
const selectedGroupNodes = computed(() => groupForm.node_ids.map(id => props.nodes.find(n => n.id === id)).filter((n): n is Node => !!n))
const selectedUnmigratedRuleCount = computed(() => selectedGroupNodes.value.reduce((sum, n) => sum + (n.rule_count || 0), 0))
const editingNodeRuleCount = computed(() => props.nodes.find(n => n.id === editID.value)?.rule_count || 0)
const selectedNodeIngressGroups = computed(() => props.groups.filter(g => nodeForm.group_ids.includes(g.id) && g.group_kind !== 'egress'))
const managedIngressGroup = computed(() => props.groups.find(g => nodeForm.group_ids.includes(g.id) && g.group_kind === 'ingress') || null)
function isIPAddress(v?: string): boolean { const s = (v || '').trim(); return !s || /^\d+\.\d+\.\d+\.\d+$/.test(s) || s.includes(':') }
const protocolDialog=ref(false),securityDialog=ref(false),tlsInboundDialog=ref(false)
watch(nodeDialog,open=>{if(!open){protocolDialog.value=false;securityDialog.value=false;tlsInboundDialog.value=false}})
function protocolsSaved(config:NodeTransportInput){applyNodeTransport(nodeForm,config)}
function securitySaved(config:NodeSecurityInput){applyNodeSecurity(nodeForm,config)}
const defaults = (): NodeInput => ({mux:{enabled:false,max_connections:0,max_streams:128,idle_timeout_seconds:60},auto_firewall:false,bandwidth_up_mbps:0,bandwidth_down_mbps:0,brutal_enabled:false,client_tcp_brutal_enabled:false,ingress_multiplier:'1',egress_multiplier:'0',random:{cipher:'chacha20-poly1305',key:''},tls:tlsDefaults(), token:'', ingress_enabled:true, deny_tcp_ingress:false, deny_udp_ingress_creation:false, ingress_protocol_mode:'both', default_rule_balance:'least_traffic', apply_rule_balance:false, allow_direct:true, tunnel_exit_enabled:false, tunnel_protocol:'plain_tcp',tunnel_transport:'raw_tcp',tunnel_security:'none', tunnel_listen_host:'0.0.0.0', tunnel_listen_port:0, tunnel_public_host:'', allowed_ingress_ids:[], name: '', public_address: '', notes: '', enabled: true, group_ids: [], migrate_rules: false, listen_host: '0.0.0.0', port_min: 1024, port_max: 65535, max_connections: 10000, dial_timeout_seconds: 8, idle_timeout_seconds: 300, udp_idle_timeout_seconds:60, probe_interval_seconds: 5, disk_path: '/', network_interfaces: [] })
const allowedSNIText = ref('')
const nodeForm = reactive(defaults()), groupForm = reactive({ name: '', description: '', public_address: '', ingress_tls_port: 443, ingress_quic_hop_ports: '', auto_firewall: false, quic_obfs_mode: 'off' as QUICObfsMode, quic_obfs_key: '', probe_ban_threshold: 0, probe_ban_seconds: 600, ingress_protocol_mode: 'both' as IngressProtocolMode, default_rule_balance: 'least_traffic', apply_rule_balance: false, group_kind: 'ingress' as 'ingress' | 'egress' | 'hybrid', default_rule_id: 0, tls_inbound_only: true, allow_empty_sni: false, allowed_sni: [] as string[], grant_all_plans: true, migrate_rules: true, enabled: true, sort_order: 0, node_ids: [] as number[],members:[] as NodeGroupMember[],strategy:'least_connections',health_interval_seconds:5,health_failures:3,health_successes:2 })
function genGroupObfsKey() { groupForm.quic_obfs_key = randomSecureKey(28) }
function rotateGroupPort() {
  const next = randomHighPort()
  groupForm.ingress_tls_port = next
  if (groupForm.ingress_quic_hop_ports.trim()) {
    const hopSpan = Math.min(50, 65535 - next)
    if (hopSpan >= 10) groupForm.ingress_quic_hop_ports = `${next + 1}-${next + hopSpan}`
  }
  ElMessage.info(`已生成随机高位端口 ${next}${groupForm.auto_firewall ? '，保存后将自动同步放行防火墙' : '，保存后生效'}`)
}
async function copyGroupObfsKey() {
  if (!groupForm.quic_obfs_key) return
  try { await copyText(groupForm.quic_obfs_key); ElMessage.success('混淆密钥已复制') } catch { ElMessage.warning('复制失败，请手动复制') }
}
const agentFirewallCapCmd = `mkdir -p /etc/systemd/system/nekopass-agent.service.d && printf '[Service]\\nAmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN\\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN\\n' > /etc/systemd/system/nekopass-agent.service.d/firewall.conf && systemctl daemon-reload && systemctl restart nekopass-agent`
async function copyFirewallCapCmd() {
  try { await copyText(agentFirewallCapCmd); ElMessage.success('已复制 CAP_NET_ADMIN 最小授权命令，在存量节点以 root 执行即可开启自动热放行防火墙') } catch { ElMessage.warning('复制失败，请手动复制') }
}
function firewallBadge(n: Node): { text: string; cls: string; title: string; needCap?: boolean } | null {
  const st = n.firewall_status
  if (!n.effective_auto_firewall && (!st || !st.enabled || st.state === 'disabled')) return null
  if (!st || !st.state) return { text: '防火墙待同步', cls: 'subtle small', title: '等待节点升级至 v0.21.14+ 并回报同步状态' }
  if (st.state === 'synced') return { text: `防火墙已同步 (${st.backend || 'auto'})`, cls: 'success small', title: `已自动放行：${st.ports_summary || '无活跃端口'}` }
  if (st.state === 'unsupported') return { text: '防火墙需授权/手动放行', cls: 'update-available small', title: st.error || '当前节点不支持自动同步防火墙', needCap: (st.error || '').includes('CAP_NET_ADMIN') }
  if (st.state === 'error') return { text: '防火墙同步失败', cls: 'danger small', title: st.error || '防火墙同步出错' }
  return null
}
function editNode(n?: Node) { editID.value = n?.id || 0; for (const k of Object.keys(defaults()) as (keyof NodeInput)[]) (nodeForm as any)[k] = n ? JSON.parse(JSON.stringify(n[k]??defaults()[k])) : defaults()[k]; const mode = resolveNodeMode(n); nodeForm.ingress_protocol_mode = mode; nodeForm.deny_tcp_ingress = mode === 'udp_only'; nodeForm.deny_udp_ingress_creation = mode === 'tcp_only'; nodeForm.default_rule_balance = n?.default_rule_balance || 'least_traffic'; nodeForm.apply_rule_balance = false; nodeForm.migrate_rules = false; nodeForm.tls=tlsConfig(nodeForm.tls);nodeForm.group_ids = [...nodeForm.group_ids]; nodeForm.allowed_ingress_ids=[...(nodeForm.allowed_ingress_ids||[])]; nodeForm.network_interfaces = [...nodeForm.network_interfaces]; interfaces.value = nodeForm.network_interfaces.join('\n'); nodeDialog.value = true }
function editGroup(g?: NodeGroup) {
 groupID.value = g?.id || 0
 const allowed = [...(g?.allowed_sni || [])]
 let kind: 'ingress' | 'egress' | 'hybrid' = g?.group_kind || (g ? 'hybrid' : 'ingress')
 if (g && kind === 'hybrid' && (g.public_address || (g.ingress_tls_port || 0) > 0)) {
  const hasExitMember = (g.node_ids || []).some(id => props.nodes.find(n => n.id === id)?.tunnel_exit_enabled)
  if (!hasExitMember) kind = 'ingress'
 }
 Object.assign(groupForm, { name: g?.name || '', description: g?.description || '', public_address: g?.public_address || '', ingress_tls_port: g ? (g.ingress_tls_port || 0) : 443, ingress_quic_hop_ports: g?.ingress_quic_hop_ports || '', auto_firewall: Boolean(g?.auto_firewall), quic_obfs_mode: (g?.quic_obfs_mode || 'off') as QUICObfsMode, quic_obfs_key: g?.quic_obfs_key || '', probe_ban_threshold: g?.probe_ban_threshold || 0, probe_ban_seconds: g?.probe_ban_seconds || 600, ingress_protocol_mode: (g?.ingress_protocol_mode || 'both') as IngressProtocolMode, default_rule_balance: g?.default_rule_balance || 'least_traffic', apply_rule_balance: false, group_kind: kind, default_rule_id: g?.default_rule_id || 0, tls_inbound_only: g ? Boolean(g.tls_inbound_only) : true, allow_empty_sni: Boolean(g?.allow_empty_sni), allowed_sni: allowed, grant_all_plans: !g, migrate_rules: !g && kind !== 'egress', enabled: g?.enabled ?? true, sort_order: g?.sort_order || 0, node_ids: [...(g?.node_ids || [])],members:JSON.parse(JSON.stringify(g?.members||[])),strategy:g?.strategy==='manual'?'least_connections':g?.strategy||'least_connections',health_interval_seconds:g?.health_interval_seconds||5,health_failures:g?.health_failures||3,health_successes:g?.health_successes||2 })
 allowedSNIText.value = allowed.join('\n')
 groupAdvanced.value = []
 syncGroupMembers()
 groupDialog.value = true
 if (g?.id) { api<Rule[]>('rules').then(list => { groupRules.value = list || [] }).catch(() => { groupRules.value = [] }) } else { groupRules.value = [] }
}
function syncGroupMembers(){
 groupForm.members=groupForm.node_ids.map(node_id=>groupForm.members.find(m=>m.node_id===node_id)||{node_id,role:'active',weight:1})
 if(groupForm.group_kind!=='egress'&&!groupForm.public_address&&groupForm.node_ids.length){
  const domainNode=selectedGroupNodes.value.find(n=>n.public_address&&!isIPAddress(n.public_address))
  if(domainNode)groupForm.public_address=domainNode.public_address
 }
}
watch(()=>[...groupForm.node_ids],syncGroupMembers)
watch(()=>groupForm.group_kind,kind=>{if(kind==='ingress'&&!groupID.value&&groupForm.ingress_tls_port===0)groupForm.ingress_tls_port=443;if(kind==='egress')groupForm.migrate_rules=false})
async function act(f: () => Promise<void>) { busy.value = true; try { await f(); emit('refresh') } catch (e) { ElMessage.error((e as Error).message) } finally { busy.value = false } }
async function saveNode() {
 if (editID.value && !managedIngressGroup.value) {
  const existing = props.nodes.find(n => n.id === editID.value)
  const prevMode = resolveNodeMode(existing)
  const nextMode = resolveNodeMode(nodeForm)
  if (nextMode !== prevMode) {
   const affectedTCP = existing?.active_tcp_rule_count || 0
   const affectedUDP = existing?.active_udp_rule_count || 0
   if (nextMode === 'udp_only' && affectedTCP > 0) {
    try { await ElMessageBox.confirm(`本节点当前有 ${affectedTCP} 条启用中的 TCP 转发规则。切换为「仅转发 UDP」后，将在 3 秒内热停止全部 TCP 转发并关闭 TCP 监听端口，是否确认继续？`, '确认切换入站协议模式', { confirmButtonText: '确认切换', cancelButtonText: '取消', type: 'warning' }) } catch { return }
   } else if (nextMode === 'tcp_only' && affectedUDP > 0) {
    try { await ElMessageBox.confirm(`本节点当前有 ${affectedUDP} 条启用中的 UDP 转发规则。切换为「仅转发 TCP」后，将在 3 秒内热停止全部 UDP 与 QUIC 跳跃监听，是否确认继续？`, '确认切换入站协议模式', { confirmButtonText: '确认切换', cancelButtonText: '取消', type: 'warning' }) } catch { return }
   }
  }
 }
 await act(async()=>{
 nodeForm.network_interfaces=interfaces.value.split(/[,\s]+/).filter(Boolean)
 const creating=!editID.value
 const data=await api<{id:number;token:string;random?:{cipher:string;key:string};applied_rule_balance_count?:number}>(creating?'admin/nodes':`admin/nodes/${editID.value}`,creating?'POST':'PUT',nodeForm)
 editID.value=data.id;nodeForm.token=data.token;nodeForm.migrate_rules=false;nodeForm.apply_rule_balance=false;if(data.random)nodeForm.random={...data.random};
 const balTip=data.applied_rule_balance_count?`，已实时将 ${data.applied_rule_balance_count} 条关联规则切换为「${balanceStrategyInfo(nodeForm.default_rule_balance).shortLabel}」`:''
 ElMessage.success((creating?'节点已创建，密钥已填入下方':'节点配置已保存，密钥可在下方复制')+balTip)
}) }

async function saveGroup() {
 if (groupID.value && groupForm.group_kind !== 'egress') {
  const existing = props.groups.find(g => g.id === groupID.value)
  const prevMode = existing?.ingress_protocol_mode || 'both'
  const nextMode = groupForm.ingress_protocol_mode || 'both'
  if (nextMode !== prevMode) {
   const affectedTCP = existing?.active_tcp_rule_count || 0
   const affectedUDP = existing?.active_udp_rule_count || 0
   if (nextMode === 'udp_only' && affectedTCP > 0) {
    try { await ElMessageBox.confirm(`本入口负载组当前有 ${affectedTCP} 条启用中的 TCP 共享规则。切换为「仅转发 UDP」后，将在 3 秒内热停止组内全部入口机的 TCP 转发并关闭 TCP 端口，是否确认继续？`, '确认切换入站协议模式', { confirmButtonText: '确认切换', cancelButtonText: '取消', type: 'warning' }) } catch { return }
   } else if (nextMode === 'tcp_only' && affectedUDP > 0) {
    try { await ElMessageBox.confirm(`本入口负载组当前有 ${affectedUDP} 条启用中的 UDP 共享规则。切换为「仅转发 TCP」后，将在 3 秒内热停止组内全部入口机的 UDP 与 QUIC 跳跃监听，是否确认继续？`, '确认切换入站协议模式', { confirmButtonText: '确认切换', cancelButtonText: '取消', type: 'warning' }) } catch { return }
   }
  }
 }
 const wasCreating = !groupID.value
 const shouldOpenInstall = wasCreating && groupForm.group_kind === 'ingress' && groupForm.node_ids.length === 0
 let createdID = 0
 await act(async () => {
  groupForm.allowed_sni = allowedSNIText.value.split(/\r?\n/).map(v => v.trim()).filter(Boolean)
  if (!groupForm.default_rule_id) groupForm.allow_empty_sni = false
  const res = await api<{ id: number; migrated_count?: number; applied_rule_balance_count?: number }>(`admin/node-groups${groupID.value ? '/' + groupID.value : ''}`, groupID.value ? 'PUT' : 'POST', groupForm)
  createdID = res?.id || groupID.value
  groupDialog.value = false
  const parts: string[] = []
  if (res?.migrated_count && res.migrated_count > 0) parts.push(`已自动迁移 ${res.migrated_count} 条单机规则`)
  if (res?.applied_rule_balance_count && res.applied_rule_balance_count > 0) parts.push(`已将 ${res.applied_rule_balance_count} 条规则热切换为「${balanceStrategyInfo(groupForm.default_rule_balance).shortLabel}」`)
  ElMessage.success(parts.length ? `负载组已保存，${parts.join('，')}并实时同步至组内全部机器` : '节点组已保存')
 })
 if (shouldOpenInstall && createdID) {
  await groupInstallation(createdID)
 }
}
async function migrateGroupRules(g: NodeGroup) {
 try {
  await ElMessageBox.confirm(`将「${g.name}」组内成员机器上的 ${g.unmigrated_rule_count || 0} 条单机规则自动迁移至本入口负载组？迁移后规则 ID 与历史流量保持不变，组内全部在线入口机实时共享生效。`, '一键迁移单机规则', { confirmButtonText: '立即迁移', cancelButtonText: '取消' })
  await act(async () => {
   const res = await api<{ ok: boolean; migrated_count: number }>(`admin/node-groups/${g.id}/migrate-rules`, 'POST', {})
   ElMessage.success(`已成功迁移 ${res.migrated_count} 条规则至「${g.name}」，组内全部机器实时生效`)
  })
 } catch (e) { if (e instanceof Error) ElMessage.error(e.message) }
}
async function remove(kind: 'nodes' | 'node-groups', id: number) {
 try {
  await ElMessageBox.confirm(kind==='nodes'?'删除节点？请先停用节点，并迁移或删除仍使用它的转发规则。':'删除节点组？正在被套餐使用的组无法删除。','确认删除',{confirmButtonText:'删除',cancelButtonText:'取消'})
  busy.value=true
  try{await api(`admin/${kind}/${id}`,'DELETE',{})}
  catch(e){
   if(kind!=='nodes'||!(e instanceof APIError)||e.code!=='node_delete_confirmation_required')throw e
   busy.value=false
   await ElMessageBox.confirm('此节点有历史用量或额度授权。强制删除后，节点及密钥将被移除，历史账本仍保留；已下发但未归还的额度不会因删除返还。是否继续？','强制删除节点',{type:'warning',confirmButtonText:'确认强制删除',cancelButtonText:'取消'})
   busy.value=true
   await api(`admin/nodes/${id}?force=true`,'DELETE',{})
  }
  emit('refresh');ElMessage.success(kind==='nodes'?'节点已删除':'节点组已删除')
 }catch(e){if(e instanceof Error)ElMessage.error(e.message)}finally{busy.value=false}
}
</script>
<template>
 <section class="surface"><div class="section-header"><strong>{{view === 'groups' ? '节点组管理' : '节点管理'}}</strong><div class="admin-actions"><el-button v-if="view==='nodes' && selectedUpdatableNodes.length" type="warning" plain :loading="batchUpdating" @click="runBatchUpdate(selectedUpdatableNodes, '批量更新选中节点')">批量更新选中 ({{selectedUpdatableNodes.length}})</el-button><el-button v-if="outdatedOnlineNodes.length" type="warning" :loading="batchUpdating" @click="runBatchUpdate(outdatedOnlineNodes, '一键更新全部在线节点')">一键更新在线节点 ({{outdatedOnlineNodes.length}})</el-button><el-button :loading="checkingUpdate" @click="checkUpdates(false)">检查更新{{latestVersion ? ` · ${latestVersion}` : ''}}</el-button><el-button data-testid="open-network-tuning" @click="openNetworkTuning">一键网络调优</el-button><el-button @click="editGroup()"><Icon name="folder" />创建节点组</el-button><el-button type="primary" @click="editNode()"><Icon name="add" />添加节点</el-button></div></div><div class="section-body"><nav class="admin-resource-tabs"><a href="/admin/nodes" :class="{active:view==='nodes'}">节点列表</a><a href="/admin/node_groups" :class="{active:view==='groups'}">节点组</a></nav><el-alert v-if="plainAgentTransport" type="warning" show-icon :closable="false" class="security-banner" title="防扫描安全提醒：当前主控节点连接方式为明文 HTTP，公网控制端口易被扫描识别。建议在「系统设置 → 站点与连接」切换为 HTTPS（或通过 Nginx TLS 反代）以隐藏控制端口特征。" /><el-collapse v-if="securityAuditItems.length" class="guide-collapse"><el-collapse-item :title="`安全与高可用闭环自检（发现 ${securityAuditItems.length} 项可优化项 · 点击展开）`" name="security-audit"><div class="guide-body"><ul><li v-for="(item, idx) in securityAuditItems" :key="idx"><strong>{{ item.title }}：</strong>{{ item.detail }}</li></ul></div></el-collapse-item></el-collapse><div v-if="view==='nodes'"><p class="subtle management-intro">单节点列表用于管理已上线的入口/出口机器（单节点「安装命令」与机器一对一绑定，不可多台机器复用）。如需部署多入口集群（多台入口机共用同一入口域名并自动同步 DNS），请切换到「节点组」标签页，使用「组安装命令」批量对接多台机器。防 GFW 探测建议开启「仅允许共享 TLS 入站」，未携带授权白名单 SNI 的扫描将在握手首包静默丢弃。</p><p v-if="nodeScope" class="field-tip">仅显示已启用的离线节点 <el-button link type="primary" @click="clearNodeScope">显示全部节点</el-button></p><el-table :data="visibleNodes" empty-text="暂无节点" @selection-change="onNodeSelection"><el-table-column type="selection" width="44" /><el-table-column prop="name" label="名称" min-width="150" /><el-table-column prop="public_address" label="公网地址 / 实时双栈 IP" min-width="220"><template #default="{ row }"><div>{{ row.public_address || '未配置' }}</div><div v-if="row.reported_ipv4" class="subtle small ip-copy" @click="copyIP('IPv4', row.reported_ipv4)">v4: {{ row.reported_ipv4 }}</div><div v-if="row.reported_ipv6" class="subtle small ip-copy" @click="copyIP('IPv6', row.reported_ipv6)">v6: {{ row.reported_ipv6 }}</div></template></el-table-column><el-table-column label="节点组" min-width="200"><template #default="{ row }"><span v-if="!row.group_ids.length" class="subtle">未分组</span><el-tag v-for="id in row.group_ids" :key="id" class="group-chip">{{ groups.find(g => g.id === id)?.name || id }}</el-tag></template></el-table-column><el-table-column label="用途" width="165"><template #default="{ row }"><el-tag v-if="row.ingress_enabled" class="group-chip">入口</el-tag><el-tag v-if="row.ingress_enabled" size="small" class="group-chip" :type="resolveNodeMode(row)==='udp_only'?'warning':resolveNodeMode(row)==='tcp_only'?'info':'success'">{{ protocolModeShort[resolveNodeMode(row)] }}</el-tag><el-tag v-if="row.tunnel_exit_enabled" class="group-chip" type="success">出口</el-tag><span v-if="!row.ingress_enabled && !row.tunnel_exit_enabled" class="subtle">未启用</span></template></el-table-column><el-table-column label="状态" width="100"><template #default="{ row }">{{ !row.enabled ? '已停用' : row.online ? '在线' : '离线' }}</template></el-table-column><el-table-column label="配置同步" min-width="200"><template #default="{ row }"><div :class="{ danger: row.sync_error }">{{ row.sync_error || (row.applied_revision >= row.config_revision && row.applied_revision ? '已同步' : '等待同步') }}</div><div v-if="firewallBadge(row)" :class="firewallBadge(row)!.cls" :title="firewallBadge(row)!.title">{{ firewallBadge(row)!.text }}<span v-if="row.firewall_status?.state==='synced' && row.firewall_status?.ports_summary"> · {{ row.firewall_status.ports_summary }}</span> <el-button v-if="firewallBadge(row)!.needCap" link size="small" type="primary" @click="copyFirewallCapCmd">复制授权命令</el-button></div></template></el-table-column><el-table-column label="节点版本" min-width="175"><template #default="{row}"><div>{{row.agent_version || '未知版本'}}</div><small v-if="row.update_status && ['queued','running','failed','unconfirmed'].includes(row.update_status.state)" :class="{danger:row.update_status.state==='failed'}">{{updateStates[row.update_status.state]}} {{row.update_status.error}}</small><small v-else-if="!row.update_supported" class="subtle">需安装更新服务</small><small v-else-if="latestVersion && isNewerVersion(latestVersion, row.agent_version)" class="update-available">可更新 → {{latestVersion}}</small><small v-else-if="latestVersion" class="subtle">已是最新</small></template></el-table-column><el-table-column label="出口隧道 / 加密" min-width="195"><template #default="{row}"><div v-if="row.tunnel_exit_enabled"><el-tag size="small" :type="row.tunnel_security==='none'?'warning':'success'">{{ nodeTunnelSummary(row) }}</el-tag><div v-if="row.tunnel_security==='tls'" class="subtle small">{{row.tls_error || row.tls_status}}<span v-if="row.tls_not_after"> · {{new Date(row.tls_not_after).toLocaleDateString()}}</span></div></div><span v-else class="subtle">仅入口 / 直转</span></template></el-table-column><el-table-column prop="active_connections" label="转发连接" width="100" /><el-table-column label="操作" width="420"><template #default="{ row }"><el-button link type="primary" @click="installation(row.id)">安装命令</el-button><el-button link type="primary" @click="editNode(row)">编辑</el-button><el-button link type="primary" tag="a" :href="`/admin/nodes/${row.id}/ddns`">DDNS</el-button><el-button link type="primary" tag="a" :href="`/admin/nodes/${row.id}/ip-recovery`">自动换 IP</el-button><el-button link type="primary" :loading="updatingNode===row.id" :disabled="!row.online || isUpdating(row) || (!!latestVersion && !isNewerVersion(latestVersion, row.agent_version))" @click="updateNode(row)">{{ latestVersion && !isNewerVersion(latestVersion, row.agent_version) ? '已最新' : '更新' }}</el-button><el-button link type="danger" @click="remove('nodes', row.id)">删除</el-button></template></el-table-column></el-table></div><div v-else><p class="subtle management-intro"><strong>入口负载组（类 Nyanpass 设备组 · 防扫描多入口）使用指南：</strong>① 点击「创建节点组」输入组名（如 JS03 / UDP-OM），直接勾选现有机器并保持「自动迁移现有单机规则」开启，保存后原单机规则自动变为全组共享并秒级同步到所有组内机器；② 新机器扩容只需点击「组安装命令」并在任意多台新服务器以 root 运行，即可自动入组并同步全组规则；③ 客户端连接域名可在你自己的 DNS（如彩虹 DNS / Cloudflare）手动解析多台入口 IP，也可按需开启面板「DNS 同步」；④ <strong>防 GFW 探测与抗国内 UDP 丢包（TCP TLS + UDP QUIC 双协议）：</strong>共享主端口支持 TCP/TLS 与 UDP/QUIC（无混淆 Hysteria2 / TUIC）按伪装 SNI 白名单分流透传；海外入口可额外填写「QUIC 跳跃端口范围」（推荐 30–100 个，如 20531-20580），由 Agent 纯用户态托管并基于落地机 SCID/DCID 无感迁移不断流，任何扫裸 IP / 空 SNI / 未知域名 / 随机 UDP 包全部 0 回包静默丢弃。</p><el-collapse class="guide-collapse"><el-collapse-item title="海外入口 Hysteria2 抗国内 UDP 丢包与防扫描规范（设计思路 · 上手步骤 · 内核调优）" name="hy2-guide"><div class="guide-body"><p><strong>设计思路：</strong>把端口跳跃放在「国内客户端 → 海外入口机」这一最易被运营商 UDP QoS 丢包/限速的区段；Agent 纯用户态按需监听，绝不修改宿主机 iptables（避免规则残留劫持端口）。首包严格校验 QUIC Initial SNI 白名单，握手后自动捕获落地机明文 SCID，客户端跳端口或 NAT 换源端口时凭活跃 DCID 无感迁移，未知探测包一律 0 回包静默丢弃。</p><ul><li><strong>规范 1（跳跃端口数）：</strong>推荐 <strong>30–100 个</strong>（例如主端口 <code>20530</code> + 跳跃段 <code>20531-20580</code>，上限 200 个），既能打散运营商五元组 QoS，又避免开放上千个端口暴露扫描特征。</li><li><strong>规范 2（客户端参数）：</strong>客户端填写入口域名 + 主端口 <code>20530</code> + 跳跃端口 <code>20530-20580</code>，跳跃间隔推荐 <code>20s–40s</code>，上下行带宽按线路实测填写（避免过高触发运营商 UDP 丢包黑洞）。</li><li><strong>规范 3（SNI 与落地机）：</strong>伪装 SNI 严禁填写入口域名本身，建议使用主流大站域名（如 <code>updates.cdn-apple.com</code>）；海外落地机（如 v2node）保持干净单端口（如 <code>20501</code>）即可，无需在落地机叠加 iptables 跳跃规则。</li><li><strong>规范 4（一键熔断与内核调优）：</strong>可在入口负载组或单机编辑中随时切换「入站转发协议模式」（<code>TCP + UDP 全部转发</code> / <code>仅转发 TCP</code> / <code>仅转发 UDP</code>），<strong>3 秒内</strong>热更新生效并释放对应协议端口。建议在海外入口机开启 BBR 并扩大 UDP 缓冲：<code>sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216</code>。</li></ul></div></el-collapse-item><el-collapse-item title="入站转发协议模式（仅 TCP / 仅 UDP / 全部转发）选型建议与旧版节点兼容规范" name="protocol-mode-guide"><div class="guide-body"><p><strong>设计定位：</strong>每个单机入口或入口负载组均可按用途明确指定协议模式，入口负载组统一管控组内全部入口机，通过「组安装命令」新接入的机器会自动继承该组模式，避免多机轮询配置不一致。</p><ul><li><strong><code>TCP + UDP 全部转发</code>（默认 · 兼容全部存量节点）：</strong>同时允许 TCP/TLS 与 UDP/QUIC 入站转发，适合同端口混跑（如 443 同时转发 Reality/TLS + Hysteria2）；端口均为按需监听，没有启用对应协议规则时不会空开端口。</li><li><strong><code>仅转发 TCP</code>（推荐用于纯 VLESS / Trojan / Reality 入口组）：</strong>3 秒内热停止本机/本组全部 UDP 与 QUIC 跳跃监听并禁止新增 UDP 规则，对外彻底不暴露任何 UDP 端口。</li><li><strong><code>仅转发 UDP</code>（推荐用于纯 Hysteria2 / TUIC 抗扫描入口组）：</strong>3 秒内热停止本机/本组全部 TCP 与共享 TLS TCP 监听并禁止新增 TCP 规则，对外彻底不暴露 TCP 端口且不占用本机 443/TCP（注：彻底释放共享主端口 TCP 监听需节点升级至 <code>v0.21.8+</code>）。</li><li><strong>存量旧节点兼容性：</strong>所有既有 <code>v0.21.6</code> 及更早版本的 TCP 节点默认保持「TCP + UDP 全部转发」，<strong>零影响、无需强制升级</strong>，可继续稳定运行；以上模式仅约束入站，不影响节点作为出口使用。</li></ul></div></el-collapse-item></el-collapse><el-table :data="groups" empty-text="暂无节点组"><el-table-column label="名称" min-width="190"><template #default="{ row }">{{ row.name }} <el-tag size="small" class="group-chip" :type="row.group_kind==='egress'?'success':row.group_kind==='ingress'?'primary':'info'">{{ groupKindLabels[row.group_kind || 'hybrid'] || '混合组' }}</el-tag></template></el-table-column><el-table-column label="统一入口域名 / 防扫描端口" min-width="240"><template #default="{ row }"><div>{{ row.public_address || '手动解析 / 未填' }} <el-tag v-if="row.group_kind!=='egress'" size="small" class="group-chip" :type="row.ingress_protocol_mode==='udp_only'?'warning':row.ingress_protocol_mode==='tcp_only'?'info':'success'">{{ protocolModeLabels[row.ingress_protocol_mode || 'both'] }}</el-tag></div><div v-if="row.ingress_tls_port" class="subtle small">共享防扫描端口: {{ row.ingress_tls_port }}<span v-if="row.tls_inbound_only"> · 仅 TLS</span><span v-if="row.default_rule_id"> · 兜底 #{{ row.default_rule_id }}</span></div><div v-if="row.ingress_quic_hop_ports" class="subtle small">QUIC 跳跃: {{ row.ingress_quic_hop_ports }}</div><div v-if="row.auto_firewall || (row.quic_obfs_mode && row.quic_obfs_mode!=='off') || (row.probe_ban_threshold||0)>0" class="subtle small" style="display:flex;gap:4px;flex-wrap:wrap;margin-top:3px"><el-tag v-if="row.auto_firewall" size="small" type="success">自动放行防火墙</el-tag><el-tag v-if="row.quic_obfs_mode && row.quic_obfs_mode!=='off'" size="small" type="warning">Salamander {{ row.quic_obfs_mode==='required'?'强制':'兼容' }}</el-tag><el-tag v-if="(row.probe_ban_threshold||0)>0" size="small" type="info">探测黑洞 ≥{{ row.probe_ban_threshold }}/分</el-tag></div></template></el-table-column><el-table-column label="节点数" width="110"><template #default="{ row }">{{ row.node_ids.length }}<div v-if="row.ingress_count" class="subtle small">在线入口 {{ row.online_count || 0 }}/{{ row.ingress_count }}</div></template></el-table-column><el-table-column label="共享规则" width="120"><template #default="{ row }">{{ row.rule_count || 0 }} 条<div v-if="row.group_kind!=='egress' && (row.unmigrated_rule_count||0)>0" class="update-available small">待迁移 {{ row.unmigrated_rule_count }} 条</div></template></el-table-column><el-table-column label="DNS 自动同步" min-width="190"><template #default="{ row }"><span v-if="!row.dns_enabled" class="subtle">手动解析</span><div v-else :class="{ danger: row.dns_status?.state === 'error' }"><div>{{ row.dns_status?.state === 'ok' ? `自动 (${row.dns_status.online_nodes} 机 · A:${row.dns_status.ipv4?.length||0} AAAA:${row.dns_status.ipv6?.length||0})` : row.dns_status?.error || '待同步' }}</div><div v-if="row.dns_status?.standby_fallback" class="update-available small">已自动切入热备入口</div><div v-if="row.dns_status?.unhealthy_nodes" class="danger small">已摘除 {{ row.dns_status.unhealthy_nodes }} 台探测异常入口</div></div></template></el-table-column><el-table-column label="状态" width="76"><template #default="{ row }">{{ row.enabled ? '启用' : '停用' }}</template></el-table-column><el-table-column label="操作" width="350"><template #default="{ row }"><el-button v-if="row.group_kind!=='egress' && (row.unmigrated_rule_count||0)>0" link type="warning" @click="migrateGroupRules(row)">迁移单机规则 ({{ row.unmigrated_rule_count }})</el-button><el-button link type="primary" @click="groupInstallation(row.id)">组安装命令</el-button><el-button link type="primary" @click="openGroupDNS(row)">DNS 同步</el-button><el-button link type="primary" @click="editGroup(row)">编辑</el-button><el-button link type="danger" :disabled="row.plan_count > 0 || (row.rule_count || 0) > 0" @click="remove('node-groups', row.id)">删除</el-button></template></el-table-column></el-table></div></div></section>
 <el-dialog v-model="nodeDialog" :title="editID ? '编辑节点' : '添加节点'" width="700px" top="4vh" class="managed-form-dialog"><el-form label-position="top" @submit.prevent="saveNode"><div class="form-grid"><el-form-item label="节点名称"><el-input v-model="nodeForm.name" maxlength="80" /></el-form-item><el-form-item label="公网 IP / 域名"><el-input v-model="nodeForm.public_address" placeholder="用于转发入口地址" /></el-form-item></div><el-form-item label="节点密钥"><el-input v-model="nodeForm.token" placeholder="留空保存后自动生成"><template #append><el-button :disabled="!nodeForm.token" @click="copyToken(nodeForm.token)">复制</el-button></template></el-input><span class="field-tip">留空保存会生成新密钥；修改已安装节点的密钥后，还需更新节点端的 NEKOPASS_NODE_TOKEN 并重启服务。</span></el-form-item><el-form-item label="备注（仅管理员可见）"><el-input v-model="nodeForm.notes" type="textarea" :rows="2" /></el-form-item><el-form-item label="所属节点组"><el-select v-model="nodeForm.group_ids" multiple filterable><el-option v-for="g in groups" :key="g.id" :label="`${g.name} (${groupKindLabels[g.group_kind || 'hybrid'] || '混合组'})`" :value="g.id" /></el-select><div v-if="editID && editingNodeRuleCount > 0 && selectedNodeIngressGroups.length === 1" class="empty-sni-box"><el-checkbox v-model="nodeForm.migrate_rules">保存时自动将本机现有 {{ editingNodeRuleCount }} 条单机规则迁移至「{{ selectedNodeIngressGroups[0].name }}」（迁移后组内全部机器实时共享生效）</el-checkbox></div></el-form-item><div class="form-section-title">转发设置</div><div class="form-grid"><el-form-item label="监听地址"><el-input v-model="nodeForm.listen_host" placeholder="0.0.0.0 或 ::" /></el-form-item><el-form-item label="节点总连接数上限"><LimitInput v-model="nodeForm.max_connections" unit="条" :max="1000000" /></el-form-item><el-form-item label="可分配端口起始"><el-input-number v-model="nodeForm.port_min" :min="1024" :max="65535" /></el-form-item><el-form-item label="可分配端口结束"><el-input-number v-model="nodeForm.port_max" :min="nodeForm.port_min" :max="65535" /></el-form-item><el-form-item label="目标建连超时 / 秒"><el-input-number v-model="nodeForm.dial_timeout_seconds" :min="1" :max="120" /></el-form-item><el-form-item label="UDP 会话空闲超时 / 秒"><el-input-number v-model="nodeForm.udp_idle_timeout_seconds" :min="10" :max="3600" /></el-form-item><el-form-item label="空闲连接超时 / 秒"><el-input-number v-model="nodeForm.idle_timeout_seconds" :min="10" :max="86400" /></el-form-item></div><el-form-item label="默认规则负载均衡策略（多目标转发时生效 · 内置坏目标熔断）"><el-select v-model="nodeForm.default_rule_balance" data-testid="node-default-rule-balance"><el-option v-for="item in BALANCE_STRATEGIES" :key="item.value" :label="item.label" :value="item.value" /></el-select><div class="strategy-guide-card"><div><strong>运作方式：</strong>{{ balanceStrategyInfo(nodeForm.default_rule_balance).howItWorks }}</div><div><strong>推荐场景：</strong>{{ balanceStrategyInfo(nodeForm.default_rule_balance).recommendedFor }}</div></div><div v-if="editID" class="empty-sni-box"><el-checkbox v-model="nodeForm.apply_rule_balance">保存时一键应用到本节点关联的全部现有规则（3 秒内热生效）</el-checkbox></div></el-form-item><NodeConnectionFields :form="nodeForm" :nodes="nodes" :nodeID="editID" :managedIngressGroup="managedIngressGroup" @edit-transport="protocolDialog=true" @edit-security="securityDialog=true"><template #ingress-actions><el-form-item label="TLS 入站"><el-button :disabled="!editID" plain @click="tlsInboundDialog=true">编辑 TLS 入站</el-button></el-form-item></template></NodeConnectionFields><el-form-item label="自动同步宿主机防火墙放行端口（3 秒热更新）"><el-switch v-model="nodeForm.auto_firewall" data-testid="node-auto-firewall" /><span class="field-tip switch-hint">开启后，节点会在专属防火墙链（iptables / nftables / firewalld）中自动放行当前活跃监听的 TCP/UDP 主端口与 QUIC 跳跃端口段，并在修改或停用端口时自动回收旧规则（绝不改动 SSH 等原有宿主机规则；如云厂商外层有安全组，仍需在云控制台放行）。</span></el-form-item>
<div class="form-section-title">探针设置</div><div class="form-grid"><el-form-item label="采样间隔 / 秒"><el-input-number v-model="nodeForm.probe_interval_seconds" :min="2" :max="60" /></el-form-item><el-form-item label="磁盘监测路径"><el-input v-model="nodeForm.disk_path" placeholder="/" /></el-form-item></div><el-form-item label="统计网卡"><el-input v-model="interfaces" type="textarea" :rows="2" placeholder="留空自动选择默认路由网卡；手动填写时一行一个，如 eth0" /></el-form-item><el-form-item label="启用节点"><el-switch v-model="nodeForm.enabled" /><span class="field-tip switch-hint">停用会关闭该节点上的转发，保留主控连接和探针上报。</span></el-form-item></el-form><template #footer><el-button @click="nodeDialog = false">关闭</el-button><el-button type="primary" :loading="busy" @click="saveNode">保存并下发</el-button></template></el-dialog>
 <NodeSecurityDialog v-model="securityDialog" :initial="nodeForm" @saved="securitySaved"/>
 <TLSInboundsDialog v-model="tlsInboundDialog" :nodeID="editID" @saved="emit('refresh')" />
 <NodeProtocolsDialog v-model="protocolDialog" :initial="nodeForm" @saved="protocolsSaved" />
 <el-dialog v-model="groupDialog" :title="groupID ? '编辑节点组' : '创建节点组'" width="720px" top="4vh" class="managed-form-dialog"><el-form label-position="top">
  <el-form-item label="负载组类型"><el-radio-group v-model="groupForm.group_kind"><el-radio-button value="ingress">入口负载组（多入口共享规则 · 支持手动/自动多 IP 解析）</el-radio-button><el-radio-button value="egress">出口负载组（多出口分流容灾）</el-radio-button><el-radio-button v-if="groupForm.group_kind==='hybrid'" value="hybrid">混合组</el-radio-button></el-radio-group></el-form-item>
  <div class="form-grid"><el-form-item label="负载组名称"><el-input v-model="groupForm.name" placeholder="例如 JS03、jsp01" /></el-form-item><el-form-item v-if="groupForm.group_kind !== 'egress'" label="客户端连接域名（可选）"><el-input v-model="groupForm.public_address" placeholder="例如 aeosm.qnnn.link（可在彩虹 DNS 手动解析多 IP）" /></el-form-item></div>
  <el-form-item v-if="groupForm.group_kind !== 'egress'" label="入站转发协议模式（全组统一 · 新机自动继承）">
   <el-radio-group v-model="groupForm.ingress_protocol_mode" data-testid="group-ingress-protocol-mode">
    <el-radio-button value="both">TCP + UDP 全部转发（默认）</el-radio-button>
    <el-radio-button value="tcp_only">仅转发 TCP</el-radio-button>
    <el-radio-button value="udp_only">仅转发 UDP</el-radio-button>
   </el-radio-group>
   <span class="field-tip">{{ groupForm.ingress_protocol_mode === 'tcp_only' ? '纯 TCP 组（如 VLESS / Trojan / Reality）：保存后 3 秒内热关闭组内全部入口机的 UDP 与 QUIC 跳跃监听，禁止新增 UDP 规则，对外不暴露 UDP 端口。' : groupForm.ingress_protocol_mode === 'udp_only' ? '纯 UDP 组（如 Hysteria2 / TUIC 抗扫描）：保存后 3 秒内热关闭组内全部入口机的 TCP 与共享 TLS TCP 监听，禁止新增 TCP 规则，彻底不暴露 TCP 端口（组内新机自动继承）。' : '双栈全转发（默认，兼容全部旧节点）：同时允许 TCP/TLS 与 UDP/QUIC 转发，端口均按需监听，未建对应协议规则时不会暴露多余端口。' }}</span>
  </el-form-item>
  <el-form-item v-if="groupForm.group_kind !== 'egress'" label="全组默认规则负载均衡策略（新建规则自动继承 · 支持一键覆盖）">
   <el-select v-model="groupForm.default_rule_balance" data-testid="group-default-rule-balance">
    <el-option v-for="item in BALANCE_STRATEGIES" :key="item.value" :label="item.label" :value="item.value" />
   </el-select>
   <div class="strategy-guide-card">
    <div><strong>运作方式：</strong>{{ balanceStrategyInfo(groupForm.default_rule_balance).howItWorks }}</div>
    <div><strong>推荐场景：</strong>{{ balanceStrategyInfo(groupForm.default_rule_balance).recommendedFor }}</div>
   </div>
   <div v-if="groupID" class="empty-sni-box"><el-checkbox v-model="groupForm.apply_rule_balance">保存时一键应用到本组下全部现有规则并同步组内节点默认值（3 秒内热生效）</el-checkbox></div>
  </el-form-item>
  <div v-if="groupForm.group_kind !== 'egress'" class="form-grid"><el-form-item label="共享防扫描主端口（TCP TLS / UDP QUIC）"><div style="display:flex;gap:8px;width:100%"><el-input-number v-model="groupForm.ingress_tls_port" :min="0" :max="65535" style="flex:1" /><el-button plain size="small" data-testid="group-rotate-port" @click="rotateGroupPort">随机换端口</el-button></div><span class="field-tip">默认 443，同时支持 TCP/TLS 与 UDP/QUIC（Hysteria2 / TUIC）按伪装 SNI 白名单分流防探测；若端口受限，可点击「随机换端口」配合下方自动防火墙 3 秒热切换。</span></el-form-item><el-form-item v-if="groupForm.ingress_tls_port > 0" label="QUIC 跳跃端口范围（可选 · 抗国内 UDP 丢包）"><el-input v-model="groupForm.ingress_quic_hop_ports" :disabled="groupForm.ingress_protocol_mode==='tcp_only'" placeholder="例如 20531-20580（推荐 30–100 个，最多 200 个）" /><span class="field-tip">{{ groupForm.ingress_protocol_mode==='tcp_only' ? '当前为「仅转发 TCP」模式，QUIC/UDP 跳跃监听已自动停用；如需使用请切换为「仅转发 UDP」或「TCP + UDP 全部转发」。' : `支持 QUIC DCID 跨端口无感迁移并自动同步全组。客户端可填 ${groupForm.ingress_tls_port}${groupForm.ingress_quic_hop_ports ? ',' + groupForm.ingress_quic_hop_ports : ''}，跳跃间隔推荐 20–40 秒。` }}</span></el-form-item></div>
  <el-form-item v-if="groupForm.group_kind !== 'egress'" label="宿主机防火墙自动热放行（推荐开启 · 3 秒同步）">
   <el-switch v-model="groupForm.auto_firewall" data-testid="group-auto-firewall" />
   <span class="field-tip switch-hint">开启后，全组入口机在修改主端口或 QUIC 跳跃端口范围时 3 秒内自动在专属链（iptables / nftables / firewalld）热放行新端口并自动回收旧端口，零改动宿主机原有规则（注：云厂商外层安全组仍需放行对应端口池）。</span>
  </el-form-item>
  <div v-if="groupForm.group_kind !== 'egress' && groupForm.ingress_tls_port > 0 && groupForm.ingress_protocol_mode !== 'tcp_only'" class="hardening-card" style="margin-bottom:16px">
   <div class="hardening-card-title">QUIC 传输混淆加固（原生 Hysteria2 Salamander 入口解混淆 · 3 秒热下发）</div>
   <div class="form-grid">
    <el-form-item label="混淆模式" style="margin-bottom:8px">
     <el-select v-model="groupForm.quic_obfs_mode" data-testid="group-quic-obfs-mode">
      <el-option label="关闭（仅明文 QUIC）" value="off" />
      <el-option label="兼容双模（同时支持 Salamander 混淆与明文，推荐平滑迁移）" value="compat" />
      <el-option label="强制 Salamander 混淆（丢弃明文探测，最强抗识别）" value="required" />
     </el-select>
    </el-form-item>
    <el-form-item v-if="groupForm.quic_obfs_mode !== 'off'" label="Salamander 混淆密钥（4–128 字符）" style="margin-bottom:8px">
     <el-input v-model="groupForm.quic_obfs_key" data-testid="group-quic-obfs-key" placeholder="点击右侧自动生成高强度随机密钥">
      <template #append><el-button @click="genGroupObfsKey">随机生成</el-button><el-button :disabled="!groupForm.quic_obfs_key" @click="copyGroupObfsKey">复制</el-button></template>
     </el-input>
    </el-form-item>
   </div>
   <div class="field-tip" style="margin:0">开启后，客户端（Clash / sing-box / v2rayN / Shadowrocket）在 Hysteria2 配置中填入 <code>obfs: salamander</code> 与此处密钥，公网线路全程呈现随机字节流并完全隐藏 QUIC 头与明文 SNI；入口机内部高速解混淆后按 SNI 分流透传给现有落地机（<strong>落地机零改动</strong>），支持与 QUIC 端口跳跃叠加生效。建议先开「兼容双模」，全部客户端切完后再切「强制混淆」。</div>
  </div>
  <el-form-item v-if="groupForm.group_kind !== 'egress'" label="组内入口机器（可先留空，保存后直接复制组安装命令对接新机）"><el-select v-model="groupForm.node_ids" multiple filterable placeholder="选择现有机器加入本负载组，或留空后用安装命令对接新机"><el-option v-for="n in nodes" :key="n.id" :label="`${n.name}${n.reported_ipv4 ? ' · '+n.reported_ipv4 : ''}${n.reported_ipv6 ? ' · v6' : ''}${n.rule_count ? '（含 '+n.rule_count+' 条单机规则）' : ''}`" :value="n.id" /></el-select></el-form-item>
  <el-form-item v-else label="组内出口节点"><el-select v-model="groupForm.node_ids" multiple filterable><el-option v-for="n in nodes" :key="n.id" :label="`${n.name}${n.reported_ipv4 ? ' · '+n.reported_ipv4 : ''}`" :value="n.id" /></el-select></el-form-item>
  <el-form-item v-if="groupForm.group_kind !== 'egress' && groupForm.node_ids.length" label="规则自动迁移与同步">
   <el-checkbox v-model="groupForm.migrate_rules">将所选机器的现有单机规则迁移至本负载组<strong v-if="selectedUnmigratedRuleCount > 0">（检测到 {{ selectedUnmigratedRuleCount }} 条单机规则）</strong>，迁移后组内所有机器实时共享生效</el-checkbox>
   <span class="field-tip">编辑已有负载组时默认不勾选：若新加入的机器需保留其他端口的独立单机规则，保持不勾选即可直接加入并共享本组规则，避免不同端口重复 SNI 冲突；勾选迁移则会保留原规则 ID 与历史流量统计。</span>
  </el-form-item>
  <el-table v-if="groupForm.group_kind === 'ingress' && selectedGroupNodes.length" :data="selectedGroupNodes" class="group-members-table"><el-table-column prop="name" label="入口机器" min-width="140" /><el-table-column label="入口职责（主/热备）" width="160"><template #default="{row}"><el-select size="small" :model-value="groupMemberRole(row.id)" @update:model-value="setGroupMemberRole(row.id, $event)"><el-option label="主入口" value="active"/><el-option label="热备（平时隐身）" value="standby"/><el-option label="暂停参与" value="disabled"/></el-select></template></el-table-column><el-table-column label="状态" width="64"><template #default="{row}">{{ row.online ? '在线' : '离线' }}</template></el-table-column><el-table-column label="实时 IPv4（点击复制）" min-width="145"><template #default="{row}"><span v-if="row.reported_ipv4" class="ip-copy" @click="copyIP('IPv4', row.reported_ipv4)">{{ row.reported_ipv4 }}</span><span v-else class="subtle">待上报</span></template></el-table-column><el-table-column label="单机规则" width="80"><template #default="{row}">{{ row.rule_count || 0 }} 条</template></el-table-column></el-table>
  <p v-if="groupForm.group_kind === 'ingress' && selectedGroupNodes.length" class="field-tip">主/备容灾联动：主入口健康在线时，自动 DNS 仅发布主入口 IP（热备 IP 平时隐藏不暴露防提前扫描）；若全部主入口离线或「自动换 IP」连通性探测异常，系统自动摘除异常节点并把热备入口切入 DNS 顶上，主入口恢复后自动切回。</p>
  <template v-if="groupForm.group_kind !== 'ingress'">
  <el-form-item label="出口负载策略"><el-select v-model="groupForm.strategy" data-testid="egress-group-strategy"><el-option v-for="item in EGRESS_GROUP_STRATEGIES" :key="item.value" :label="item.label" :value="item.value"/></el-select><div class="strategy-guide-card"><div><strong>运作方式：</strong>{{ egressStrategyInfo(groupForm.strategy).howItWorks }}</div><div><strong>推荐场景：</strong>{{ egressStrategyInfo(groupForm.strategy).recommendedFor }}</div></div></el-form-item>
  <el-table v-if="groupForm.members.length" :data="groupForm.members" class="group-members-table"><el-table-column label="节点" min-width="150"><template #default="{row}">{{nodes.find(n=>n.id===row.node_id)?.name}}<small v-if="!nodes.find(n=>n.id===row.node_id)?.tunnel_exit_enabled" class="subtle"> · 未启用出口</small></template></el-table-column><el-table-column label="出口职责" width="170"><template #default="{row}"><el-select v-model="row.role"><el-option label="正常出口" value="active"/><el-option label="容灾备用" value="standby"/><el-option label="不参与出口转发" value="disabled"/></el-select></template></el-table-column><el-table-column label="权重" width="160"><template #default="{row}"><el-input-number v-model="row.weight" :min="1" :max="1000" :disabled="row.role==='disabled'"/></template></el-table-column></el-table>
  <p class="field-tip">所有正常出口不可用时才使用备用出口。职责只影响本组的出口调度，不改变套餐的节点访问权限。</p>
  <div class="group-health-fields"><el-form-item label="探测间隔（秒）"><el-input-number v-model="groupForm.health_interval_seconds" :min="2" :max="60"/></el-form-item><el-form-item label="连续失败次数"><el-input-number v-model="groupForm.health_failures" :min="1" :max="20"/></el-form-item><el-form-item label="连续恢复次数"><el-input-number v-model="groupForm.health_successes" :min="1" :max="20"/></el-form-item></div>
  </template>
  <el-collapse v-model="groupAdvanced" class="group-advanced-collapse">
   <el-collapse-item title="高级与防探测选项（默认已开启严格防扫描，一般无需修改）" name="advanced">
    <el-form-item v-if="groupForm.group_kind !== 'egress' && groupForm.ingress_tls_port > 0" label="主动探测源 IP 自动静默黑洞（防扫描与回放探测）">
     <div class="form-grid" style="width:100%">
      <el-form-item label="触发阈值（次/分钟，0 关闭，推荐 6–10）" style="margin-bottom:0"><el-input-number v-model="groupForm.probe_ban_threshold" :min="0" :max="100" /></el-form-item>
      <el-form-item label="静默封禁时长（秒，默认 600）" style="margin-bottom:0"><el-input-number v-model="groupForm.probe_ban_seconds" :min="60" :max="86400" /></el-form-item>
     </div>
     <span class="field-tip">同一来源 IP 在 60 秒内连续触发未授权 SNI、畸形握手或错误 Salamander 密钥达阈值后，入口机在内存自动静默拉黑该 IP（0 回包、0 解密开销），不影响正常白名单用户。</span>
    </el-form-item>
    <el-form-item v-if="groupForm.group_kind !== 'egress' && groupForm.ingress_tls_port > 0" label="防扫描端口策略"><el-checkbox v-model="groupForm.tls_inbound_only">强制仅允许共享 TLS SNI 入站（禁止组内节点开启裸 TCP 端口，防全端口扫描）</el-checkbox><span class="field-tip">默认开启：入口机仅监听共享 TLS 端口，未携带已授权规则 SNI 的扫描探测在首包静默丢弃。</span></el-form-item>
    <el-form-item v-if="groupForm.group_kind !== 'egress' && groupForm.ingress_tls_port > 0" label="额外限制允许的 SNI 域名白名单（可选，一行一个）"><el-input v-model="allowedSNIText" type="textarea" :rows="2" placeholder="留空表示严格按本组已建规则的 SNI 放行；可填写如 example.com 或 .example.com 进一步收窄准入范围" /></el-form-item>
    <el-form-item v-if="groupForm.group_kind !== 'egress' && groupID && groupForm.ingress_tls_port > 0" label="共享 TLS 默认兜底规则（防 GFW 扫描强烈建议保持不设置）"><el-select v-model="groupForm.default_rule_id" clearable placeholder="不设置（推荐：严格按规则 SNI 匹配防扫描）"><el-option :value="0" label="不设置（推荐：拒绝所有未知探测）" /><el-option v-for="r in groupFallbackRules" :key="r.id" :label="`#${r.id} ${r.name || r.targets[0]} (SNI: ${(r.sni_names||[]).join(', ')})`" :value="r.id" /></el-select><div v-if="groupForm.default_rule_id" class="empty-sni-box"><el-checkbox v-model="groupForm.allow_empty_sni">允许空 SNI 裸 IP 连接落入兜底规则（高风险，防扫描建议关闭）</el-checkbox></div></el-form-item>
    <el-form-item label="说明"><el-input v-model="groupForm.description" type="textarea" :rows="2" /></el-form-item>
    <div class="form-grid"><el-form-item label="显示顺序"><el-input-number v-model="groupForm.sort_order" /></el-form-item><el-form-item label="启用节点组"><el-switch v-model="groupForm.enabled" /></el-form-item></div>
    <el-form-item v-if="!groupID" label="自动关联套餐与用户"><el-switch v-model="groupForm.grant_all_plans" /><span class="field-tip switch-hint">默认开启：创建后自动加入所有已启用套餐及对应用户。</span></el-form-item>
   </el-collapse-item>
  </el-collapse>
 </el-form><template #footer><el-button @click="groupDialog = false">取消</el-button><el-button type="primary" :loading="busy" @click="saveGroup">{{ !groupID && groupForm.group_kind === 'ingress' && !groupForm.node_ids.length ? '创建并获取组安装命令' : '保存节点组' }}</el-button></template></el-dialog>
 
<el-dialog v-model="installDialog" :title="installIsGroup ? '节点组一键多机安装命令' : '节点一键安装命令'" width="780px" @closed="installCommand=''; installIsGroup=false">
 <p v-if="installIsGroup">在多台入口服务器上分别以 root 运行同一条命令，每台机器会自动向面板注册独立节点身份并加入当前节点组，同步全部组规则。</p>
 <p v-else>在节点服务器上以 root 运行。命令已包含面板地址、主控端口、此节点密钥和连接方式。</p>
 <p v-if="installExisting" class="field-tip">重复执行会覆盖程序和连接配置，连接信息不变时保留原状态。服务器完全重建后，可使用原密钥恢复此节点；旧服务器应已离线，主控与节点均需支持状态恢复。无法确认用量的旧流量授权会按已消耗处理。</p>
 <p v-else-if="installIsGroup" class="field-tip">安装凭证有效期 24 小时，可重复在多台新服务器执行；在已有节点重复执行会自动幂等升级。</p>
 <p v-else class="field-tip">wget 下载脚本后由 bash 执行；命令可重复使用，更换节点密钥后重新复制。</p>
 <el-input :model-value="installCommand" type="textarea" :rows="6" readonly class="install-command" />
 <p class="field-tip">下载源、版本、主控地址和连接方式来自 <a class="text-link" href="/admin/settings">系统设置</a>。管理 API 密钥不会下发到节点。</p>
 <template #footer><el-button @click="installDialog=false">关闭</el-button><el-button type="primary" @click="copyInstall">复制安装命令</el-button></template>
 </el-dialog>
 <el-dialog v-model="tuneDialog" :title="`一键自适应 TCP / UDP 网络调优 (v${tuneVersion})`" width="780px" top="4vh" class="managed-form-dialog">
  <el-alert v-if="tuneError" type="warning" show-icon :closable="false" class="security-banner" :title="tuneError" />
  <p class="subtle management-intro"><strong>功能介绍：</strong>面向入口机、中转机与落地机的自适应 Linux 内核网络加速脚本（兼容 Debian/Ubuntu/CentOS systemd 与 Alpine Linux OpenRC）。脚本会自动探测服务器内存、CPU 核数、内核版本、虚拟化类型（KVM/物理机/容器）与默认公网网卡，按四档内存策略精准下发 <code>BBR + FQ (flow_limit=2048)</code>、自适应 TCP/UDP 缓冲区、关闭空闲慢启动、解除高 RTT 代理 <code>app_limited</code> 锁速、禁用高丢包 <code>mtu_probing</code> 防 MSS 崩塌及高并发软中断预算；修改前自动备份并清理冲突配置，默认<strong>零中断热生效</strong>，随时支持一键无损回滚。</p>
  <el-form label-position="top" v-loading="tuneLoading">
   <el-form-item label="选择调优模式">
    <el-radio-group v-model="tuneMode" :disabled="tuneRollback" data-testid="tune-mode-group">
     <el-radio-button value="auto">自适应 TCP + UDP（默认推荐）</el-radio-button>
     <el-radio-button value="tcp">仅优化 TCP（高并发 / 防晚高峰抖动）</el-radio-button>
     <el-radio-button value="udp">仅优化 UDP / QUIC（防丢包 / 降 CPU）</el-radio-button>
    </el-radio-group>
    <span class="field-tip">{{ tuneRollback ? '当前已切换为「一键回滚模式」，将在目标机器上恢复最近一次调优前的 sysctl / qdisc / systemd 备份配置。' : tuneMode === 'tcp' ? '专注高 RTT / 抗丢包 TCP 转发加速：启用 BBR + 网卡实时 fq (flow_limit=2048)，保持 tcp_notsent_lowat 不限以彻底解除高 RTT 视频流 BBR app_limited 锁速，关闭 tcp_mtu_probing/autocorking/ecn 防止高丢包线路 MSS 崩塌，并关闭空闲慢启动。' : tuneMode === 'udp' ? '专注 UDP / QUIC（Hysteria2 / TUIC）大吞吐与低 CPU：按内存分档拉大 rmem/wmem/optmem 与 udp_rmem_min，增大 netdev_budget 降低高流量软中断 CPU 占用，并优化 conntrack UDP 超时回收。' : '全栈均衡模式：同时应用高 RTT TCP 加速与 UDP/QUIC 高并发优化，适合同时承载 TCP 与 UDP 转发或暂不确定协议侧重的机器。' }}</span>
   </el-form-item>
   <el-form-item label="执行选项">
    <div class="tune-options">
     <el-checkbox v-model="tuneDryRun" :disabled="tuneRollback">仅检测预览参数（<code>--dry-run</code>，只打印推荐档位与参数，不修改系统）</el-checkbox>
     <el-checkbox v-model="tuneRestartAgent" :disabled="tuneRollback || tuneDryRun">调优后立即重启 <code>nekopass-agent</code> 以生效 FD 1048576 与 Nice=-5（默认不勾选，保证现网连接零中断）</el-checkbox>
     <el-checkbox v-model="tuneRollback">切换为一键回滚命令（<code>--rollback</code>，恢复调优前备份并移除调优文件）</el-checkbox>
     <el-checkbox v-model="tuneUseWget">使用 <code>wget</code> 替代 <code>curl</code>（适用于未预装 curl 的精简系统）</el-checkbox>
    </div>
   </el-form-item>
   <el-form-item label="在目标 Linux 服务器以 root 执行以下一键命令">
    <el-input :model-value="tuneCommand" type="textarea" :rows="3" readonly class="install-command" data-testid="tune-command-output" />
    <span class="field-tip">脚本直接由本面板 <code>{{ tuneScriptURL || '/tune-network.sh' }}</code> 提供，无需依赖外部下载源。执行结束后会输出「调优前后核心指标对比表」和备份目录路径。</span>
   </el-form-item>
  </el-form>
  <el-collapse class="guide-collapse">
   <el-collapse-item title="使用方法、四档内存自适应策略与安全说明（点击展开）" name="tune-guide">
    <div class="guide-body">
     <p><strong>上手步骤：</strong>① 选择最匹配该机器用途的模式（纯 TCP 入口选「仅优化 TCP」，纯 Hysteria2 入口选「仅优化 UDP / QUIC」，通用选「自适应 TCP + UDP」）；② 首次使用可先勾选 <code>--dry-run</code> 预览档位与参数；③ 取消 <code>--dry-run</code> 复制命令在目标机以 <code>root</code> 粘贴回车即可，1–2 秒完成且<strong>不中断当前在线转发连接</strong>。</p>
     <ul>
      <li><strong>四档内存自适应（防小内存机 OOM、大内存机跑不满）：</strong><code>≤512MB</code> 微型安全档（8MB 上限 / 65K conntrack）· <code>513MB–1.2GB</code> 轻量性能档（16MB 上限 / 131K conntrack）· <code>1.2GB–4GB</code> 均衡加速档（32MB 上限 / 262K conntrack）· <code>&gt;4GB</code> 高吞吐旗舰档（64MB 上限 / 524K conntrack）。</li>
      <li><strong>网卡实时队列 + 重启持久化：</strong>除写入 <code>/etc/sysctl.d/99-zz-nekopass-net-tune.conf</code> 外，脚本会直接通过 <code>tc qdisc replace</code> 对默认公网网卡实时生效 <code>fq</code>，并注册轻量 <code>nekopass-qdisc.service</code> 防止重启后被系统默认镜像重置为 <code>fq_codel</code>。</li>
      <li><strong>安全容错与一键回滚：</strong>自动识别 OpenVZ / LXC 等容器环境，内核不支持的参数自动跳过不报错；自动限制 <code>journald</code> 日志体积上限为 64MB 防止撑满小硬盘；若需还原，勾选「切换为一键回滚命令」执行即可彻底恢复。</li>
     </ul>
    </div>
   </el-collapse-item>
  </el-collapse>
  <template #footer>
   <el-button @click="tuneDialog=false">关闭</el-button>
   <el-button tag="a" :href="tuneScriptURL || '/tune-network.sh'" download="nekopass-tune-network.sh">下载脚本 (.sh)</el-button>
   <el-button type="primary" @click="copyTuneCommand">复制一键命令</el-button>
  </template>
 </el-dialog>
 <el-dialog v-model="dnsDialog" :title="`节点组 DNS 多 IP 同步 · ${dnsGroupName}`" width="660px" top="4vh" class="managed-form-dialog">
  <el-form label-position="top">
   <el-form-item label="启用自动同步"><el-switch v-model="dnsForm.enabled" /><span class="field-tip switch-hint">每 30 秒自动汇总组内在线入口 IP 同步到 DNS，节点离线超过阈值自动摘除（全离线时保护不清空）。</span></el-form-item>
   <div class="form-grid">
    <el-form-item label="DNS 服务商"><el-select v-model="dnsForm.provider"><el-option label="Cloudflare" value="cloudflare" /><el-option label="腾讯云 DNSPod" value="dnspod" /><el-option label="华为云 DNS" value="huaweicloud" /><el-option label="Webhook（兼容彩虹 DNS 等桥接）" value="webhook" /></el-select></el-form-item>
    <el-form-item label="解析域名（完整记录名）"><el-input v-model="dnsForm.record_name" placeholder="例如 entry.example.com" /></el-form-item>
   </div>
   <div v-if="dnsForm.provider==='cloudflare'" class="form-grid">
    <el-form-item label="Cloudflare Zone ID"><el-input v-model="dnsForm.zone_id" /></el-form-item>
    <el-form-item :label="dnsForm.has_token ? 'API Token（留空保持不变）' : 'API Token'"><el-input v-model="dnsForm.token" type="password" show-password /></el-form-item>
   </div>
   <template v-else-if="dnsForm.provider==='dnspod'">
    <div class="form-grid">
     <el-form-item label="主域名（Domain）"><el-input v-model="dnsForm.domain" placeholder="例如 example.com" /></el-form-item>
     <el-form-item label="解析线路"><el-input v-model="dnsForm.line" placeholder="默认" /></el-form-item>
    </div>
    <div class="form-grid">
     <el-form-item label="SecretId"><el-input v-model="dnsForm.secret_id" /></el-form-item>
     <el-form-item :label="dnsForm.has_secret_key ? 'SecretKey（留空保持不变）' : 'SecretKey'"><el-input v-model="dnsForm.secret_key" type="password" show-password /></el-form-item>
    </div>
   </template>
   <template v-else-if="dnsForm.provider==='huaweicloud'">
    <div class="form-grid">
     <el-form-item label="Zone ID"><el-input v-model="dnsForm.zone_id" /></el-form-item>
     <el-form-item label="区域（Region）"><el-input v-model="dnsForm.region" placeholder="cn-north-4" /></el-form-item>
    </div>
    <div class="form-grid">
     <el-form-item label="Access Key (AK)"><el-input v-model="dnsForm.secret_id" /></el-form-item>
     <el-form-item :label="dnsForm.has_secret_key ? 'Secret Key (SK)（留空保持不变）' : 'Secret Key (SK)'"><el-input v-model="dnsForm.secret_key" type="password" show-password /></el-form-item>
    </div>
   </template>
   <template v-else-if="dnsForm.provider==='webhook'">
    <div class="form-grid">
     <el-form-item label="Webhook 回调地址"><el-input v-model="dnsForm.webhook_url" placeholder="https://dns.example.com/api/group-sync" /></el-form-item>
     <el-form-item :label="dnsForm.has_token ? 'Bearer Token（可选，留空保持不变）' : 'Bearer Token（可选）'"><el-input v-model="dnsForm.token" type="password" show-password /></el-form-item>
    </div>
   </template>
   <div class="form-grid">
    <el-form-item label="记录类型"><el-checkbox v-model="dnsForm.ipv4">A (IPv4)</el-checkbox><el-checkbox v-model="dnsForm.ipv6">AAAA (IPv6)</el-checkbox></el-form-item>
    <el-form-item label="TTL / 离线摘除阈值（秒）"><div class="form-grid"><el-input-number v-model="dnsForm.ttl" :min="1" :max="86400" /><el-input-number v-model="dnsForm.offline_seconds" :min="10" :max="3600" /></div></el-form-item>
   </div>
   <div v-if="dnsStatus?.state" class="field-tip">上次同步状态：<strong>{{ dnsStatus.state }}</strong><span v-if="dnsStatus.error"> · {{ dnsStatus.error }}</span><span v-if="dnsStatus.ipv4?.length"> · IPv4 (A): {{ dnsStatus.ipv4.join(', ') }}</span><span v-if="dnsStatus.ipv6?.length"> · IPv6 (AAAA): {{ dnsStatus.ipv6.join(', ') }}</span></div>
  </el-form>
  <template #footer><el-button @click="dnsDialog=false">关闭</el-button><el-button :loading="busy" @click="syncGroupDNSNow">立即同步</el-button><el-button type="primary" :loading="busy" @click="saveGroupDNS">保存配置</el-button></template>
 </el-dialog>
</template>

<style scoped>
.group-health-fields{display:flex;gap:14px;flex-wrap:wrap;margin-top:18px}.group-members-table{margin-top:6px}.group-advanced-collapse{margin-top:16px}.ip-copy{cursor:pointer}.ip-copy:hover{text-decoration:underline}.security-banner{margin-bottom:14px}.update-available{color:#d97706;font-weight:600}.empty-sni-box{margin-top:8px}.guide-collapse{margin:0 0 14px}.guide-body{font-size:13px;line-height:1.65;color:var(--el-text-color-regular)}.guide-body p{margin:0 0 8px}.guide-body ul{margin:0;padding-left:18px}.guide-body li{margin-bottom:4px}.guide-body code{padding:1px 5px;border-radius:4px;background:var(--el-fill-color-light);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}.tune-options{display:flex;flex-direction:column;gap:6px}.strategy-guide-card{margin-top:6px;padding:8px 10px;border-radius:6px;background:var(--el-fill-color-light);font-size:12px;line-height:1.55;color:var(--el-text-color-regular);width:100%}
</style>
