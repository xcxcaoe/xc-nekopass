<script setup lang="ts">
import { copyText } from './clipboard'
import { computed, reactive, ref, watch } from 'vue'
import { ElMessage, ElMessageBox } from 'element-plus'
import Icon from './Icon.vue'
import RuleBatchDialog from './RuleBatchDialog.vue'
import EgressSelect from './EgressSelect.vue'
import {egressValue,splitEgress,egressChoices} from './egress-options'
import type {RuleEgressGroup,RuleIngressGroup} from './api'
import { encodeNyanpassRules, parseRuleImport, prepareRuleImport } from './rule-transfer'
import { BALANCE_STRATEGIES, balanceStrategyInfo } from './balance-strategies'
import { buildFirewallGuidance, buildHysteriaClientSummary, targetHealthReason, targetHealthShortLabel, tlsWarningAdvice, tlsWarningLabel, type TargetCheckResult, type TargetHealthItem } from './target-health'
import { api as callAPI, bytes, address, quotaText, limitText, type Me, type User, type RuleNode, type Rule, type RuleInput, type Group, type TLSInboundChoice, type RuleBatchPatch } from './api'
const props = defineProps<{ me: Me; users: User[]; nodes: RuleNode[]; rules: Rule[]; managedUser?: User }>()
const emit = defineEmits<{ refresh: [] }>()
const protocolText = (value?: string) => value === 'tls_h3' ? 'HTTP/3 + TLS' : value === 'random_udp' ? 'raw(udp) + 全随机加密' : value === 'random_tcp' ? 'raw(tcp) + 全随机加密' : value === 'random_h2' ? 'h2 + 全随机加密' : value === 'dtls_udp' ? 'raw(udp) + TLS' : value === 'plain_udp' ? 'raw(udp) + 不加密' : value === 'tls_h2' ? 'h2 + TLS' : value === 'plain_h2' ? 'h2 + 不加密' : value === 'tls_tcp' ? 'raw(tcp) + TLS' : value === 'plain_tcp' ? 'raw(tcp) + 不加密' : '节点中转'
const actorID = computed(() => props.managedUser?.id || props.me.id)
async function api<T>(path: string, method = 'GET', body?: unknown): Promise<T> { return callAPI<T>(props.managedUser ? `admin/users/${props.managedUser.id}/${path}` : path, method, body) }

const owner = computed(() => actorID.value), group = ref(-1), query = ref(''), searching = ref(false), selected = ref<Rule[]>([]), busy = ref(false), page = ref(1), groups = ref<Group[]>([])
const ruleDialog = ref(false), editID = ref(0), targetText = ref(''), groupDialog = ref(false), importDialog = ref(false), importText = ref(''), batchDialog = ref(false), batchValue = ref(0), statsDialog = ref(false), details = ref<Rule | null>(null), advanced = ref<string[]>([])
const rowsPerPage = ref(20)
const ruleTable = ref<{ clearSelection: () => void }>()
const originDefaults=()=>({enabled:false,server_name:'',root_ca:'',alpn:[] as string[]})
const blank = (): RuleInput => ({tls_inbound_id:0,sni_names:[],tls_alpn:[],origin_tls:originDefaults(), protocol:'tcp', user_id: actorID.value, node_id: 0, ingress_group_id: 0, egress_node_id:0,egress_group_id:0, name: '', group_id: 0, listen_port: 0, targets: [], balance: 'least_traffic', speed_mbps: 0, ip_limit: 0, connection_limit: 0, proxy_accept: 'off', proxy_send: 'off', proxy_trusted_cidrs: [], enabled: true })
const form = reactive<RuleInput>(blank())
const inboundChoices=ref<TLSInboundChoice[]>([]),inboundMode=ref('plain'),sniText=ref(''),originALPN=ref('')
const availableInbounds=computed(()=>inboundChoices.value.filter(v=>v.node_id===form.node_id))
const selectedInbound=computed(()=>availableInbounds.value.find(v=>v.id===form.tls_inbound_id))
const selectedIngressGroup=computed(()=>ingressGroups.value.find(g=>g.id===form.ingress_group_id))
const hasIngress=computed(()=>!!form.node_id||!!form.ingress_group_id)
const selectedIngressValue=computed(()=>form.ingress_group_id?`group:${form.ingress_group_id}`:form.node_id?`node:${form.node_id}`:'')
async function loadInbounds(){inboundChoices.value=await api<TLSInboundChoice[]>('tls-inbounds')||[]}
function selectInboundMode(value:string){inboundMode.value=value;if(form.ingress_group_id){form.tls_inbound_id=0}else{form.tls_inbound_id=value==='tls'?availableInbounds.value[0]?.id||0:0};if(value==='tls'){form.listen_port=0;form.proxy_accept='off';form.origin_tls=originDefaults();form.tls_alpn=[]}else{sniText.value='';form.sni_names=[]}}

const exportDialog = ref(false), exportFormat = ref('nyanpass'), exportRows = ref<RuleInput[]>([])
const egressGroups=ref<RuleEgressGroup[]>([]), ingressGroups=ref<RuleIngressGroup[]>([])
const selectedEgress=computed({get:()=>egressValue(form.egress_node_id,form.egress_group_id),set:(v:string)=>Object.assign(form,splitEgress(v))})
const exitChoices=computed(()=>egressChoices(authorizedNodes.value,egressGroups.value,form.node_id,form.protocol||'tcp',selectedIngressGroup.value))
const importExitChoices=computed(()=>egressChoices(importAuthorizedNodes.value,egressGroups.value,importNodeID.value,'tcp'))
const importNodeID = ref(0), importEgressID = ref(0), importEgressGroupID=ref(0), importGroupID = ref(0), importRandomPorts = ref(false)
const importPreview = computed(() => {
  try { return { data: parseRuleImport(importText.value), error: '' } } catch (error) { return { data: null, error: (error as Error).message } }
})
const importAuthorizedNodes = computed(() => props.nodes.filter(n => policy.value?.node_ids.includes(n.id)))
const importIngressNodes = computed(() => importAuthorizedNodes.value.filter(n => n.ingress_enabled))
const importIngress = computed(() => importIngressNodes.value.find(n => n.id === importNodeID.value))
const importExitNodes = computed(() => importAuthorizedNodes.value.filter(n => n.id !== importNodeID.value && n.tunnel_exit_enabled && n.allowed_ingress_ids.includes(importNodeID.value)))
const importEgress=computed({get:()=>egressValue(importEgressID.value,importEgressGroupID.value),set:(v:string)=>{const x=splitEgress(v);importEgressID.value=x.egress_node_id;importEgressGroupID.value=x.egress_group_id}})
function selectImportIngress(id: number) { importNodeID.value = id; importEgress.value=importExitChoices.value[0]?.value||'node:0' }
function showImport() {
  if (!importIngress.value) selectImportIngress(importIngressNodes.value[0]?.id || 0)
  if (!ownGroups.value.some(g => g.id === importGroupID.value)) importGroupID.value = 0
  importDialog.value = true
}
const proxyVersions = reactive({ proxy_accept: 'v1', proxy_send: 'v1' })
function proxyToggle(field: 'proxy_accept' | 'proxy_send') {
  return computed({
    get: () => form[field] !== 'off',
    set: (enabled: boolean) => {
      if (form[field] !== 'off') proxyVersions[field] = form[field]
      form[field] = enabled ? proxyVersions[field] : 'off'
    }
  })
}
const proxyAcceptEnabled = proxyToggle('proxy_accept')
const proxySendEnabled = proxyToggle('proxy_send')
const groupForm = reactive({ name: '', user_id: owner.value || props.me.id })
const authorizedNodes = computed(() => props.nodes.filter(n => props.users.find(u => u.id === form.user_id)?.node_ids.includes(n.id)))
const eligibleNodes = computed(() => authorizedNodes.value.filter(n => n.ingress_enabled))
const egressOptions = computed(() => authorizedNodes.value.filter(n => n.id !== form.node_id && n.tunnel_exit_enabled && n.allowed_ingress_ids.includes(form.node_id)&&(!n.tunnel_protocol?.endsWith('_udp')||form.protocol==='udp')))
const selectedIngress = computed(() => eligibleNodes.value.find(n => n.id === form.node_id))
function udpIngressAllowed(nodeID:number){const node=eligibleNodes.value.find(n=>n.id===nodeID);const original=props.rules.find(r=>r.id===editID.value);return (!node?.deny_udp_ingress_creation&&node?.ingress_protocol_mode!=='tcp_only')||!!original&&original.node_id===nodeID&&original.protocol==='udp'}
function tcpIngressAllowed(nodeID:number){const node=eligibleNodes.value.find(n=>n.id===nodeID);const original=props.rules.find(r=>r.id===editID.value);return (!node?.deny_tcp_ingress&&node?.ingress_protocol_mode!=='udp_only')||!!original&&original.node_id===nodeID&&original.protocol==='tcp'}
function groupProtocolAllowed(g:RuleIngressGroup|undefined,protocol:'tcp'|'udp'){if(!g)return true;const original=props.rules.find(r=>r.id===editID.value);if(original&&original.ingress_group_id===g.id&&original.protocol===protocol)return true;if(protocol==='udp')return !g.deny_udp_ingress_creation&&g.ingress_protocol_mode!=='tcp_only';return !g.deny_tcp_ingress&&g.ingress_protocol_mode!=='udp_only'}
const currentTCPAllowed=computed(()=>form.ingress_group_id?groupProtocolAllowed(selectedIngressGroup.value,'tcp'):form.node_id?tcpIngressAllowed(form.node_id):true)
const currentUDPAllowed=computed(()=>form.ingress_group_id?groupProtocolAllowed(selectedIngressGroup.value,'udp'):form.node_id?udpIngressAllowed(form.node_id):true)
function ingressModeBadge(mode?:string,denyTCP?:boolean,denyUDP?:boolean){if(mode==='udp_only'||denyTCP)return ' · 仅 UDP';if(mode==='tcp_only'||denyUDP)return ' · 仅 TCP';return ''}
function selectIngress(value:string|number){
  if (typeof value === 'string' && value.startsWith('group:')) {
    form.ingress_group_id = Number(value.slice(6)) || 0
    form.node_id = 0
    form.tls_inbound_id = 0
    if (inboundMode.value === 'tls' && !selectedIngressGroup.value?.ingress_tls_port) inboundMode.value = 'plain'
    if (!editID.value) {
      if (selectedIngressGroup.value?.default_rule_balance) form.balance = selectedIngressGroup.value.default_rule_balance
      if (form.protocol === 'tcp' && !groupProtocolAllowed(selectedIngressGroup.value, 'tcp') && groupProtocolAllowed(selectedIngressGroup.value, 'udp')) form.protocol = 'udp'
      else if (form.protocol === 'udp' && !groupProtocolAllowed(selectedIngressGroup.value, 'udp') && groupProtocolAllowed(selectedIngressGroup.value, 'tcp')) form.protocol = 'tcp'
    }
  } else {
    const id = typeof value === 'string' ? Number(value.replace('node:', '')) || 0 : value
    form.ingress_group_id = 0
    form.node_id = id
    if (inboundMode.value === 'tls') form.tls_inbound_id = availableInbounds.value[0]?.id || 0
    if (!editID.value && id) {
      const node = eligibleNodes.value.find(n => n.id === id)
      if (node?.default_rule_balance) form.balance = node.default_rule_balance
      if (form.protocol === 'tcp' && !tcpIngressAllowed(id) && udpIngressAllowed(id)) form.protocol = 'udp'
      else if (form.protocol === 'udp' && !udpIngressAllowed(id) && tcpIngressAllowed(id)) form.protocol = 'tcp'
    }
  }
  selectedEgress.value = exitChoices.value[0]?.value || 'node:0'
}
const ownRules = computed(() => props.rules.filter(r => r.user_id === actorID.value))
const ownGroups = computed(() => groups.value.filter(g => g.user_id === actorID.value))
const sortKey = ref(''), sortOrder = ref(''), statusFilter = ref<string[]>([]), ingressFilter = ref('')
function ruleMatchesIngressFilter(r: Rule, filter: string): boolean {
  if (!filter) return true
  if (filter.startsWith('group:')) {
    const gid = Number(filter.slice(6)) || 0
    return r.ingress_group_id === gid
  }
  if (filter.startsWith('node:')) {
    const nid = Number(filter.slice(5)) || 0
    if (r.node_id === nid) return true
    if (r.ingress_group_id) {
      const grp = ingressGroups.value.find(g => g.id === r.ingress_group_id)
      if (grp?.node_ids?.includes(nid)) return true
    }
    return false
  }
  return true
}
const ingressGroupFilterOptions = computed(() => {
  const map = new Map<number, { id: number; name: string; address: string; count: number }>()
  for (const g of ingressGroups.value) {
    map.set(g.id, { id: g.id, name: g.name, address: g.public_address || '', count: 0 })
  }
  for (const r of ownRules.value) {
    if (r.ingress_group_id) {
      const item = map.get(r.ingress_group_id) || { id: r.ingress_group_id, name: r.ingress_group_name || r.node_name || `#${r.ingress_group_id}`, address: r.public_address || '', count: 0 }
      item.count++
      map.set(r.ingress_group_id, item)
    }
  }
  return Array.from(map.values())
})
const ingressNodeFilterOptions = computed(() => {
  const map = new Map<number, { id: number; name: string; address: string; count: number }>()
  for (const n of eligibleNodes.value) {
    map.set(n.id, { id: n.id, name: n.name, address: n.public_address || '', count: 0 })
  }
  for (const r of ownRules.value) {
    if (r.node_id && !map.has(r.node_id)) {
      map.set(r.node_id, { id: r.node_id, name: r.node_name || `#${r.node_id}`, address: r.public_address || '', count: 0 })
    }
  }
  for (const item of map.values()) {
    item.count = ownRules.value.filter(r => ruleMatchesIngressFilter(r, `node:${item.id}`)).length
  }
  return Array.from(map.values())
})
const filtered = computed(() => {
  const q = query.value.trim().toLowerCase()
  const rows = ownRules.value.filter(r =>
    (group.value === -1 || (r.group_id || 0) === group.value) &&
    ruleMatchesIngressFilter(r, ingressFilter.value) &&
    (!statusFilter.value.length || statusFilter.value.includes(r.status)) &&
    (!q || `${r.name} ${r.node_name} ${r.ingress_group_name || ''} ${r.public_address || ''} ${(r.sni_names || []).join(' ')} ${r.listen_port} ${r.targets.join(' ')} ${r.egress_node_name || ''} ${r.egress_group_name || ''} ${r.username}`.toLowerCase().includes(q))
  )
  if (sortOrder.value && ['name', 'node_name', 'traffic_bytes'].includes(sortKey.value)) { const key = sortKey.value as 'name' | 'node_name' | 'traffic_bytes'; rows.sort((a, b) => (key === 'traffic_bytes' ? Number(a[key]) - Number(b[key]) : String(a[key]).localeCompare(String(b[key]))) * (sortOrder.value === 'ascending' ? 1 : -1)) }
  return rows
})
function sortChanged(v: {prop: string; order: string}) { sortKey.value = v.prop; sortOrder.value = v.order }
function filterChanged(v: Record<string, string[]>) { statusFilter.value = v.status || [] }
const paged = computed(() => filtered.value.slice((page.value - 1) * rowsPerPage.value, page.value * rowsPerPage.value))
const policy = computed(() => props.managedUser || props.users.find(u => u.id === actorID.value))
const scopedUsers = computed(() => policy.value ? [policy.value] : [])
const totalUsed = computed(() => scopedUsers.value.reduce((n, u) => n + Number(u.traffic_bytes), 0))
const totalQuota = computed(() => scopedUsers.value.reduce((n, u) => n + Number(u.quota_bytes), 0))
const maxRules = computed(() => scopedUsers.value.reduce((n, u) => n + u.max_rules, 0))
const nodeAddress = (r: Rule) => address(r.public_address || r.node_name, r.listen_port)
const statusText: Record<string, string> = { bandwidth_required:'需配置节点带宽', tls_required:'需选择 TLS 入站',inbound_disabled:'TLS 入口停用',udp_disabled:'节点仅转发 TCP',tcp_disabled:'节点仅转发 UDP',proxy_untrusted: '未配置信任来源', upgrade_required: '节点需升级', no_plan: '未分配套餐', plan_disabled: '套餐停用', unauthorized: '无入口权限', active: '正常', target_degraded: '部分目标异常', target_unreachable: '目标不可达', disabled: '已暂停', user_disabled: '用户停用', expired: '已到期', quota_exhausted: '流量耗尽', offline: '节点离线', failed: '同步失败', pending: '待同步' }
function targetHealthOf(r: Rule, target: string): TargetHealthItem | undefined { return (r.target_health || []).find(h => h.target === target) }
function formatCheckedTime(value?: string): string { if (!value) return ''; const d = new Date(value); return Number.isNaN(d.getTime()) ? '' : d.toLocaleString() }
const targetChecking = ref(false), targetCheckError = ref(''), targetCheckResult = ref<TargetCheckResult | null>(null), targetCheckSig = ref('')
const detailChecking = ref(false), detailCheckError = ref(''), detailCheckResult = ref<TargetCheckResult | null>(null), showIngressFirewall = ref(false)
const formCheckSignature = computed(() => JSON.stringify({ p: form.protocol || 'tcp', m: inboundMode.value, n: form.node_id, ig: form.ingress_group_id || 0, en: form.egress_node_id, eg: form.egress_group_id || 0, t: targetText.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean) }))
const formFirewallGuidance = computed(() => buildFirewallGuidance(form.protocol, targetCheckResult.value?.results, { listenPort: form.listen_port || selectedInbound.value?.port || selectedIngressGroup.value?.ingress_tls_port || 0, quicHopPorts: selectedInbound.value?.quic_hop_ports || selectedIngressGroup.value?.ingress_quic_hop_ports || '' }))
const detailHealthItems = computed<TargetHealthItem[]>(() => {
  if (detailCheckResult.value?.results?.length) return detailCheckResult.value.results
  return details.value?.target_health || []
})
const detailFirewallGuidance = computed(() => buildFirewallGuidance(details.value?.protocol, detailHealthItems.value, { listenPort: details.value?.listen_port, quicHopPorts: details.value?.quic_hop_ports }))
const detailClientSnippet = computed(() => {
  const r = details.value
  if (!r || r.protocol !== 'udp') return ''
  const hasObfs = Boolean(r.quic_obfs_mode && r.quic_obfs_mode !== 'off' && r.quic_obfs_key)
  const hasHop = Boolean(r.quic_hop_ports)
  if (!hasObfs && !hasHop) return ''
  return buildHysteriaClientSummary({
    server: r.public_address || r.node_name,
    port: r.listen_port,
    hopPorts: r.quic_hop_ports,
    sni: r.sni_names?.[0] || '',
    obfsMode: r.quic_obfs_mode,
    obfsKey: r.quic_obfs_key
  })
})
watch(formCheckSignature, sig => { if (targetCheckSig.value && targetCheckSig.value !== sig) { targetCheckResult.value = null; targetCheckError.value = ''; targetCheckSig.value = '' } })
watch(() => details.value?.id, () => { detailCheckResult.value = null; detailCheckError.value = ''; showIngressFirewall.value = false })
async function copyFirewallCommand(cmd: string, label = '放行命令') { try { await copyText(cmd); ElMessage.success(`${label}已复制`) } catch (e) { ElMessage.error((e as Error).message) } }
async function runFormTargetCheck(silent = false): Promise<TargetCheckResult | null> {
  const targets = targetText.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  if (!hasIngress.value) { if (!silent) ElMessage.warning('请先选择入口节点或入口组'); return null }
  if (!targets.length) { if (!silent) ElMessage.warning('请先填写目标地址'); return null }
  const firstSNI = inboundMode.value === 'tls' ? (sniText.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean)[0] || '') : ''
  targetChecking.value = true
  targetCheckError.value = ''
  try {
    const res = await api<TargetCheckResult>('rules/check-targets', 'POST', {
      rule_id: editID.value || 0,
      node_id: form.node_id,
      ingress_group_id: form.ingress_group_id || 0,
      egress_node_id: form.egress_node_id,
      egress_group_id: form.egress_group_id || 0,
      protocol: form.protocol || 'tcp',
      shared_sni: inboundMode.value === 'tls',
      sni: firstSNI,
      targets
    })
    targetCheckResult.value = res
    targetCheckSig.value = formCheckSignature.value
    if (!silent) {
      if (res.probe_status !== 'ok') {
        ElMessage.warning(res.message || '暂无法完成实时检测')
      } else if (res.results.some(item => item.status === 'error')) {
        ElMessage.warning('检测到部分或全部目标端口不通 / 失联，请查看下方详情与放行命令')
      } else {
        ElMessage.success('目标连通性检测通过')
      }
    }
    return res
  } catch (e) {
    targetCheckError.value = (e as Error).message
    if (!silent) ElMessage.error((e as Error).message)
    return null
  } finally {
    targetChecking.value = false
  }
}
async function recheckDetailTargets() {
  if (!details.value) return
  detailChecking.value = true
  detailCheckError.value = ''
  try {
    const res = await api<TargetCheckResult>('rules/check-targets', 'POST', { rule_id: details.value.id })
    detailCheckResult.value = res
    if (res.probe_status !== 'ok') {
      ElMessage.warning(res.message || '暂无法完成实时检测')
    } else if (res.results.some(item => item.status === 'error')) {
      ElMessage.warning('目标仍存在不通或失联，可复制下方端口放行命令在落地机执行')
    } else {
      ElMessage.success('目标连通性检测正常')
    }
    await refresh()
  } catch (e) {
    detailCheckError.value = (e as Error).message
    ElMessage.error((e as Error).message)
  } finally {
    detailChecking.value = false
  }
}
watch([owner, group, ingressFilter, query, rowsPerPage, statusFilter, sortKey, sortOrder], () => { page.value = 1; selected.value = []; ruleTable.value?.clearSelection() })
watch(() => props.rules, () => { const live = new Map(props.rules.map(r => [r.id, r])); selected.value = selected.value.flatMap(r => live.has(r.id) ? [live.get(r.id)!] : []); if (details.value && live.has(details.value.id)) details.value = live.get(details.value.id)! })
watch(()=>form.protocol,()=>{if(form.protocol!=='tcp'){form.proxy_accept='off';form.proxy_send='off';form.origin_tls=originDefaults()};if(form.protocol!=='udp'&&props.nodes.find(n=>n.id===form.egress_node_id)?.tunnel_protocol?.endsWith('_udp'))form.egress_node_id=0})
watch(owner, () => { group.value = -1; ingressFilter.value = '' })
async function action(f: () => Promise<void>) { busy.value = true; try { await f(); return true } catch (e) { ElMessage.error((e as Error).message); return false } finally { busy.value = false } }
async function loadGroups() { const [ruleGroups,exits,ingresses]=await Promise.all([api<Group[]>('rule-groups'),api<RuleEgressGroup[]>('rule-egress-groups'),api<RuleIngressGroup[]>('rule-ingress-groups')]);groups.value=ruleGroups||[];egressGroups.value=exits||[];ingressGroups.value=ingresses||[] }
void Promise.all([loadGroups(),loadInbounds()]).catch(e => ElMessage.error(e.message))
async function refresh() { emit('refresh'); await loadGroups() }
function inputOf(r: Rule): RuleInput { return {tls_inbound_id:r.tls_inbound_id||0,sni_names:[...(r.sni_names||[])],tls_alpn:[],origin_tls:r.tls_inbound_id?originDefaults():{...originDefaults(),...r.origin_tls,alpn:[...(r.origin_tls?.alpn||[])]}, protocol:r.protocol||'tcp', user_id: r.user_id, node_id: r.node_id || 0, ingress_group_id: r.ingress_group_id || 0, egress_node_id:r.egress_node_id||0,egress_group_id:r.egress_group_id||0, name: r.name, group_id: r.group_id || 0, listen_port: r.listen_port, targets: [...r.targets], balance: r.balance, speed_mbps: 0, ip_limit: 0, connection_limit: 0, proxy_accept: r.proxy_accept, proxy_send: r.proxy_send, proxy_trusted_cidrs: [...r.proxy_trusted_cidrs], enabled: r.enabled } }
function edit(r?: Rule, copy = false) { editID.value = copy ? 0 : r?.id || 0; Object.assign(form, r ? inputOf(r) : blank()); proxyVersions.proxy_accept = form.proxy_accept === 'auto' ? 'auto' : form.proxy_accept === 'v2' ? 'v2' : 'v1'; proxyVersions.proxy_send = form.proxy_send === 'v2' ? 'v2' : 'v1'; if (copy) { form.listen_port = 0;form.sni_names=[]; form.name += ' 副本' };inboundMode.value=(form.tls_inbound_id||(form.ingress_group_id&&((form.sni_names?.length||0)>0)))?'tls':'plain';sniText.value=(form.sni_names||[]).join('\n');originALPN.value=(form.origin_tls?.alpn||[]).join('\n');void Promise.all([loadInbounds(),loadGroups()]).catch(e=>ElMessage.error(e.message)); targetText.value = form.targets.join('\n'); targetCheckResult.value = null; targetCheckError.value = ''; targetCheckSig.value = ''; advanced.value = r ? ['advanced'] : []; ruleDialog.value = true }
async function save() { await action(async () => { if(!hasIngress.value)throw Error('请选择入口节点或入口组');if(form.protocol==='udp'&&!currentUDPAllowed.value)throw Error('所选入口当前为「仅转发 TCP」模式，禁止创建新的 UDP 入站规则');if(form.protocol==='tcp'&&!currentTCPAllowed.value)throw Error('所选入口当前为「仅转发 UDP」模式，禁止创建新的 TCP 入站规则');if(inboundMode.value==='tls'&&form.node_id&&!form.tls_inbound_id)throw Error('请选择共享 TLS / QUIC 入口');form.sni_names=inboundMode.value==='tls'?sniText.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean):[];if(inboundMode.value==='tls'&&form.ingress_group_id&&!form.sni_names.length)throw Error('请填写 SNI 域名');form.tls_alpn=[];if(inboundMode.value==='tls')form.origin_tls=originDefaults();if(form.origin_tls)form.origin_tls.alpn=originALPN.value.split(/[\r\n,]+/).map(v=>v.trim()).filter(Boolean);form.listen_port = (inboundMode.value==='tls'||form.tls_inbound_id)?0:Number(form.listen_port) || 0; form.speed_mbps = Number(form.speed_mbps) || 0; form.targets = targetText.value.split(/\r?\n/).map(s => s.trim()).filter(Boolean); if(!form.targets.length)throw Error('请填写至少一个目标地址'); form.proxy_trusted_cidrs = []; let check = targetCheckSig.value === formCheckSignature.value ? targetCheckResult.value : null; if (!check) { check = await runFormTargetCheck(true) } if (check && check.probe_status === 'ok') { const failed = check.results.filter(item => item.status === 'error'); if (failed.length) { const lines = failed.slice(0, 5).map(item => `• ${item.target}：${targetHealthReason(item)}`).join('\n') + (failed.length > 5 ? `\n… 另有 ${failed.length - 5} 个目标异常` : ''); try { await ElMessageBox.confirm(`节点「${check.node_name || '转发节点'}」实时检测发现以下目标端口不通或失联：\n\n${lines}\n\n可点击「返回修改」复制下方防火墙放行命令在落地机放行后再测，或点击「仍要保存」先创建规则（保存后状态列和详情会持续标红提示）。`, '检测到目标地址不可用', { confirmButtonText: '仍要保存', cancelButtonText: '返回修改', type: 'warning' }) } catch { return } } } else if (check && check.probe_status !== 'ok') { ElMessage.warning(`${check.message || '未完成实时目标检测'}，将继续保存规则`) } await api(`rules${editID.value ? '/' + editID.value : ''}`, editID.value ? 'PUT' : 'POST', form); ruleDialog.value = false; await refresh(); ElMessage.success('规则已保存') }) }
async function batch(kind: string, ids = selected.value.map(r => r.id), extra = {}) { if (!ids.length) { ElMessage.warning('请先选择规则'); return }; if (kind === 'delete' || kind === 'clear') { try { await ElMessageBox.confirm(kind === 'clear' ? '清空选中规则的展示流量？用户已消耗额度不会返还，历史用量仍保留。' : `删除 ${ids.length} 条规则？现有连接将关闭。`, '确认操作', { confirmButtonText: '确定', cancelButtonText: '取消', type: 'warning' }) } catch { return } }; return await action(async () => { await api('rules/batch', 'POST', { ids, action: kind, ...extra }); selected.value = []; ruleTable.value?.clearSelection(); await refresh(); ElMessage.success('操作已完成') }) }
const batchEditDialog=ref(false),batchEditRows=ref<Rule[]>([])
function showBatchEdit(){if(!selected.value.length){ElMessage.warning('请先选择规则');return};if(selected.value.length>500){ElMessage.warning('每次最多编辑 500 条规则');return};batchEditRows.value=JSON.parse(JSON.stringify(selected.value));batchEditDialog.value=true}
async function saveBatchEdit(value:{ids:number[];patch:RuleBatchPatch}){if(busy.value)return;const ok=await batch('edit',value.ids,{patch:value.patch});if(ok)batchEditDialog.value=false}
async function toggleBatchEdit(value:{ids:number[];enabled:boolean}){if(busy.value)return;const ok=await batch(value.enabled?'enable':'disable',value.ids);if(ok)batchEditDialog.value=false}
function showBatchGroup() { if (!selected.value.length) { ElMessage.warning('请先选择规则'); return }; batchValue.value = 0; batchDialog.value = true }
async function saveBatchGroup() { const ok = await batch('group', undefined, { group_id: batchValue.value }); if (ok) batchDialog.value = false }
async function rename(r: Rule) { try { const { value } = await ElMessageBox.prompt('规则名称', '重命名规则', { inputValue: r.name, confirmButtonText: '保存', cancelButtonText: '取消', inputValidator: v => !!v?.trim() || '请输入名称' }); await action(async () => { await api(`rules/${r.id}`, 'PUT', { ...inputOf(r), name: value }); await refresh() }) } catch { /* cancelled */ } }
async function copyAddress(r: Rule) { if (!r.public_address) { ElMessage.warning('请先由管理员在节点页配置公网地址'); return }; await action(async () => { await copyText(nodeAddress(r)); ElMessage.success('入口地址已复制') }) }
async function addGroup() { await action(async () => { await api('rule-groups', 'POST', groupForm); groupForm.name = ''; await loadGroups() }) }
async function renameGroup(g: Group) { try { const { value } = await ElMessageBox.prompt('分组名称', '修改分组', { inputValue: g.name, confirmButtonText: '保存', cancelButtonText: '取消' }); await action(async () => { await api(`rule-groups/${g.id}`, 'PUT', { name: value, user_id: g.user_id }); await loadGroups(); emit('refresh') }) } catch { /* cancelled */ } }
async function deleteGroup(g: Group) { try { await ElMessageBox.confirm('删除分组后，其中规则会移至未分组。', '删除分组', { confirmButtonText: '删除', cancelButtonText: '取消' }); await action(async () => { await api(`rule-groups/${g.id}`, 'DELETE', {}); if (group.value === g.id) group.value = -1; await refresh() }) } catch { /* cancelled */ } }
function showExport() { const rows = selected.value.length ? selected.value : filtered.value; if (!rows.length) { ElMessage.warning('没有可导出的规则'); return }; exportRows.value = rows.map(inputOf); exportFormat.value = exportRows.value.some(r=>r.tls_inbound_id||r.origin_tls?.enabled)?'nekopass':'nyanpass'; exportDialog.value = true }
async function exportRules() { await action(async () => {
  const compatible = exportFormat.value === 'nyanpass'
  const text = compatible ? encodeNyanpassRules(exportRows.value) : JSON.stringify({ rules: exportRows.value }, null, 2)
  const url = URL.createObjectURL(new Blob([text], { type: compatible ? 'application/x-ndjson' : 'application/json' }))
  const a = document.createElement('a'); a.href = url; a.download = compatible ? 'nyanpass-rules.jsonl' : 'nekopass-rules.json'; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); exportDialog.value = false
}) }
async function fileImport(event: Event) { const file = (event.target as HTMLInputElement).files?.[0]; if (!file) return; if (file.size > 1024 * 1024) { ElMessage.error('文件不能超过 1 MiB'); return }; importText.value = await file.text() }
async function doImport() { await action(async () => {
  const data = parseRuleImport(importText.value)
  if(data.format==='nyanpass'&&(!importIngress.value||!importExitChoices.value.some(o=>o.value===importEgress.value)))throw new Error('请选择可用的入口和出口')
  const rows = prepareRuleImport(data, { userID: actorID.value, nodeID: importNodeID.value, egressNodeID: importEgressID.value, egressGroupID:importEgressGroupID.value, groupID: importGroupID.value, trustedCIDRs: [], randomPorts: importRandomPorts.value })
  await api('rules/import', 'POST', { rules: rows }); importDialog.value = false; await refresh(); ElMessage.success('批量导入成功')
}) }
const stats = ref<{ time: string; bytes: number }[]>([]), statTitle = ref('最近 24 小时流量')
const statTotal = computed(() => stats.value.reduce((n, x) => n + Number(x.bytes), 0))
const chart = computed(() => { const now = new Date(); now.setMinutes(0, 0, 0); const map = new Map(stats.value.map(x => [new Date(x.time).getTime(), Number(x.bytes)])); const data = Array.from({ length: 24 }, (_, i) => { const time = new Date(now.getTime() - (23 - i) * 3600000); return { time, value: map.get(time.getTime()) || 0 } }); const max = Math.max(1, ...data.map(x => x.value)); return data.map((d, i) => ({ ...d, x: 30 + i * 24, height: d.value / max * 140 })) })
async function showStats(r?: Rule) { await action(async () => { stats.value = await api(`rules/stats${r ? '?rule_id=' + r.id : owner.value ? '?user_id=' + owner.value : ''}`) || []; statTitle.value = `${r ? r.name + ' · ' : ''}最近 24 小时流量`; statsDialog.value = true }) }
</script>

<template>
  <section class="rules-panel surface">
    <div class="rules-titlebar"><strong>{{ managedUser ? managedUser.username + ' 的转发规则' : '我的转发规则' }}</strong><el-button @click="searching = !searching"><Icon name="search" />搜索规则</el-button><el-button :loading="busy" @click="action(refresh)"><Icon name="refresh" />刷新</el-button><el-button @click="showStats()"><Icon name="stats" />统计数据</el-button></div>
    <div class="rules-content">
      <div class="rule-filter-bar" style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px">
        <el-select v-model="ingressFilter" clearable filterable placeholder="按入口节点 / 入口组筛选规则（全部入口）" data-testid="rule-ingress-filter" style="width:310px;max-width:100%">
          <el-option-group v-if="ingressGroupFilterOptions.length" label="入口负载组">
            <el-option v-for="g in ingressGroupFilterOptions" :key="'fg-'+g.id" :label="`入口组: ${g.name}${g.address ? ' · ' + g.address : ''} (${g.count} 条)`" :value="`group:${g.id}`" />
          </el-option-group>
          <el-option-group v-if="ingressNodeFilterOptions.length" label="单入口节点（含所属入口组规则）">
            <el-option v-for="n in ingressNodeFilterOptions" :key="'fn-'+n.id" :label="`节点: ${n.name}${n.address && n.address !== n.name ? ' · ' + n.address : ''} (${n.count} 条)`" :value="`node:${n.id}`" />
          </el-option-group>
        </el-select>
        <el-input v-if="searching" v-model="query" class="rule-search" style="flex:1;min-width:220px;margin-bottom:0" placeholder="搜索规则名、入口、域名、SNI、端口、目标或用户" clearable autofocus />
        <span v-if="ingressFilter || query" class="subtle small">已筛选 {{ filtered.length }} / {{ ownRules.length }} 条 <el-button link type="primary" @click="ingressFilter = ''; query = ''">清除筛选</el-button></span>
      </div>
      <div class="rules-meta"><span class="meta-chip">流量: {{ bytes(totalUsed) }} / {{ policy?.plan_id ? quotaText(totalQuota) : '未分配套餐' }}</span><span class="meta-chip">到期: {{ !policy?.plan_id ? '未分配套餐' : policy.expires_at ? new Date(policy.expires_at).toLocaleString() : '永不到期' }}</span><span class="meta-chip">规则数: {{ ownRules.length }} / {{ policy?.plan_id ? limitText(maxRules) : '—' }}</span><el-button class="group-manage" @click="groupForm.user_id = actorID; groupDialog = true"><Icon name="folder" />管理分组</el-button><button class="group-tab" :class="{ active: group === -1 }" @click="group = -1">全部</button><button class="group-tab" :class="{ active: group === 0 }" @click="group = 0">未分组 ({{ ownRules.filter(r => !r.group_id).length }})</button><button v-for="g in ownGroups" :key="g.id" class="group-tab" :class="{ active: group === g.id }" @click="group = g.id">{{ g.name }} ({{ ownRules.filter(r => r.group_id === g.id).length }})</button></div>
      <div class="rule-toolbar"><el-button @click="edit()"><Icon name="add" />添加规则</el-button><el-button @click="showImport"><Icon name="upload" />批量导入</el-button><el-button @click="showExport"><Icon name="download" />批量导出</el-button><el-button :disabled="busy || !selected.length" @click="showBatchEdit"><Icon name="edit" />批量编辑</el-button><el-button :disabled="busy || !selected.length" @click="batch('disable')"><Icon name="pause" />暂停选中</el-button><el-button :disabled="busy || !selected.length" @click="batch('enable')"><Icon name="play" />恢复选中</el-button><el-button @click="batch('clear')"><Icon name="clear" />清空流量</el-button><el-button @click="batch('delete')"><Icon name="delete" />删除选中</el-button><span v-if="selected.length" class="selection-note">已选择 {{ selected.length }} 条</span></div>
      <el-table ref="ruleTable" :data="paged" row-key="id" @selection-change="selected = $event" @sort-change="sortChanged" @filter-change="filterChanged" empty-text="暂无转发规则，点击「添加规则」开始。" class="rules-table"><el-table-column type="selection" width="40" :reserve-selection="true" /><el-table-column prop="name" label="规则名" min-width="210" sortable="custom"><template #default="{ row }"><span>{{ row.name }} <small>(#{{ row.id }})</small></span><div v-if="me.is_admin && !owner" class="subtle small">{{ row.username }}</div></template></el-table-column><el-table-column prop="protocol" label="协议" width="104"><template #default="{ row }">{{ row.protocol==='udp'?((row.tls_inbound_id||(row.ingress_group_id&&(row.sni_names?.length||0)>0))?'UDP / QUIC':'UDP'):((row.tls_inbound_id||(row.ingress_group_id&&(row.sni_names?.length||0)>0))?'TCP / TLS':'TCP') }}</template></el-table-column><el-table-column prop="node_name" label="入口" min-width="210" sortable="custom"><template #default="{ row }"><div>{{ row.ingress_group_id ? '入口组: ' : '入口: ' }}{{ row.node_name }} <span class="entry-badge">{{ row.egress_group_id ? '节点组: '+row.egress_group_name : row.egress_node_id ? '出口: '+row.egress_node_name : '直转' }}</span></div><button class="address-link" @click="copyAddress(row)" :title="row.public_address ? '复制入口地址' : '节点尚未配置公网地址'">{{ nodeAddress(row) }}</button><div v-if="row.tls_inbound_id||(row.ingress_group_id&&(row.sni_names?.length||0)>0)" class="subtle small">SNI: {{ (row.sni_names||[]).join(', ') }}<span v-if="row.quic_hop_ports"> · 跳跃: {{ row.quic_hop_ports }}</span><span v-if="row.quic_obfs_mode && row.quic_obfs_mode!=='off'"> · Salamander</span></div></template></el-table-column><el-table-column label="出口" min-width="245"><template #default="{ row }"><div v-for="target in row.targets" :key="target" class="target-row"><span>{{ target }}</span><span v-if="targetHealthOf(row, target)" :class="['target-pill', targetHealthOf(row, target)!.status]" :title="`${targetHealthReason(targetHealthOf(row, target)!)}${targetHealthOf(row, target)!.node_name ? ' · 探测节点: ' + targetHealthOf(row, target)!.node_name : ''}${formatCheckedTime(targetHealthOf(row, target)!.checked_at) ? ' · ' + formatCheckedTime(targetHealthOf(row, target)!.checked_at) : ''}`">{{ targetHealthShortLabel(targetHealthOf(row, target)!) }}</span><span v-if="targetHealthOf(row, target)?.tls_warning" class="cert-warn-pill" :title="tlsWarningAdvice(targetHealthOf(row, target)!)">{{ tlsWarningLabel(targetHealthOf(row, target)!.tls_warning) }}</span></div><div v-if="row.targets.length > 1" class="subtle small">负载: {{ balanceStrategyInfo(row.balance).shortLabel }}</div></template></el-table-column><el-table-column prop="traffic_bytes" label="已用流量" width="130" sortable="custom"><template #default="{ row }">{{ bytes(row.traffic_bytes) }}</template></el-table-column><el-table-column prop="status" column-key="status" :filtered-value="statusFilter" label="状态" width="115" :filters="Object.entries(statusText).map(([value, text]) => ({ value, text }))" :filter-method="() => true"><template #default="{ row }"><span :class="['rule-status', row.status]">{{ statusText[row.status] || row.status }}</span></template></el-table-column><el-table-column label="操作" width="246"><template #default="{ row }"><div class="row-actions"><el-button :aria-label="row.enabled ? '暂停规则' : '恢复规则'" :title="row.enabled ? '暂停' : '恢复'" @click="batch(row.enabled ? 'disable' : 'enable', [row.id])"><Icon :name="row.enabled ? 'pause' : 'play'" /></el-button><el-button title="规则详情" aria-label="规则详情" @click="details = row"><Icon name="help" /></el-button><el-button title="复制规则" aria-label="复制规则" @click="edit(row, true)"><Icon name="copy" /></el-button><el-button title="编辑规则" aria-label="编辑规则" @click="edit(row)"><Icon name="edit" /></el-button><el-button title="重命名" aria-label="重命名" @click="rename(row)"><Icon name="rename" /></el-button><el-button title="删除规则" aria-label="删除规则" @click="batch('delete', [row.id])"><Icon name="delete" /></el-button></div></template></el-table-column></el-table>
      <div class="rules-pagination"><span class="subtle">共 {{ filtered.length }} 条规则</span><el-pagination v-model:current-page="page" v-model:page-size="rowsPerPage" :page-sizes="[20, 50, 100]" :total="filtered.length" layout="sizes, prev, pager, next" /></div>
    </div>
  </section>
  <div class="rule-dock" aria-label="规则快捷操作"><button @click="showBatchEdit"><Icon name="edit" />编辑</button><button @click="showBatchGroup()"><Icon name="folder" />分组</button><button @click="edit()"><Icon name="add" />单条</button><button @click="showImport"><Icon name="upload" />批量</button><button @click="showExport"><Icon name="download" />导出</button><button @click="batch('clear')"><Icon name="clear" />流量</button><button @click="batch('disable')"><Icon name="pause" />暂停</button><button @click="batch('enable')"><Icon name="play" />恢复</button><button @click="batch('delete')"><Icon name="delete" />删除</button></div>
  <el-dialog v-model="ruleDialog" :title="editID ? '编辑规则' : '添加规则'" width="520px" top="4vh" class="rule-form-dialog"><el-form label-position="top" @submit.prevent="save"><el-form-item label="转发类型"><el-select v-model="form.protocol"><el-option :label="'TCP' + (!currentTCPAllowed ? '（所选入口仅转发 UDP）' : '')" value="tcp" :disabled="!currentTCPAllowed"/><el-option :label="'UDP' + (!currentUDPAllowed ? '（所选入口仅转发 TCP）' : '')" value="udp" :disabled="!currentUDPAllowed"/></el-select></el-form-item><el-form-item label="名称"><el-input v-model="form.name" maxlength="128" /></el-form-item><el-form-item label="入口"><el-select :model-value="selectedIngressValue || undefined" @update:model-value="selectIngress($event)" placeholder="请选择入口组或入口节点"><el-option-group v-if="ingressGroups.length" label="多入口组（DNS 多 IP 调度）"><el-option v-for="g in ingressGroups" :key="'g-'+g.id" :label="`${g.name}（${g.online_count}/${g.member_count} 在线${ingressModeBadge(g.ingress_protocol_mode,g.deny_tcp_ingress,g.deny_udp_ingress_creation)}）`" :value="`group:${g.id}`" :disabled="!groupProtocolAllowed(g,(form.protocol||'tcp') as 'tcp'|'udp')" /></el-option-group><el-option-group label="单入口节点"><el-option v-for="n in eligibleNodes" :key="n.id" :label="n.name+(form.protocol==='udp'&&!udpIngressAllowed(n.id)?'（仅转发 TCP，禁止 UDP）':form.protocol==='tcp'&&!tcpIngressAllowed(n.id)?'（仅转发 UDP，禁止 TCP）':ingressModeBadge(n.ingress_protocol_mode,n.deny_tcp_ingress,n.deny_udp_ingress_creation))" :value="`node:${n.id}`" :disabled="(form.protocol==='udp'&&!udpIngressAllowed(n.id))||(form.protocol==='tcp'&&!tcpIngressAllowed(n.id))" /></el-option-group></el-select><span v-if="form.ingress_group_id" class="field-tip">多入口模式：此规则会自动同步到该入口组内全部在线入口机，客户端统一连接入口组域名（通过 DNS 调度到各入口 IP）。</span></el-form-item><el-form-item label="出口"><EgressSelect v-model="selectedEgress" :options="exitChoices" :disabled="!hasIngress"/><span v-if="hasIngress && !exitChoices.length" class="field-tip">此入口没有可选出口，请联系管理员配置节点关联。</span></el-form-item><el-form-item label="入站方式"><el-select :model-value="inboundMode" @update:model-value="selectInboundMode"><el-option :label="form.protocol==='udp'?'普通 UDP 端口（适用混淆 / WireGuard）':'普通 TCP 端口'" value="plain"/><el-option :label="form.protocol==='udp'?'共享 QUIC SNI 入站（防扫描，适用 Hysteria2 / TUIC）':'共享 TLS 入站（防扫描，按 SNI 分流）'" value="tls"/></el-select></el-form-item>
<template v-if="inboundMode==='tls'"><el-form-item v-if="form.node_id" :label="form.protocol==='udp'?'共享 QUIC / TLS 入口':'共享 TLS 入口'"><el-select v-model="form.tls_inbound_id" placeholder="请选择共享入口"><el-option v-for="entry in availableInbounds" :key="entry.id" :value="entry.id" :label="entry.name+' · '+entry.port+(form.protocol==='udp'&&entry.quic_hop_ports?' (跳跃 '+entry.quic_hop_ports+')':'')"/></el-select><span v-if="!availableInbounds.length" class="field-tip">此节点没有可用的共享 TLS / QUIC 入口，请联系管理员。</span></el-form-item><el-form-item v-else-if="form.ingress_group_id" :label="form.protocol==='udp'?'入口组共享 QUIC (UDP) 端口':'入口组统一 TLS (TCP) 端口'"><span class="field-tip">{{ selectedIngressGroup?.ingress_tls_port ? `主端口 ${selectedIngressGroup.ingress_tls_port}${form.protocol==='udp'&&selectedIngressGroup.ingress_quic_hop_ports ? ' · QUIC 跳跃段 ' + selectedIngressGroup.ingress_quic_hop_ports : ''}（已自动同步到组内所有入口节点）` : '该入口组未配置共享防扫描端口，请先在节点组管理设置' }}</span></el-form-item><p class="field-tip">{{ form.protocol==='udp' ? '按 QUIC v1/v2 Initial 首包 SNI 分流（零私钥透传，适用 Hysteria2 / TUIC），未命中白名单 SNI 或未知 DCID 的扫描包一律 0 回包静默丢弃。如入口组/共享入站已启用「QUIC 传输混淆（Salamander）」，客户端直接填写对应 Salamander 密钥即可在公网隐藏 QUIC 特征，落地机无需任何改动；配合入口 QUIC 跳跃端口与 20–40 秒间隔可进一步抗国内 UDP 丢包。' : '按 TLS ClientHello SNI 分流，握手和密文原样透传到目标；未命中白名单的探测在首包静默断连。' }}</p><el-form-item label="SNI 域名"><el-input v-model="sniText" type="textarea" :rows="2" placeholder="一行一个伪装 SNI 域名，例如 updates.cdn-apple.com（勿填入口域名本身）"/><span v-if="selectedInbound?.allowed_sni.length" class="field-tip">允许范围：{{selectedInbound.allowed_sni.join(', ')}}</span></el-form-item></template>
<el-form-item v-else label="监听端口"><el-input :model-value="form.listen_port || ''" @update:model-value="form.listen_port = Number($event) || 0" placeholder="留空则随机" type="number" :min="0" :max="65535" /><span class="field-tip">0 或留空自动分配（{{ form.ingress_group_id ? (selectedIngressGroup?.port_min || 1024) : (eligibleNodes.find(n => n.id === form.node_id)?.port_min || 1024) }}–{{ form.ingress_group_id ? (selectedIngressGroup?.port_max || 65535) : (eligibleNodes.find(n => n.id === form.node_id)?.port_max || 65535) }}）</span></el-form-item><el-form-item label="目标地址"><el-input v-model="targetText" type="textarea" :rows="4" :placeholder="form.protocol==='udp' ? '一行一个，推荐填落地机干净单端口，也兼容已开端口跳跃的落地机端口段：\n\ntarget.example.com:20501\n1.2.3.4:20001-23001\n[2001::]:20501' : '一行一个，空行会被忽略，格式如下：\n\n1.2.3.4:5678\n[2001::]:80\nexample.com:443'" /><div class="target-check-bar"><span class="field-tip" style="margin:0">保存时将自动通过实际转发节点检测目标端口连通性；也可立即手动测试。</span><el-button size="small" plain :loading="targetChecking" :disabled="!hasIngress || !targetText.trim()" data-testid="check-targets-btn" @click="runFormTargetCheck(false)">{{ targetChecking ? '正在通过节点检测…' : '检测目标连通性' }}</el-button></div><div v-if="targetCheckError" class="target-health-card has-error"><div style="color:#c53a3a">{{ targetCheckError }}</div></div><div v-else-if="targetCheckResult" :class="['target-health-card', { 'has-error': targetCheckResult.probe_status !== 'ok' || targetCheckResult.results.some(i => i.status === 'error') }]"><div v-if="targetCheckResult.probe_status !== 'ok'">{{ targetCheckResult.message || '暂无法完成实时目标检测' }}</div><template v-else><div class="subtle small" style="margin-bottom:6px">执行节点：{{ targetCheckResult.node_name || '#' + targetCheckResult.node_id }}</div><div class="target-health-list"><div v-for="item in targetCheckResult.results" :key="item.target" class="target-health-item"><div class="target-health-head"><span class="target-health-addr">{{ item.target }}</span><span style="display:flex;gap:4px;align-items:center"><span :class="['target-pill', item.status]">{{ targetHealthShortLabel(item) }}</span><span v-if="item.tls_warning" class="cert-warn-pill">{{ tlsWarningLabel(item.tls_warning) }}</span></span></div><div class="subtle small">{{ targetHealthReason(item) }}</div><div v-if="item.tls_warning" class="firewall-advisory" style="margin-top:4px;color:#9a5b0c">⚠ {{ tlsWarningAdvice(item) }}</div></div></div><div v-if="formFirewallGuidance.hasPortIssue || formFirewallGuidance.advisories.length" class="firewall-card" style="margin-top:8px"><div v-if="formFirewallGuidance.hasPortIssue" class="firewall-card-title">落地机端口放行参考命令（{{ formFirewallGuidance.protocol.toUpperCase() }} {{ formFirewallGuidance.ports.join(', ') }}）</div><div v-if="formFirewallGuidance.hasPortIssue" class="firewall-cmd-list"><div v-for="cmd in formFirewallGuidance.commands" :key="cmd.id" class="firewall-cmd-row"><div class="firewall-cmd-meta"><strong>{{ cmd.label }}</strong><el-button size="small" link type="primary" @click="copyFirewallCommand(cmd.command)">复制</el-button></div><code class="firewall-cmd-code">{{ cmd.command }}</code></div></div><div v-for="(adv, idx) in formFirewallGuidance.advisories" :key="idx" class="firewall-advisory">• {{ adv }}</div></div></template></div><span v-if="form.protocol==='udp'" class="field-tip">海外入口转发推荐落地机直接监听单端口（如 20501）并把跳跃配在入口侧；若落地机已配 iptables 跳跃，也可填 <code>host:起始-结束</code> 按会话随机回源。</span></el-form-item><el-collapse v-model="advanced" class="advanced-options"><el-collapse-item title="高级选项" name="advanced"><el-form-item label="负载均衡策略（多目标地址时生效 · 内置坏目标自动熔断）"><el-select v-model="form.balance" data-testid="rule-balance-select"><el-option v-for="item in BALANCE_STRATEGIES" :key="item.value" :label="item.label" :value="item.value" /></el-select><div class="balance-guide-card" style="margin-top:6px;padding:8px 10px;border-radius:6px;background:var(--el-fill-color-light);font-size:12px;line-height:1.55;color:var(--el-text-color-regular)"><div><strong>运作方式：</strong>{{ balanceStrategyInfo(form.balance).howItWorks }}</div><div style="margin-top:4px"><strong>推荐场景：</strong>{{ balanceStrategyInfo(form.balance).recommendedFor }}</div><div style="margin-top:4px;opacity:.85">所有策略均自带「坏目标熔断冷却」：单目标连续建连失败 2 次自动冷却 15–60 秒（0ms 跳过坏机），冷却后自动探活切回。</div></div></el-form-item><el-form-item v-if="form.protocol==='tcp'&&inboundMode!=='tls'" label="接受 Proxy Protocol"><el-select v-model="proxyAcceptEnabled"><el-option label="关闭" :value="false" /><el-option label="开启" :value="true" /></el-select></el-form-item><p class="field-tip">PROXY Protocol 信任来源由管理员统一配置。</p><el-form-item v-if="form.protocol==='tcp'" label="发送 Proxy Protocol"><el-select v-model="proxySendEnabled"><el-option label="关闭" :value="false" /><el-option label="开启" :value="true" /></el-select></el-form-item>
<template v-if="form.protocol==='tcp'&&inboundMode!=='tls'&&form.origin_tls"><el-form-item label="回源 TLS"><el-switch v-model="form.origin_tls.enabled"/></el-form-item><template v-if="form.origin_tls.enabled"><el-form-item label="回源 SNI"><el-input v-model="form.origin_tls.server_name" placeholder="留空使用目标地址域名"/></el-form-item><el-form-item label="回源 CA"><el-input v-model="form.origin_tls.root_ca" type="textarea" :rows="3" placeholder="留空使用系统信任的公开 CA"/></el-form-item><el-form-item label="回源 ALPN"><el-input v-model="originALPN" placeholder="留空沿用入站协商的协议"/></el-form-item></template></template>
<div class="field-tip">资源限制初始来自套餐「{{ policy?.plan_name || '未分配' }}」，个人设置由管理员调整。规则限速 {{ policy?.rule_speed_mbps ? policy.rule_speed_mbps + ' Mbps' : '不额外限制' }}，IP 上限 {{ policy?.rule_ip_limit || '不限' }}，连接数上限 {{ policy?.rule_connection_limit || '不限' }}。</div><el-form-item label="分组"><el-select v-model="form.group_id"><el-option label="未分组" :value="0" /><el-option v-for="g in groups.filter(g => g.user_id === form.user_id)" :key="g.id" :label="g.name" :value="g.id" /></el-select></el-form-item></el-collapse-item></el-collapse></el-form><template #footer><el-button @click="ruleDialog = false">取消</el-button><el-button type="primary" :loading="busy" @click="save">确定</el-button></template></el-dialog>
  <el-dialog v-model="groupDialog" title="管理分组" width="540px"><el-form :inline="true"><el-form-item><el-input v-model="groupForm.name" placeholder="分组名称" maxlength="64" /></el-form-item><el-button type="primary" :loading="busy" @click="addGroup">添加</el-button></el-form><el-table :data="groups.filter(g => g.user_id === actorID)"><el-table-column prop="name" label="名称" /><el-table-column prop="rule_count" label="规则数" width="90" /><el-table-column label="操作" width="120"><template #default="{ row }"><el-button link @click="renameGroup(row)">编辑</el-button><el-button link type="danger" @click="deleteGroup(row)">删除</el-button></template></el-table-column></el-table></el-dialog>
  <el-dialog v-model="importDialog" title="批量导入规则" width="620px">
    <p class="subtle">支持 nyanpass 逐行 JSON 和 Nekopass 完整备份。最多 500 条；失败时整批回滚。</p>
    <input type="file" accept="application/json,application/x-ndjson,text/plain,.json,.jsonl,.ndjson,.txt" @change="fileImport" />
    <el-input v-model="importText" type="textarea" :rows="8" placeholder='{"dest":["example.com:443"],"listen_port":9122,"name":"示例","proxy_protocol":3}' class="import-text" />
    <p v-if="importPreview.data" class="subtle">已识别 {{ importPreview.data.format === 'nyanpass' ? 'nyanpass' : 'Nekopass' }} 格式，共 {{ importPreview.data.rules.length }} 条。</p>
    <p v-else-if="importText.trim()" class="field-tip">{{ importPreview.error }}</p>
    <p v-if="importPreview.data?.format === 'nyanpass' && importPreview.data.rules.some(r => r.proxy_protocol === 2)" class="field-tip">发送 v2 TCP+UDP 将按 v2 TCP 导入，该导入格式未提供转发类型，仍按 TCP 导入；UDP 请使用 Nekopass 完整备份。</p>
    <el-form v-if="importPreview.data?.format === 'nyanpass'" label-position="top">
      <el-form-item label="入口"><el-select :model-value="importNodeID || undefined" @update:model-value="selectImportIngress($event)" placeholder="请选择入口节点"><el-option v-for="n in importIngressNodes" :key="n.id" :label="n.name" :value="n.id" /></el-select></el-form-item>
      <el-form-item label="出口"><EgressSelect v-model="importEgress" :options="importExitChoices" :disabled="!importNodeID"/></el-form-item>
      <el-form-item label="分组"><el-select v-model="importGroupID"><el-option label="未分组" :value="0" /><el-option v-for="g in ownGroups" :key="g.id" :label="g.name" :value="g.id" /></el-select></el-form-item>
      <p class="field-tip">PROXY Protocol 信任来源由管理员统一配置。</p>
      <el-checkbox v-model="importRandomPorts">重新随机分配监听端口</el-checkbox>
    </el-form>
    <template #footer><el-button @click="importDialog = false">取消</el-button><el-button type="primary" :loading="busy" :disabled="!importPreview.data" @click="doImport">导入</el-button></template>
  </el-dialog>
  <el-dialog v-model="exportDialog" title="批量导出规则" width="520px">
    <p>导出 {{ exportRows.length }} 条规则。</p>
    <el-radio-group v-model="exportFormat"><el-radio value="nyanpass">nyanpass 兼容格式</el-radio><el-radio value="nekopass">Nekopass 完整备份</el-radio></el-radio-group>
    <p class="subtle">{{ exportFormat === 'nyanpass' ? '一行一个 JSON，包含目标、监听端口、名称和 Proxy Protocol 开关；入口、出口、分组、启停及接收版本限制不包含在内。' : '保留入口、出口、分组、启停状态及高级选项。' }}</p>
    <template #footer><el-button @click="exportDialog = false">取消</el-button><el-button type="primary" :loading="busy" @click="exportRules">导出</el-button></template>
  </el-dialog>
  <RuleBatchDialog v-model="batchEditDialog" :rules="batchEditRows" :nodes="importAuthorizedNodes" :ingress-groups="ingressGroups" :egress-groups="egressGroups" :busy="busy" :limits-label="`规则资源限制跟随个人设置：限速 ${policy?.rule_speed_mbps ? policy.rule_speed_mbps+' Mbps' : '不限'}，IP 上限 ${policy?.rule_ip_limit||'不限'}，连接数上限 ${policy?.rule_connection_limit||'不限'}。`" @save="saveBatchEdit" @toggle="toggleBatchEdit"/>
  <el-dialog v-model="batchDialog" title="移动选中规则到分组" width="440px"><p class="subtle">选中的规则和分组必须属于同一用户。</p><el-select v-model="batchValue"><el-option label="未分组" :value="0" /><el-option v-for="item in ownGroups" :key="item.id" :label="item.name" :value="item.id" /></el-select><template #footer><el-button @click="batchDialog = false">取消</el-button><el-button type="primary" :loading="busy" @click="saveBatchGroup">确定</el-button></template></el-dialog>
  <el-dialog :model-value="!!details" title="规则详情" width="640px" top="4vh" class="rule-form-dialog" @close="details = null"><template v-if="details"><el-descriptions :column="1" border><el-descriptions-item label="名称">{{ details.name }}</el-descriptions-item><el-descriptions-item label="入口">{{ nodeAddress(details) }}</el-descriptions-item><el-descriptions-item v-if="details.tls_inbound_id || (details.ingress_group_id && (details.sni_names?.length || 0) > 0)" label="SNI">{{details.sni_names?.join(', ')}}</el-descriptions-item><el-descriptions-item v-if="details.quic_hop_ports" label="QUIC 跳跃端口">{{ details.quic_hop_ports }}（客户端可填 {{ details.listen_port }},{{ details.quic_hop_ports }}，间隔 20–40s）</el-descriptions-item><el-descriptions-item v-if="details.protocol==='udp' && details.quic_obfs_mode && details.quic_obfs_mode!=='off'" label="QUIC 混淆加固"><el-tag size="small" type="warning">Salamander · {{ details.quic_obfs_mode==='required' ? '强制混淆' : '兼容双模' }}</el-tag> <span class="subtle small" style="margin-left:6px">密钥：<code>{{ details.quic_obfs_key }}</code></span> <el-button size="small" link type="primary" @click="copyFirewallCommand(details.quic_obfs_key || '', '混淆密钥')">复制密钥</el-button></el-descriptions-item><el-descriptions-item label="出口">{{ details.egress_group_id ? '节点组: '+details.egress_group_name : details.egress_node_id ? details.egress_node_name+' · '+protocolText(details.egress_tunnel_protocol) : '#0 直转' }}</el-descriptions-item><el-descriptions-item label="目标">{{ details.targets.join(', ') }}</el-descriptions-item><el-descriptions-item label="负载均衡策略">{{ balanceStrategyInfo(details.balance).shortLabel }}（{{ balanceStrategyInfo(details.balance).howItWorks }}）</el-descriptions-item><el-descriptions-item label="状态"><span :class="['rule-status', details.status]">{{ statusText[details.status] || details.status }}</span></el-descriptions-item><el-descriptions-item label="同步反馈">{{ details.sync_error || '无错误' }}</el-descriptions-item><el-descriptions-item label="目标连通检测"><div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px"><span class="subtle small">由实际转发节点探测目标端口可达性（每 60 秒自动巡检，转发失败即时上报）</span><el-button size="small" plain :loading="detailChecking" data-testid="detail-recheck-btn" @click="recheckDetailTargets">{{ detailChecking ? '检测中…' : '立即重新检测' }}</el-button></div><div v-if="detailCheckError" class="subtle small" style="color:#c53a3a;margin-bottom:6px">{{ detailCheckError }}</div><div v-else-if="detailCheckResult && detailCheckResult.probe_status !== 'ok'" class="subtle small" style="color:#c88721;margin-bottom:6px">{{ detailCheckResult.message }}</div><div v-if="detailHealthItems.length" class="target-health-list"><div v-for="item in detailHealthItems" :key="item.target" class="target-health-item"><div class="target-health-head"><span class="target-health-addr">{{ item.target }}</span><span style="display:flex;gap:4px;align-items:center"><span :class="['target-pill', item.status]">{{ targetHealthShortLabel(item) }}</span><span v-if="item.tls_warning" class="cert-warn-pill">{{ tlsWarningLabel(item.tls_warning) }}</span></span></div><div class="subtle small">{{ targetHealthReason(item) }}<span v-if="item.node_name"> · 探测节点：{{ item.node_name }}</span><span v-if="formatCheckedTime(item.checked_at)"> · {{ formatCheckedTime(item.checked_at) }}</span></div><div v-if="item.tls_warning" class="firewall-advisory" style="margin-top:4px;color:#9a5b0c">⚠ {{ tlsWarningAdvice(item) }}</div></div></div><div v-else class="subtle small">暂无节点探测记录（规则同步后约 3 秒内自动检测，或点击右上角「立即重新检测」）。</div></el-descriptions-item><el-descriptions-item label="规则限速">{{ details.speed_mbps || '不限' }} {{ details.speed_mbps ? 'Mbps' : '' }}</el-descriptions-item><el-descriptions-item label="IP / 连接数限制">{{ details.ip_limit || '不限' }} / {{ details.connection_limit || '不限' }}</el-descriptions-item><el-descriptions-item label="已用流量">{{ bytes(details.traffic_bytes) }}</el-descriptions-item></el-descriptions><div v-if="detailFirewallGuidance.hasPortIssue || detailFirewallGuidance.advisories.length" class="firewall-card" data-testid="detail-firewall-guidance"><div v-if="detailFirewallGuidance.hasPortIssue" class="firewall-card-title">端口不通 · 落地机防火墙放行参考命令（{{ detailFirewallGuidance.protocol.toUpperCase() }} {{ detailFirewallGuidance.ports.join(', ') }}）</div><div v-else class="firewall-card-title">目标异常排查指引</div><div v-if="detailFirewallGuidance.hasPortIssue" class="firewall-cmd-list"><div v-for="cmd in detailFirewallGuidance.commands" :key="cmd.id" class="firewall-cmd-row"><div class="firewall-cmd-meta"><span><strong>{{ cmd.label }}</strong> <span class="subtle small">· {{ cmd.hint }}</span></span><el-button size="small" link type="primary" @click="copyFirewallCommand(cmd.command)">复制</el-button></div><code class="firewall-cmd-code">{{ cmd.command }}</code></div></div><div v-if="detailFirewallGuidance.ingressCommands.length" style="margin-top:8px"><el-button size="small" link type="primary" @click="showIngressFirewall = !showIngressFirewall">{{ showIngressFirewall ? '收起入口机端口放行参考' : `展开入口机端口放行参考（${detailFirewallGuidance.protocol.toUpperCase()} ${details.listen_port}${details.quic_hop_ports ? ',' + details.quic_hop_ports : ''}）` }}</el-button><div v-if="showIngressFirewall" class="firewall-cmd-list" style="margin-top:6px"><div v-for="cmd in detailFirewallGuidance.ingressCommands" :key="cmd.id" class="firewall-cmd-row"><div class="firewall-cmd-meta"><strong>{{ cmd.label }}</strong><el-button size="small" link type="primary" @click="copyFirewallCommand(cmd.command)">复制</el-button></div><code class="firewall-cmd-code">{{ cmd.command }}</code></div></div></div><div v-for="(adv, idx) in detailFirewallGuidance.advisories" :key="idx" class="firewall-advisory">• {{ adv }}</div></div><div v-if="detailClientSnippet" class="hardening-card" data-testid="detail-client-snippet"><div class="firewall-cmd-meta"><span class="hardening-card-title" style="margin:0">Hysteria2 客户端连接参数参考{{ details.quic_obfs_mode && details.quic_obfs_mode!=='off' ? '（含 Salamander 混淆）' : '' }}</span><el-button size="small" link type="primary" @click="copyFirewallCommand(detailClientSnippet, '客户端参数')">一键复制</el-button></div><code class="firewall-cmd-code" style="margin-top:6px">{{ detailClientSnippet }}</code><div class="firewall-advisory">落地机保持原样无需改动；在客户端配置中填入以上地址、跳跃端口与混淆参数即可生效。</div></div><el-button class="detail-stats" @click="showStats(details!)"><Icon name="stats" />查看统计数据</el-button></template></el-dialog>
  <el-dialog v-model="statsDialog" :title="statTitle" width="680px"><p>合计 {{ bytes(statTotal) }}</p><svg class="traffic-chart" viewBox="0 0 620 210" role="img" :aria-label="statTitle"><path d="M25 15V170H610" fill="none" stroke="currentColor" opacity=".25" /><g v-for="(bar, i) in chart" :key="i"><rect :x="bar.x" :y="170 - bar.height" width="15" :height="Math.max(1, bar.height)" rx="2" fill="#78b3f7"><title>{{ bar.time.toLocaleString() }} · {{ bytes(bar.value) }}</title></rect><text v-if="i % 4 === 0" :x="bar.x" y="193" font-size="10" fill="currentColor">{{ bar.time.getHours() }}:00</text></g></svg><p class="subtle">按小时汇总实际转发字节。开始采集后才有历史数据；清空规则展示流量不会删除历史记录。</p></el-dialog>
</template>
