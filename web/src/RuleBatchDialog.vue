<script setup lang="ts">
import {computed,reactive,ref,watch} from 'vue'
import {ElMessage} from 'element-plus'
import Icon from './Icon.vue'
import EgressSelect from './EgressSelect.vue'
import {egressChoices,egressValue,splitEgress} from './egress-options'
import {BALANCE_STRATEGIES,balanceStrategyInfo} from './balance-strategies'
import type {RuleEgressGroup,RuleIngressGroup} from './api'
import type {Rule,RuleNode,RuleBatchPatch} from './api'

const props=defineProps<{modelValue:boolean;rules:Rule[];nodes:RuleNode[];ingressGroups?:RuleIngressGroup[];egressGroups?:RuleEgressGroup[];busy:boolean;limitsLabel:string}>()
const emit=defineEmits<{
 'update:modelValue':[value:boolean]
 save:[value:{ids:number[];patch:RuleBatchPatch}]
 toggle:[value:{ids:number[];enabled:boolean}]
}>()
const form=reactive<RuleBatchPatch>({})
const advanced=ref<string[]>([])
watch(()=>props.modelValue,open=>{if(open){for(const key of Object.keys(form) as (keyof RuleBatchPatch)[])delete form[key];advanced.value=[]}})
function clearField(key:keyof RuleBatchPatch){delete form[key]}
const hasSharedTLS=computed(()=>props.rules.some(r=>!!r.tls_inbound_id||(!!r.ingress_group_id&&(r.sni_names?.length||0)>0)))
const hasUDP=computed(()=>props.rules.some(r=>r.protocol==='udp'))
const ingressNodes=computed(()=>props.nodes.filter(n=>n.ingress_enabled))
const ingressGroupOptions=computed(()=>props.ingressGroups||[])
function udpIngressAllowed(node:RuleNode){return (!node.deny_udp_ingress_creation&&node.ingress_protocol_mode!=='tcp_only')||props.rules.every(r=>r.protocol!=='udp'||r.node_id===node.id)}
function tcpIngressAllowed(node:RuleNode){return (!node.deny_tcp_ingress&&node.ingress_protocol_mode!=='udp_only')||props.rules.every(r=>r.protocol!=='tcp'||r.node_id===node.id)}
function nodeIngressAllowed(node:RuleNode){return udpIngressAllowed(node)&&tcpIngressAllowed(node)}
function groupIngressAllowed(g:RuleIngressGroup){
 if(hasSharedTLS.value&&g.ingress_tls_port<=0)return false
 const denyUDP=g.deny_udp_ingress_creation||g.ingress_protocol_mode==='tcp_only'
 const denyTCP=g.deny_tcp_ingress||g.ingress_protocol_mode==='udp_only'
 if(denyUDP&&props.rules.some(r=>r.protocol==='udp'&&r.ingress_group_id!==g.id))return false
 if(denyTCP&&props.rules.some(r=>r.protocol==='tcp'&&r.ingress_group_id!==g.id))return false
 return true
}
const selectedIngress=computed({
 get:()=>form.ingress_group_id?`group:${form.ingress_group_id}`:form.node_id?`node:${form.node_id}`:undefined,
 set:(v:string|undefined)=>{
  delete form.node_id
  delete form.ingress_group_id
  if(!v)return
  if(v.startsWith('group:'))form.ingress_group_id=Number(v.slice(6))||undefined
  else form.node_id=Number(v.replace('node:',''))||undefined
 }
})
function ruleIngressTarget(r:Rule):{nodeID:number;group?:RuleIngressGroup}{
 if(form.ingress_group_id)return {nodeID:0,group:ingressGroupOptions.value.find(g=>g.id===form.ingress_group_id)}
 if(form.node_id)return {nodeID:form.node_id}
 if(r.ingress_group_id)return {nodeID:0,group:ingressGroupOptions.value.find(g=>g.id===r.ingress_group_id)}
 return {nodeID:r.node_id}
}

const exitChoices=computed(()=>{
 if(!props.rules.length)return []
 const first=ruleIngressTarget(props.rules[0])
 const choices=egressChoices(props.nodes,props.egressGroups||[],first.nodeID,hasUDP.value?'udp':'tcp',first.group)
 return choices.filter(o=>props.rules.every(r=>{
  const target=ruleIngressTarget(r)
  return egressChoices(props.nodes,props.egressGroups||[],target.nodeID,r.protocol||'tcp',target.group).some(v=>v.value===o.value)
 }))
})
const selectedEgress=computed({get:()=>form.egress_node_id==null&&form.egress_group_id==null?undefined:egressValue(form.egress_node_id,form.egress_group_id),set:(v:string|undefined)=>{delete form.egress_node_id;delete form.egress_group_id;if(v){const x=splitEgress(v);if(x.egress_group_id)form.egress_group_id=x.egress_group_id;else form.egress_node_id=x.egress_node_id}}})
watch(exitChoices,()=>{if(selectedEgress.value&&!exitChoices.value.some(o=>o.value===selectedEgress.value))selectedEgress.value=undefined})
function submit(){
 if(props.busy)return
 if(form.node_id&&ingressNodes.value.some(n=>n.id===form.node_id&&!udpIngressAllowed(n))){ElMessage.warning('所选入口为「仅转发 TCP」模式，禁止新增 UDP 入站规则');return}
 if(form.node_id&&ingressNodes.value.some(n=>n.id===form.node_id&&!tcpIngressAllowed(n))){ElMessage.warning('所选入口为「仅转发 UDP」模式，禁止新增 TCP 入站规则');return}
 if(form.ingress_group_id&&ingressGroupOptions.value.some(g=>g.id===form.ingress_group_id&&!groupIngressAllowed(g))){ElMessage.warning('所选入口负载组未配置共享端口或协议模式不兼容当前规则');return}
 const patch:RuleBatchPatch={}
 for(const key of ['node_id','ingress_group_id','egress_node_id','egress_group_id','balance','proxy_accept_enabled','proxy_send_enabled'] as const){
  const value=form[key]
  if(value!==undefined&&value!==null&&value!=='')Object.assign(patch,{[key]:value})
 }
 if(!Object.keys(patch).length){ElMessage.warning('请选择至少一个需要更新的字段');return}
 emit('save',{ids:props.rules.map(r=>r.id),patch})
}
</script>

<template>
 <el-dialog :model-value="modelValue" @update:model-value="emit('update:modelValue',$event)" :title="`批量编辑 ${rules.length} 条规则`" width="480px" top="6vh" class="managed-form-dialog" :close-on-click-modal="!busy" :close-on-press-escape="!busy" :show-close="!busy">
  <p class="subtle">留空保持原值。保存后由节点同步生效，受影响的现有连接可能断开。</p>
  <el-form label-position="top" :disabled="busy" @submit.prevent="submit">
   <el-form-item label="入口（留空不更新）">
    <el-select v-model="selectedIngress" clearable placeholder="保持原入口" data-testid="batch-rule-ingress">
     <el-option-group v-if="ingressGroupOptions.length" label="入口负载组（多入口共享规则）">
      <el-option v-for="g in ingressGroupOptions" :key="'g-'+g.id" :label="`${g.name}（${g.online_count}/${g.member_count} 在线${g.ingress_protocol_mode==='udp_only'?' · 仅 UDP':g.ingress_protocol_mode==='tcp_only'?' · 仅 TCP':''}${g.ingress_tls_port ? ' · 端口 '+g.ingress_tls_port : ' · 未配共享端口'}）`" :value="`group:${g.id}`" :disabled="!groupIngressAllowed(g)"/>
     </el-option-group>
     <el-option-group label="单入口节点">
      <el-option v-for="n in ingressNodes" :key="n.id" :label="n.name+(!udpIngressAllowed(n)?'（仅转发 TCP，禁止 UDP）':!tcpIngressAllowed(n)?'（仅转发 UDP，禁止 TCP）':'')" :value="`node:${n.id}`" :disabled="!nodeIngressAllowed(n)"/>
     </el-option-group>
    </el-select>
    <span class="field-tip">{{hasSharedTLS?'共享 TLS 规则切换至入口负载组后会自动同步到组内全部入口机；切换至单节点时会自动匹配同端口共享 TLS 入站。':'更换入口会重新分配监听端口；选择原入口时保留端口。'}}</span>
   </el-form-item>
   <el-form-item label="出口（留空不更新）">
    <EgressSelect v-model="selectedEgress" :options="exitChoices" clearable @clear="selectedEgress=undefined" placeholder="保持原出口" data-testid="batch-rule-egress"/>
   </el-form-item>
   <el-collapse v-model="advanced">
    <el-collapse-item title="高级选项（留空不更新）" name="advanced">
     <el-form-item label="负载均衡策略">
      <el-select v-model="form.balance" clearable @clear="clearField('balance')" placeholder="保持原策略" data-testid="batch-rule-balance">
       <el-option v-for="item in BALANCE_STRATEGIES" :key="item.value" :label="item.label" :value="item.value"/>
      </el-select>
      <div v-if="form.balance" style="margin-top:6px;padding:8px 10px;border-radius:6px;background:var(--el-fill-color-light);font-size:12px;line-height:1.55;color:var(--el-text-color-regular)">
       <div><strong>运作方式：</strong>{{ balanceStrategyInfo(form.balance).howItWorks }}</div>
       <div style="margin-top:4px"><strong>推荐场景：</strong>{{ balanceStrategyInfo(form.balance).recommendedFor }}</div>
      </div>
     </el-form-item>
     <el-form-item label="接受 Proxy Protocol">
      <el-select v-model="form.proxy_accept_enabled" clearable @clear="clearField('proxy_accept_enabled')" placeholder="保持原设置" :disabled="hasSharedTLS" data-testid="batch-rule-proxy-accept">
       <el-option label="关闭" :value="false"/><el-option label="开启" :value="true" :disabled="hasUDP"/>
      </el-select>
      <span v-if="hasSharedTLS" class="field-tip">共享 TLS 入站的接收设置由管理员统一配置。</span>
     </el-form-item>
     <el-form-item label="发送 Proxy Protocol">
      <el-select v-model="form.proxy_send_enabled" clearable @clear="clearField('proxy_send_enabled')" placeholder="保持原设置" data-testid="batch-rule-proxy-send">
       <el-option label="关闭" :value="false"/><el-option label="开启" :value="true" :disabled="hasUDP"/>
      </el-select>
      <span v-if="hasUDP" class="field-tip">所选规则包含 UDP，只能保持或关闭 Proxy Protocol。</span>
     </el-form-item>
     <p class="field-tip">{{limitsLabel}}</p>
    </el-collapse-item>
   </el-collapse>
  </el-form>
  <div class="batch-state-actions">
   <el-button :disabled="busy" @click="emit('toggle',{ids:rules.map(r=>r.id),enabled:false})"><Icon name="pause"/>暂停选中规则</el-button>
   <el-button :disabled="busy" @click="emit('toggle',{ids:rules.map(r=>r.id),enabled:true})"><Icon name="play"/>恢复选中规则</el-button>
  </div>
  <template #footer><el-button :disabled="busy" @click="emit('update:modelValue',false)">取消</el-button><el-button type="primary" :loading="busy" @click="submit">确定</el-button></template>
 </el-dialog>
</template>

<style scoped>
.batch-state-actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:18px}
.batch-state-actions .el-button{margin-left:0}
</style>
