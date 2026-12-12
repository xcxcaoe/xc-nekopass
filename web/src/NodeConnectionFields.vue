<script setup lang="ts">
import {computed,toRefs,watch} from 'vue'
import type {IngressProtocolMode} from './api'
import type {NodeProtocolsInput} from './node-protocol'
const props=defineProps<{form:NodeProtocolsInput;nodes:{id:number;name:string;ingress_enabled:boolean}[];nodeID:number;managedIngressGroup?:{id:number;name:string;ingress_protocol_mode?:IngressProtocolMode}|null}>()
const {form:nodeForm,nodes,nodeID,managedIngressGroup}=toRefs(props)
defineEmits<{'edit-transport':[];'edit-security':[]}>()
const transportName=computed(()=>({raw_tcp:'raw(tcp)',h2:'h2',h3:'HTTP/3',raw_udp:'raw(udp)'}[nodeForm.value.tunnel_transport]||nodeForm.value.tunnel_transport))
const protocolModeLabels:Record<IngressProtocolMode,string>={both:'TCP + UDP 全部转发',tcp_only:'仅转发 TCP',udp_only:'仅转发 UDP'}
const ingressProtocolMode=computed<IngressProtocolMode>({
 get:()=>{
  if(managedIngressGroup.value?.ingress_protocol_mode)return managedIngressGroup.value.ingress_protocol_mode
  if(nodeForm.value.ingress_protocol_mode==='tcp_only'||nodeForm.value.ingress_protocol_mode==='udp_only'||nodeForm.value.ingress_protocol_mode==='both')return nodeForm.value.ingress_protocol_mode
  if(nodeForm.value.deny_tcp_ingress)return 'udp_only'
  if(nodeForm.value.deny_udp_ingress_creation)return 'tcp_only'
  return 'both'
 },
 set:(mode:IngressProtocolMode)=>{
  nodeForm.value.ingress_protocol_mode=mode
  nodeForm.value.deny_tcp_ingress=mode==='udp_only'
  nodeForm.value.deny_udp_ingress_creation=mode==='tcp_only'
 }
})
const ingressModeHint=computed(()=>ingressProtocolMode.value==='tcp_only'?'仅转发 TCP（普通 TCP 与共享 TLS/SNI）：保存后 3 秒内热关闭本机全部 UDP 与 QUIC 跳跃监听端口，禁止新增/迁入 UDP 规则，对外不暴露任何 UDP 端口。':ingressProtocolMode.value==='udp_only'?'仅转发 UDP（普通 UDP 与共享 QUIC/SNI）：保存后 3 秒内热关闭本机全部 TCP 与共享 TLS TCP 监听端口，禁止新增/迁入 TCP 规则，适合纯 Hysteria2 / TUIC 抗扫描入口机。':'TCP + UDP 全部转发（默认，兼容全部旧节点）：同时允许 TCP/TLS 与 UDP/QUIC 入站转发，未启用对应协议规则时不会自动暴露多余端口。')
watch(()=>nodeForm.value.tunnel_transport,transport=>{if(transport==='h3'){nodeForm.value.tunnel_security='tls';nodeForm.value.tls.fingerprint='off'};if(transport==='raw_udp')nodeForm.value.tls.fingerprint='off'},{immediate:true})
</script>
<template>
 <div data-testid="node-connection-fields">
  <div class="form-section-title">节点带宽</div>
  <div class="form-grid">
   <el-form-item label="上行带宽"><el-input-number v-model="nodeForm.bandwidth_up_mbps" :min="0" :max="1000000" :precision="0" data-testid="bandwidth-up"/><span class="field-tip">Mbps · 节点向外发送</span></el-form-item>
   <el-form-item label="下行带宽"><el-input-number v-model="nodeForm.bandwidth_down_mbps" :min="0" :max="1000000" :precision="0" data-testid="bandwidth-down"/><span class="field-tip">Mbps · 节点接收</span></el-form-item>
  </div>
  <p class="field-tip">请填写准确的带宽数值，填写高于实际带宽的数值会导致大幅丢包和延迟</p>
  <p class="field-tip">启用 Brutal 的线路需在入口、出口均填写上下行带宽；0 表示未填写。</p>
  <div class="form-section-title">入口配置</div>
  <el-form-item label="允许作为入口"><el-switch v-model="nodeForm.ingress_enabled"/></el-form-item>
  <el-form-item label="入口tcp Brutal">
   <el-switch v-model="nodeForm.client_tcp_brutal_enabled" data-testid="client-tcp-brutal-enabled"/>
   <span class="field-tip switch-hint">仅在你入口安装了tcp brutal的时候再打开，并且请确保上方带宽设置正确</span>
  </el-form-item>
  <el-form-item label="入站转发协议模式">
   <el-alert v-if="managedIngressGroup" type="info" show-icon :closable="false" style="margin-bottom:8px;width:100%" :title="`本节点已归属入口负载组「${managedIngressGroup.name}」，协议模式由该组统一管控（当前：${protocolModeLabels[managedIngressGroup.ingress_protocol_mode || 'both']}），请前往「节点组 → 编辑」统一修改，避免组内机器配置分裂。`"/>
   <el-radio-group v-model="ingressProtocolMode" :disabled="!!managedIngressGroup" data-testid="ingress-protocol-mode">
    <el-radio-button value="both" data-testid="ingress-mode-both">TCP + UDP 全部转发</el-radio-button>
    <el-radio-button value="tcp_only" data-testid="ingress-mode-tcp-only">仅转发 TCP</el-radio-button>
    <el-radio-button value="udp_only" data-testid="ingress-mode-udp-only">仅转发 UDP</el-radio-button>
   </el-radio-group>
   <span class="field-tip">{{ingressModeHint}}（仅限制入站协议，不影响本机作为出口节点；切换回「全部转发」后原有规则 3 秒内自动热恢复。）</span>
  </el-form-item>
  <el-form-item v-if="nodeForm.ingress_enabled" label="允许用户选择直转">
   <el-switch v-model="nodeForm.allow_direct"/>
   <span class="field-tip switch-hint">关闭后，此入口的规则必须选择已关联的出口节点。</span>
  </el-form-item>
  <el-form-item label="入口流量倍率"><el-input v-model="nodeForm.ingress_multiplier" type="number" min="0" max="1000" step="0.0001" data-testid="ingress-multiplier"><template #append>倍</template></el-input></el-form-item>
  <slot name="ingress-actions"/>
  <div class="form-section-title">出口配置</div>
  <el-form-item label="作为出口节点">
   <el-switch v-model="nodeForm.tunnel_exit_enabled"/>
   <span class="field-tip switch-hint">关闭时仍可编辑并保存配置，启用出口后生效。</span>
  </el-form-item>
  <el-form-item label="出口流量倍率"><el-input v-model="nodeForm.egress_multiplier" type="number" min="0" max="1000" step="0.0001" data-testid="egress-multiplier"><template #append>倍</template></el-input><span class="field-tip">消耗额度 = 实际流量 ×（入口倍率 + 所选出口倍率）。直转只计算入口倍率，合计 0 倍不消耗额度。</span></el-form-item>
  <div class="form-grid">
   <el-form-item label="隧道对外地址"><el-input v-model="nodeForm.tunnel_public_host" placeholder="入口节点可访问的域名或 IP"/></el-form-item>
   <el-form-item label="出口监听地址"><el-input v-model="nodeForm.tunnel_listen_host" placeholder="0.0.0.0"/></el-form-item>
   <el-form-item label="出口监听端口"><el-input-number v-model="nodeForm.tunnel_listen_port" :min="0" :max="65535"/><span class="field-tip">0 表示未配置；启用出口时须填写端口。</span></el-form-item>
   <el-form-item label="公网隧道端口">
    <el-input-number v-model="nodeForm.tls.public_port" :min="0" :max="65535"/>
    <span class="field-tip">0 使用监听端口；支持端口映射。</span>
   </el-form-item>
  </div>
  <el-form-item label="允许哪些入口使用此出口">
   <el-select v-model="nodeForm.allowed_ingress_ids" multiple filterable placeholder="选择入口节点">
    <el-option v-for="n in nodes.filter(n=>n.id!==nodeID&&n.ingress_enabled)" :key="n.id" :label="n.name" :value="n.id"/>
   </el-select>
   <span class="field-tip">用户还需要同时获得入口和出口所属节点组的套餐权限。</span>
  </el-form-item>
  <el-form-item label="传输协议">
   <div class="admin-actions">
    <el-tag data-testid="node-transport-summary">{{transportName}}</el-tag>
    <el-tag data-testid="node-security-summary" type="info">{{nodeForm.tunnel_security==='tls'?'TLS':nodeForm.tunnel_security==='random'?'全随机加密':'不加密'}}</el-tag>
    <el-button type="primary" plain @click="$emit('edit-transport')">编辑传输协议</el-button>
    <el-button plain @click="$emit('edit-security')">安全性设置</el-button>
   </div>
  </el-form-item>
 </div>
</template>
