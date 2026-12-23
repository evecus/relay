import React from 'react'
import { useConfig } from './ConfigContext'
import { FormRow, Input, Select, Toggle } from '../../components/ui'
import { StringListEditor } from './ListEditor'

const EMPTY_RA = {
  enable: false,
  interface: '',
  preference: 'medium',
  interval: 30,
  managed: false,
  other: true,
  'router-lifetime': 1800,
  rdnss: [],
  'dns-lifetime': null,
  'suppress-other-routers': false,
}

export default function RaTab() {
  const { config, update } = useConfig()
  const ra = config.ra || EMPTY_RA
  const set = (key, value) => update(['ra'], { ...ra, [key]: value })

  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <p className="text-sm text-slate-500">
          发送 IPv6 路由通告（Router Advertisement），供设备自动配置 IPv6。对应配置文件顶层 <code>ra:</code> 段。
        </p>
        <Toggle checked={!!ra.enable} onChange={(v) => set('enable', v)} label="启用" />
      </div>

      {ra.enable && (
        <div className="divide-y divide-slate-50">
          <FormRow label="网卡">
            <Input value={ra.interface} onChange={(e) => set('interface', e.target.value)} placeholder="eth0" />
          </FormRow>
          <FormRow label="路由优先级">
            <Select value={ra.preference} onChange={(e) => set('preference', e.target.value)}>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
            </Select>
          </FormRow>
          <FormRow label="最大通告间隔（秒）" hint="RFC 4861 MaxRtrAdvInterval；实际间隔在其 33%~100% 间随机">
            <Input type="number" min={4} value={ra.interval} onChange={(e) => set('interval', Number(e.target.value))} />
          </FormRow>
          <FormRow label="Managed 标志" hint="提示客户端通过 DHCPv6 获取地址">
            <Toggle checked={!!ra.managed} onChange={(v) => set('managed', v)} />
          </FormRow>
          <FormRow label="Other 标志" hint="提示客户端通过 DHCPv6 获取其它配置（如 DNS）">
            <Toggle checked={!!ra.other} onChange={(v) => set('other', v)} />
          </FormRow>
          <FormRow label="路由器生命周期（秒）">
            <Input type="number" min={0} value={ra['router-lifetime']} onChange={(e) => set('router-lifetime', Number(e.target.value))} />
          </FormRow>
          <FormRow label="RDNSS（下发的 DNS 服务器）">
            <StringListEditor items={ra.rdnss || []} onChange={(v) => set('rdnss', v)} placeholder="2001:db8::1" />
          </FormRow>
          <FormRow label="DNS 生命周期（秒）" hint="留空则默认 3 × 最大通告间隔">
            <Input
              type="number"
              min={0}
              value={ra['dns-lifetime'] ?? ''}
              onChange={(e) => set('dns-lifetime', e.target.value === '' ? null : Number(e.target.value))}
              placeholder="默认 3 × 间隔"
            />
          </FormRow>
          <FormRow label="抑制其它路由器" hint="从上游路由器自身的 link-local 发送 Router Lifetime=0 的 RA">
            <Toggle checked={!!ra['suppress-other-routers']} onChange={(v) => set('suppress-other-routers', v)} />
          </FormRow>
        </div>
      )}
    </div>
  )
}
