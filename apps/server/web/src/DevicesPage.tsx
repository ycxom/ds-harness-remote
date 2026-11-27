import { Alert, Button, Card, Empty, Input, Layout, List, Popconfirm, Space, Table, Tag, Tooltip, Typography } from 'antd'
import { DeleteOutlined, EditOutlined, ExportOutlined, GithubOutlined, ReloadOutlined, UndoOutlined } from '@ant-design/icons'
import type { TableColumnsType } from 'antd'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, RequestError, type Device, type DeviceList } from './api'
import { ThemeToggle } from './ThemeToggle'
import { SiteFooter } from './SiteFooter'
const { Paragraph, Text, Title } = Typography
const PLATFORM_NAMES: Record<string, string> = { darwin: 'macOS', win32: 'Windows', linux: 'Linux', android: 'Android', ios: 'iOS' }
const formatTime = (value?: number) => value ? new Date(value).toLocaleString('zh-CN', { hour12: false }) : '—'
const platformName = (platform: string) => PLATFORM_NAMES[platform] ?? platform
const roleName = (role: Device['role']) => role === 'host' ? 'Host' : '客户端'
type DeviceGroup = Device & { groupId: string; members: Device[] }
const deviceActions = {
  revoke: { suffix: '', method: 'DELETE', label: '撤销' },
  restore: { suffix: '/restore', method: 'POST', label: '恢复' },
  purge: { suffix: '/purge', method: 'DELETE', label: '彻底删除' },
} as const
type DeviceAction = keyof typeof deviceActions

function webControlHref(hostId: string, serverUrl?: string): string {
  const path = `/app/remote/host/${encodeURIComponent(hostId)}`
  if (window.isSecureContext || !serverUrl) return path
  try {
    const server = new URL(serverUrl)
    if (server.protocol === 'https:') return new URL(path, server.origin).href
  } catch { /* Keep the local route when no HTTPS origin is configured. */ }
  return path
}

function groupDevices(items: Device[]): DeviceGroup[] {
  const groups = new Map<string, Device[]>()
  for (const device of items) {
    const id = device.groupId ?? device.deviceId
    const members = groups.get(id) ?? []
    members.push(device)
    groups.set(id, members)
  }
  return Array.from(groups, ([groupId, members]) => {
    const host = members.find(device => device.role === 'host')
    const primary = members.find(device => device.deviceId === groupId) ?? host ?? members[0]!
    return {
      ...primary, groupId, members,
      online: members.some(device => device.online && !device.revoked),
      revoked: members.every(device => device.revoked),
      revokedAt: Math.max(...members.map(device => device.revokedAt ?? 0)),
      lastSeenAt: Math.max(...members.map(device => device.lastSeenAt ?? 0)),
      harnessVersion: host?.harnessVersion,
    }
  })
}
// Below this width a seven-column table only scrolls sideways, so the same data is
// rendered as a list instead.
const NARROW_QUERY = '(max-width: 640px)'
function useNarrow() {
  const [narrow, setNarrow] = useState(() => window.matchMedia(NARROW_QUERY).matches)
  useEffect(() => {
    const query = window.matchMedia(NARROW_QUERY)
    const update = () => setNarrow(query.matches)
    update()
    query.addEventListener('change', update)
    return () => query.removeEventListener('change', update)
  }, [])
  return narrow
}
export function DevicesPage({ account, onSignedOut }: { account: string; onSignedOut: () => void }) {
  const [result, setResult] = useState<DeviceList>()
  const [loading, setLoading] = useState(true)
  const [loggingOut, setLoggingOut] = useState(false)
  const [launchingNative, setLaunchingNative] = useState<string>()
  const [error, setError] = useState('')
  const [updated, setUpdated] = useState('')
  const [renaming, setRenaming] = useState<DeviceGroup>()
  const [newName, setNewName] = useState('')
  const [savingName, setSavingName] = useState(false)
  const [pending, setPending] = useState<{ deviceId: string; action: DeviceAction }>()
  const narrow = useNarrow()
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try {
      // status=all: the account view owns tombstones too, so revoked devices stay
      // visible and restorable instead of disappearing from the list.
      const data = await api<DeviceList>('/account/devices?status=all')
      setResult(data); setUpdated(new Date().toLocaleTimeString('zh-CN'))
    } catch (err) {
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(err instanceof Error ? err.message : '加载失败，请重试。')
    } finally { setLoading(false) }
  }, [onSignedOut])
  async function submitRename() {
    if (!renaming) return
    const name = newName.trim()
    if (!name) { setError('设备名称不能为空'); return }
    setSavingName(true); setError('')
    try {
      await api(`/account/device-groups/${encodeURIComponent(renaming.groupId)}`, { name }, 'PATCH')
      setRenaming(undefined); await load()
    } catch (err) { setError(err instanceof Error ? err.message : '改名失败，请重试。') }
    finally { setSavingName(false) }
  }
  async function updateDevice(d: Device, action: DeviceAction) {
    if (pending) return
    const { suffix, method, label } = deviceActions[action]
    setPending({ deviceId: d.deviceId, action }); setError('')
    try {
      await api(`/account/devices/${encodeURIComponent(d.deviceId)}${suffix}`, undefined, method)
      setRenaming(group => group?.members.some(member => member.deviceId === d.deviceId) ? undefined : group)
      await load()
    } catch (err) {
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(err instanceof Error ? err.message : `${label}失败，请重试。`)
    } finally { setPending(undefined) }
  }
  const isPending = (d: Device, action: DeviceAction) => pending?.deviceId === d.deviceId && pending.action === action
  useEffect(() => { void load() }, [load])
  async function logout() {
    setLoggingOut(true)
    try { await api('/auth/logout', {}); onSignedOut() }
    catch (err) { setError(err instanceof Error ? err.message : '退出失败，请重试。') }
    finally { setLoggingOut(false) }
  }
  const { active, revoked, online } = useMemo(() => {
    const items = groupDevices(result?.items ?? [])
    const activeItems = items.filter(d => !d.revoked).sort((a, b) => Number(b.online) - Number(a.online))
    return {
      active: activeItems,
      revoked: items.filter(d => d.revoked).sort((a, b) => (b.revokedAt ?? 0) - (a.revokedAt ?? 0)),
      online: activeItems.filter(d => d.online).length,
    }
  }, [result])
  const beginRename = (d: DeviceGroup) => { setRenaming(d); setNewName(d.name) }
  const renameField = () => <Space size={6} className="device-rename-field">
    <Input size="small" value={newName} autoFocus maxLength={80} style={{ width: 180 }} onChange={event => setNewName(event.target.value)} onPressEnter={() => void submitRename()} onKeyDown={event => { if (event.key === 'Escape') setRenaming(undefined) }} />
    <Button size="small" type="primary" loading={savingName} onClick={() => void submitRename()}>保存</Button>
    <Button size="small" onClick={() => setRenaming(undefined)}>取消</Button>
  </Space>
  const revokeAction = (d: Device) => <Popconfirm
    title={`撤销 ${roleName(d.role)} 权限`}
    description={`“${d.name}”的此角色会立即断开。恢复后可在设备上重新授权。`}
    okText="撤销" cancelText="取消" okButtonProps={{ danger: true }} onConfirm={() => updateDevice(d, 'revoke')}>
    <Button type="text" size="small" danger icon={<DeleteOutlined />} loading={isPending(d, 'revoke')} disabled={Boolean(pending)} aria-label={`撤销设备 ${d.name}`}>撤销</Button>
  </Popconfirm>
  const restoreAction = (d: Device) => <Tooltip title="恢复后该设备可用原身份重新授权连接">
    <Button type="text" size="small" icon={<UndoOutlined />} loading={isPending(d, 'restore')} disabled={Boolean(pending)} onClick={() => void updateDevice(d, 'restore')} aria-label={`恢复设备 ${d.name}`}>恢复</Button>
  </Tooltip>
  const purgeAction = (d: Device) => <Popconfirm
    title={`彻底删除 ${roleName(d.role)}？`}
    description={`“${d.name}”的此角色记录将无法恢复。再次连接时需重新授权。`}
    okText="彻底删除" cancelText="取消" okButtonProps={{ danger: true }} onConfirm={() => updateDevice(d, 'purge')}>
    <Button type="text" size="small" danger loading={isPending(d, 'purge')} disabled={Boolean(pending)} aria-label={`彻底删除 ${d.name} 的 ${roleName(d.role)}`}>彻底删除</Button>
  </Popconfirm>
  const groupRoles = (group: DeviceGroup) => <Space size={[0, 4]} wrap>
    {group.members.map(member => <Tag key={member.deviceId} color={member.online && !member.revoked ? 'green' : undefined}>
      {roleName(member.role)} · {member.revoked ? '已撤销' : member.online ? '在线' : '离线'}
    </Tag>)}
  </Space>
  async function launchNativeWeb(hostId: string) {
    if (launchingNative) return
    setLaunchingNative(hostId)
    setError('')
    const popup = window.open('', '_blank')
    try {
      if (!popup) throw new Error('浏览器拦截了新标签页，请允许弹出窗口后重试。')
      const { launchUrl, ticket } = await api<{ launchUrl: string; ticket: string }>('/account/native-web-ticket', { hostId })
      const url = new URL(launchUrl)
      if (url.protocol !== 'https:' || url.origin === location.origin || url.username || url.password
        || url.pathname !== '/native-web' || url.search || url.hash || !/^[A-Za-z0-9_-]{43}$/.test(ticket)) {
        throw new Error('原生 Web 启动地址无效。')
      }
      const handoff = new AbortController()
      window.addEventListener('message', event => {
        if (event.source !== popup || event.origin !== url.origin || event.data !== 'dsh-native-web-ready') return
        popup.postMessage({ kind: 'dsh-native-web-grant', ticket }, url.origin)
        handoff.abort()
      }, { signal: AbortSignal.any([handoff.signal, AbortSignal.timeout(15_000)]) })
      popup.location.replace(url.href)
    } catch (err) {
      popup?.close()
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(err instanceof Error ? err.message : '无法打开原生 DSH Web。')
    } finally { setLaunchingNative(undefined) }
  }
  const webControlAction = (host: Device) => {
    const nativeAvailable = result?.nativeWebAvailable && host.online
    return <>
      {nativeAvailable && <Button size="small" type="link" icon={<ExportOutlined />}
        loading={launchingNative === host.deviceId} onClick={() => void launchNativeWeb(host.deviceId)}>Web 控制</Button>}
      <Button size="small" type="link" icon={<ExportOutlined />}
        href={webControlHref(host.deviceId, result?.serverUrl)} target="_blank" rel="noopener noreferrer">
        {nativeAvailable ? '基础控制' : 'Web 控制'}
      </Button>
    </>
  }
  const groupActions = (group: DeviceGroup) => <Space direction="vertical" size={2}>
    {group.members.map(member => <Space key={member.deviceId} direction="vertical" size={0}>
      {member.role === 'host' && !member.revoked && webControlAction(member)}
      <Space size={4}>
        {group.members.length > 1 && <Text type="secondary">{roleName(member.role)}</Text>}
        {member.revoked ? <Space size={0} direction={narrow ? 'vertical' : 'horizontal'}>
          {restoreAction(member)}
          {purgeAction(member)}
        </Space> : revokeAction(member)}
      </Space>
    </Space>)}
  </Space>
  const nameColumn: TableColumnsType<DeviceGroup>[number] = {
    title: '设备名称', dataIndex: 'name', key: 'name', render: (name: string, d) => renaming?.groupId === d.groupId
      ? renameField()
      : <Space size={10}>
          <span className={`host-status-dot ${d.online && !d.revoked ? 'is-online' : ''}`} />
          <Text strong className="selfhost-device-name">{name}</Text>
          <Button type="text" size="small" icon={<EditOutlined />} aria-label="修改设备名称" onClick={() => beginRename(d)} />
        </Space>,
  }
  const commonColumns: TableColumnsType<DeviceGroup> = [
    { title: '组别', key: 'roles', render: (_: unknown, group) => groupRoles(group) },
    { title: '系统', dataIndex: 'platform', key: 'platform', render: platformName },
    { title: '插件版本', dataIndex: 'clientVersion', key: 'clientVersion' },
    { title: 'Harness 版本', dataIndex: 'harnessVersion', key: 'harnessVersion', render: (value?: string) => value || '—' },
    { title: '最近在线', dataIndex: 'lastSeenAt', key: 'lastSeenAt', render: formatTime },
  ]
  const actionsColumn: TableColumnsType<DeviceGroup>[number] = {
    title: '操作', key: 'actions', render: (_: unknown, group) => groupActions(group),
  }
  const activeColumns = [nameColumn, ...commonColumns, actionsColumn]
  const revokedColumns: TableColumnsType<DeviceGroup> = [
    nameColumn,
    ...commonColumns,
    { title: '撤销时间', dataIndex: 'revokedAt', key: 'revokedAt', render: formatTime },
    actionsColumn,
  ]
  // Compact rendering used under NARROW_QUERY.
  const deviceList = (items: DeviceGroup[], revokedList: boolean) => <List
    className="device-list" size="small" dataSource={items} loading={loading} rowKey="groupId"
    renderItem={d => <List.Item className="device-list-item" actions={[groupActions(d)]}>
      <div className="device-list-body">
        {renaming?.groupId === d.groupId ? renameField() : <div className="device-list-title">
          <span className={`host-status-dot ${d.online && !d.revoked ? 'is-online' : ''}`} />
          <Text strong className="selfhost-device-name">{d.name}</Text>
          <Button type="text" size="small" icon={<EditOutlined />} aria-label="修改设备名称" onClick={() => beginRename(d)} />
        </div>}
        <div className="device-list-meta">
          {groupRoles(d)}
          <Text type="secondary">{platformName(d.platform)} · {d.clientVersion}</Text>
          {revokedList
            ? <Text type="secondary">撤销于 {formatTime(d.revokedAt)}</Text>
            : d.harnessVersion ? <Text type="secondary">Harness {d.harnessVersion}</Text> : null}
        </div>
      </div>
    </List.Item>} />
  return <>
    <Layout.Header className="topbar product-topbar"><div className="topbar-inner"><div className="topbar-brand-group is-product"><a className="topbar-brand" href="/" aria-label="返回首页"><img className="topbar-brand-mark" src="/brand-whale.webp" alt="" width="40" height="40" /><span className="topbar-brand-copy"><Title level={3}>DeepSeek Harness Remote</Title><small>安全远程访问</small></span></a></div><div className="topbar-actions"><a className="topbar-github-link product-github-link" href="https://github.com/liguobao/dsh-harness-remote" target="_blank" rel="noreferrer" aria-label="GitHub"><GithubOutlined /> GitHub</a><ThemeToggle /><Button type="text" loading={loggingOut} onClick={() => void logout()}>退出登录</Button></div></div></Layout.Header>
    <Layout.Content className="product-content selfhost-content" id="main-content">
      <div className="app-area"><div className="workspace-view"><div className="hosts-page">
        <header className="workspace-page-header"><div><Title level={2}>我的设备</Title><Paragraph className="selfhost-account">{account}</Paragraph></div><Space className="workspace-page-actions" wrap><Button icon={<ReloadOutlined />} onClick={() => void load()} loading={loading}>刷新</Button></Space></header>
        {error && <Alert className="selfhost-error" type="error" showIcon message={error} />}
        <Card className="page-card selfhost-connection" title="服务地址"><Paragraph><Text code className="selfhost-address">{result?.serverUrl ?? '加载中…'}</Text></Paragraph><Paragraph>Host 和客户端使用此地址。</Paragraph></Card>
        <Card className="page-card hosts-list-card" title="在线设备" extra={result ? <Text type="secondary">{online} / {active.length} 台在线</Text> : undefined}>
          {!error && !loading && !active.length
            ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无设备" />
            : narrow
              ? deviceList(active, false)
              : <Table<DeviceGroup> rowKey="groupId" columns={activeColumns} dataSource={active} loading={loading} pagination={false} scroll={{ x: 'max-content' }} />}
        </Card>
        <Card className="page-card hosts-list-card" title="已撤销" extra={<Text type="secondary">{revoked.length} 台</Text>}>
          {!revoked.length
            ? <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="没有已撤销的设备" />
            : narrow
              ? deviceList(revoked, true)
              : <Table<DeviceGroup> rowKey="groupId" columns={revokedColumns} dataSource={revoked} pagination={false} scroll={{ x: 'max-content' }} />}
        </Card>
        {updated && <Paragraph className="selfhost-caption" type="secondary">更新于 {updated}</Paragraph>}
      </div></div></div>
    </Layout.Content><SiteFooter />
  </>
}
