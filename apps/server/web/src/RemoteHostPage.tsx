import { Alert, Button, Input, Popconfirm, Select, Spin, Tag } from 'antd'
import { ArrowLeftOutlined, PlusOutlined, ReloadOutlined, SendOutlined, StopOutlined } from '@ant-design/icons'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { HarnessClientFrame, HarnessRemoteSession, HarnessSessionEvent, HarnessWorkspaceList } from '@dsh-remote/client-core'
import { RequestError } from './api'
import { connectBrowserHost } from './browser-relay'
import { ThemeToggle } from './ThemeToggle'
import './remote-host.css'

type Connection = Awaited<ReturnType<typeof connectBrowserHost>>
type FrameListener = (frame: HarnessClientFrame) => void

function errorText(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback
}

function record(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

function sessionTitle(session: HarnessRemoteSession): string {
  return session.title?.trim() || (session.blank ? '新会话' : session.sessionId)
}

export function RemoteHostPage({ hostId, onSignedOut }: { hostId: string; onSignedOut: () => void }) {
  const [attempt, setAttempt] = useState(0)
  const [connection, setConnection] = useState<Connection>()
  const [error, setError] = useState('')
  const listeners = useRef(new Set<FrameListener>())

  useEffect(() => {
    const controller = new AbortController()
    let active: Connection | undefined
    let unsubscribe: (() => void) | undefined
    const disconnect = () => {
      unsubscribe?.()
      void active?.close().catch(() => {})
    }

    void connectBrowserHost(hostId, controller.signal, frame => {
      if (controller.signal.aborted) return
      for (const listener of listeners.current) listener(frame)
    }).then(result => {
      if (controller.signal.aborted) {
        void result.close().catch(() => {})
        return
      }
      active = result
      // Idempotent: makes sure the control and event streams are running so the
      // session list sees status and projection changes without polling.
      result.harness.start()
      unsubscribe = result.onClose(() => {
        if (controller.signal.aborted) return
        setError('与 Host 的连接已断开。')
        setConnection(undefined)
        disconnect()
      })
      setConnection(result)
    }).catch(err => {
      if (controller.signal.aborted) return
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(errorText(err, '无法连接 Host。'))
    })

    return () => {
      controller.abort()
      disconnect()
    }
  }, [attempt, hostId, onSignedOut])

  return <div className="remote-host-page">
    <header className="remote-host-bar">
      <Button href="/app/remote" icon={<ArrowLeftOutlined />}>我的设备</Button>
      <h1>{connection?.name ?? 'Web 控制'}</h1>
      <ThemeToggle />
    </header>
    <main id="main-content" className="remote-host-main">
      {connection ? <HostSessions connection={connection} listeners={listeners.current} /> :
        <div className="remote-host-connection">
          {error ? <Alert type="error" showIcon message={error} action={<Button onClick={() => {
            setError('')
            setAttempt(previous => previous + 1)
          }}>重新连接</Button>} /> : <span role="status"><Spin size="small" /> 正在连接 Host…</span>}
        </div>}
    </main>
  </div>
}

function HostSessions({ connection, listeners }: { connection: Connection; listeners: Set<FrameListener> }) {
  const { harness } = connection
  const [sessions, setSessions] = useState<HarnessRemoteSession[]>([])
  const [workspaces, setWorkspaces] = useState<HarnessWorkspaceList>()
  const [selected, setSelected] = useState('')
  const [workspaceId, setWorkspaceId] = useState<string>()
  const [reloading, setReloading] = useState(true)
  const [creating, setCreating] = useState(false)
  const [listError, setListError] = useState('')
  const [createError, setCreateError] = useState('')
  const [revision, setRevision] = useState(0)
  const drafts = useRef(new Map<string, string>())

  useEffect(() => {
    let disposed = false
    setReloading(true)
    setListError('')
    void Promise.allSettled([harness.sessionList(), harness.workspaceList()]).then(([catalog, directories]) => {
      if (disposed) return
      setReloading(false)
      if (directories.status === 'fulfilled') {
        setWorkspaces(directories.value)
        setWorkspaceId(current => directories.value.items.find(item => item.workspaceId === current)?.workspaceId ?? directories.value.items[0]?.workspaceId)
      }
      if (catalog.status === 'rejected') {
        setListError(errorText(catalog.reason, '无法读取会话。'))
        return
      }
      const archived = new Set(directories.status === 'fulfilled' ? directories.value.archivedSessionIds : [])
      const next = catalog.value.filter(session => !session.parentSessionId && session.origin !== 'subagent' && !archived.has(session.sessionId))
        .sort((a, b) => b.updatedAt - a.updatedAt)
      setSessions(next)
      setSelected(current => next.some(item => item.sessionId === current) ? current : next[0]?.sessionId ?? '')
    })
    return () => { disposed = true }
  }, [harness, revision])

  useEffect(() => {
    const listener: FrameListener = ({ payload }) => {
      switch (payload.type) {
        case 'session/added':
        case 'session/removed':
        case 'session/catalog-changed':
          setRevision(current => current + 1)
          break
        case 'session/status':
          if (typeof payload.running === 'boolean') {
            const running = payload.running
            setSessions(current => current.map(session => session.sessionId === payload.sessionId ? { ...session, running } : session))
          }
          break
        case 'session/projection':
          if (payload.key === 'title' && typeof payload.value === 'string' && payload.value.trim()) {
            const title = payload.value
            setSessions(current => current.map(session => session.sessionId === payload.sessionId ? { ...session, title } : session))
          }
          break
      }
    }
    listeners.add(listener)
    return () => { listeners.delete(listener) }
  }, [listeners])

  async function createSession() {
    if (creating) return
    setCreating(true)
    setCreateError('')
    try {
      const { sessionId } = await harness.sessionCreate(workspaceId)
      setSessions(current => current.some(session => session.sessionId === sessionId) ? current : [
        { sessionId, updatedAt: Date.now(), running: false, blank: true }, ...current,
      ])
      setSelected(sessionId)
      setRevision(current => current + 1)
    } catch (err) {
      setCreateError(`新建会话失败。${errorText(err, '')} 请刷新会话列表确认结果。`)
    } finally {
      setCreating(false)
    }
  }

  const session = sessions.find(item => item.sessionId === selected)
  return <div className="remote-sessions">
    <aside className="remote-session-nav" aria-label="会话列表">
      <div className="remote-session-nav-header">
        <h2>会话</h2>
        <Button aria-label="刷新会话列表" title="刷新会话列表" icon={<ReloadOutlined />} loading={reloading} onClick={() => setRevision(value => value + 1)} />
      </div>
      <div className="remote-session-create">
        {workspaces && workspaces.items.length > 1 && <Select aria-label="新会话工作区" value={workspaceId} onChange={setWorkspaceId}
          options={workspaces.items.map(workspace => ({ value: workspace.workspaceId, label: workspace.title || workspace.path }))} />}
        <Button icon={<PlusOutlined />} loading={creating} disabled={reloading && !workspaces} onClick={() => void createSession()}>新建会话</Button>
      </div>
      {listError && <Alert type="error" showIcon message={listError} />}
      {createError && <Alert type="error" showIcon message={createError} />}
      {sessions.length > 0 && <Select className="remote-session-select" aria-label="选择会话" value={selected} onChange={setSelected}
        options={sessions.map(item => ({ value: item.sessionId, label: sessionTitle(item) }))} />}
      <ul className="remote-session-list">
        {sessions.map(item => <li key={item.sessionId}><button type="button" aria-current={selected === item.sessionId ? 'true' : undefined}
          onClick={() => setSelected(item.sessionId)} title={sessionTitle(item)}>
          <span>{sessionTitle(item)}</span>{item.running && <span className="host-status-dot is-online" aria-label="运行中" />}
        </button></li>)}
      </ul>
    </aside>
    {session ? <SessionPane key={session.sessionId} session={session} connection={connection} listeners={listeners} drafts={drafts.current} /> :
      <section className="remote-session-pane remote-session-empty" role="status">
        {reloading ? '正在读取会话…' : listError ? '未能加载会话。' : '暂无会话。'}
      </section>}
  </div>
}

interface TranscriptRow { id: string; role: 'user' | 'assistant'; text: string; time: number }

function transcript(events: HarnessSessionEvent[]): TranscriptRow[] {
  const rows = new Map<string, TranscriptRow>()
  for (const event of events) {
    const { type, data, seq, time } = event
    const step = `${data.turn}:${data.step}`
    const streamId = `stream:${step}`
    if (type === 'assistant/attempt-abandoned') {
      rows.delete(streamId)
    } else if (type === 'assistant/chunk') {
      const chunk = record(data.chunk)
      if (chunk.type !== 'text-delta' || typeof chunk.text !== 'string' || !chunk.text) continue
      const existing = rows.get(streamId)
      if (existing) existing.text += chunk.text
      else rows.set(streamId, { id: streamId, role: 'assistant', text: chunk.text, time })
    } else if (type === 'assistant/message' || type === 'user/message') {
      const role = type === 'user/message' ? 'user' : 'assistant'
      const message = record(data.message ?? data)
      if (role === 'user' && record(message.source).kind !== 'user') continue
      const text = Array.isArray(message.content) ? message.content.map(record).flatMap(block => block.type === 'text' && typeof block.text === 'string' ? [block.text] : []).join('\n') : ''
      if (role === 'assistant') rows.delete(streamId)
      if (text.trim()) {
        const id = `message:${seq}`
        rows.set(id, { id, role, text, time })
      }
    }
  }
  return Array.from(rows.values()).filter(row => row.text.trim())
}

function SessionPane({ session, connection, listeners, drafts }: {
  session: HarnessRemoteSession; connection: Connection; listeners: Set<FrameListener>; drafts: Map<string, string>
}) {
  const { harness } = connection
  const { sessionId } = session
  const [events, setEvents] = useState<HarnessSessionEvent[]>([])
  const [draft, setDraft] = useState(() => drafts.get(sessionId) ?? '')
  const [loading, setLoading] = useState(true)
  const [loadingOlder, setLoadingOlder] = useState(false)
  const [hasMore, setHasMore] = useState(false)
  const [historyError, setHistoryError] = useState('')
  const [followError, setFollowError] = useState('')
  const [actionError, setActionError] = useState('')
  const [sending, setSending] = useState(false)
  const [stopping, setStopping] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const scroll = useRef<HTMLDivElement>(null)
  const keepAtBottom = useRef(true)
  const rows = useMemo(() => transcript(events), [events])

  useEffect(() => {
    let disposed = false
    let buffered: HarnessSessionEvent[] | undefined = []
    setLoading(true)
    setHistoryError('')
    setFollowError('')
    setEvents([])
    setHasMore(false)
    keepAtBottom.current = true
    const listener: FrameListener = ({ payload }) => {
      if (payload.type === 'stream/closed' && payload.reason === 'failed') {
        setFollowError('会话实时连接已中断，请重新读取。')
        return
      }
      if (payload.sessionId !== sessionId || payload.type !== 'session/event') return
      const event = payload.event as HarnessSessionEvent
      if (buffered) buffered.push(event)
      else setEvents(previous => previous.some(item => item.seq === event.seq) ? previous : [...previous, event])
    }
    listeners.add(listener)
    void harness.sessionHistory(sessionId).then(page => {
      if (disposed) return
      const merged = new Map(page.events.map(entry => [entry.event.seq, entry.event]))
      for (const event of buffered ?? []) if (!merged.has(event.seq)) merged.set(event.seq, event)
      buffered = undefined
      setEvents(Array.from(merged.values()))
      setHasMore(page.hasMore && merged.size > 0)
    }).catch(err => {
      if (!disposed) setHistoryError(errorText(err, '无法读取会话记录。'))
    }).finally(() => {
      if (!disposed) setLoading(false)
    })
    return () => {
      disposed = true
      listeners.delete(listener)
    }
  }, [attempt, harness, listeners, sessionId])

  useEffect(() => {
    if (scroll.current && keepAtBottom.current) scroll.current.scrollTop = scroll.current.scrollHeight
  }, [rows])

  async function loadOlder() {
    if (loadingOlder || !events.length) return
    setLoadingOlder(true)
    setActionError('')
    try {
      const before = events[0].seq
      const page = await harness.sessionHistory(sessionId, before)
      const older = page.events.map(entry => entry.event).filter(event => event.seq < before)
      keepAtBottom.current = false
      setEvents(current => [...older, ...current])
      setHasMore(page.hasMore && older.length > 0)
    } catch (err) {
      setActionError(errorText(err, '无法加载更早的记录。'))
    } finally {
      setLoadingOlder(false)
    }
  }

  function changeDraft(value: string) {
    if (value) drafts.set(sessionId, value)
    else drafts.delete(sessionId)
    setDraft(value)
  }

  async function send() {
    if (!draft.trim() || sending) return
    const submitted = draft
    setSending(true)
    setActionError('')
    try {
      await harness.sessionPrompt(sessionId, submitted)
      if (drafts.get(sessionId) === submitted) changeDraft('')
      keepAtBottom.current = true
      if (scroll.current) scroll.current.scrollTop = scroll.current.scrollHeight
    } catch (err) {
      setActionError(`发送失败。${errorText(err, '')} 请先确认会话是否已收到消息。`)
    } finally {
      setSending(false)
    }
  }

  async function stop() {
    if (stopping) return
    setStopping(true)
    setActionError('')
    try {
      await harness.sessionCancel(sessionId)
    } catch (err) {
      setActionError(`停止请求失败。${errorText(err, '')} 请检查会话状态。`)
    } finally {
      setStopping(false)
    }
  }

  return <section className="remote-session-pane" aria-label="当前会话">
    <header className="remote-session-heading">
      <div><h2>{sessionTitle(session)}</h2>{session.cwd && <div className="remote-session-directory" title={session.cwd}>{session.cwd}</div>}</div>
      <Tag color={session.running ? 'processing' : undefined}>{session.running ? '运行中' : '空闲'}</Tag>
    </header>
    <div className="remote-transcript" ref={scroll} onScroll={event => {
      const view = event.currentTarget
      keepAtBottom.current = view.scrollHeight - view.scrollTop - view.clientHeight < 40
    }}>
      {loading && <p role="status" className="remote-transcript-status">正在读取会话记录…</p>}
      {historyError && <Alert type="error" showIcon message={historyError} action={<Button onClick={() => setAttempt(value => value + 1)}>重新读取</Button>} />}
      {hasMore && <Button className="remote-load-older" loading={loadingOlder} onClick={() => void loadOlder()}>加载更早的记录</Button>}
      {!loading && !historyError && !rows.length && <p className="remote-transcript-status">暂无文字消息。</p>}
      {rows.map(row => <article key={row.id} className={`remote-message remote-message-${row.role}`}>
        <div className="remote-message-heading"><strong>{row.role === 'user' ? '用户' : '助手'}</strong>{Number.isFinite(row.time) && <span>{new Date(row.time).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit' })}</span>}</div>
        <div className="remote-message-text">{row.text}</div>
      </article>)}
    </div>
    <form className="remote-composer" onSubmit={event => { event.preventDefault(); void send() }}>
      {actionError && <Alert type="error" showIcon message={actionError} />}
      <Input.TextArea aria-label="消息" value={draft} onChange={event => changeDraft(event.target.value)}
        rows={3} maxLength={65536} placeholder="输入消息" />
      <div className="remote-composer-actions">
        {session.running && <Popconfirm title="停止当前执行？" okText="停止" cancelText="取消" onConfirm={stop}>
          <Button icon={<StopOutlined />} loading={stopping} danger>停止</Button>
        </Popconfirm>}
        <Button type="primary" htmlType="submit" icon={<SendOutlined />} loading={sending}
          disabled={!draft.trim() || loading || Boolean(historyError)}>发送</Button>
      </div>
    </form>
  </section>
}
