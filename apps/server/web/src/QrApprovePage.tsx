// Browser-side approval for device QR sign-in.
//
// The device (a Host or client) starts a QR session and shows `scanUrl`; the user
// opens that URL here while already signed in to the account, approves it, and the
// device polls the session out as a normal account session token.
import { Alert, Button, Card, Result, Space, Typography } from 'antd'
import { QrcodeOutlined } from '@ant-design/icons'
import { useState } from 'react'
import { api, RequestError } from './api'
import { ThemeToggle } from './ThemeToggle'
import { SiteFooter } from './SiteFooter'
const { Paragraph, Text, Title } = Typography
export function QrApprovePage({ account, qrId, onSignedOut }: { account: string; qrId: string; onSignedOut: () => void }) {
  const [approved, setApproved] = useState(false)
  const [approving, setApproving] = useState(false)
  const [error, setError] = useState('')
  async function approve() {
    setApproving(true); setError('')
    try {
      await api(`/auth/oauth/qr/${encodeURIComponent(qrId)}/approve`, {})
      setApproved(true)
    } catch (err) {
      if (err instanceof RequestError && err.status === 401) onSignedOut()
      else setError(err instanceof Error ? err.message : '授权失败，请重试。')
    } finally { setApproving(false) }
  }
  return <>
    <main className="auth-page">
      <div className="auth-language-menu"><ThemeToggle className="auth-theme-toggle" /></div>
      <section className="auth-content">
        <div className="auth-logo-stack"><a className="auth-home-link" href="/" aria-label="返回首页"><img className="auth-brand-icon" src="/brand-whale.webp" alt="" width="48" height="48" /><Title>DeepSeek Harness Remote</Title></a></div>
        <Card className="auth-panel">
          {approved
            ? <Result status="success" title="已授权" subTitle="设备将自动完成登录，可以关闭此页面。" />
            : <>
                <div className="auth-intro"><Title level={3} className="auth-title">设备扫码登录</Title><Paragraph type="secondary">确认是你本人的设备后点击授权，该设备会以 <Text code>{account}</Text> 的身份接入。</Paragraph></div>
                {error && <Alert className="selfhost-auth-error" type="error" showIcon message={error} />}
                <Space direction="vertical" size={16} style={{ width: '100%' }}>
                  <Text type="secondary" className="selfhost-address"><QrcodeOutlined /> 会话 {qrId.slice(0, 8)}…</Text>
                  <Button block type="primary" size="large" loading={approving} onClick={() => void approve()}>授权此设备</Button>
                  <Button block size="large" href="/app/remote">取消</Button>
                </Space>
              </>}
        </Card>
      </section>
    </main><SiteFooter />
  </>
}
