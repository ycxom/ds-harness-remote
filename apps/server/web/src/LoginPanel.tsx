// Uses the layout and classes from the upstream LoginPanel.
import { Alert, Button, Card, Form, Input, Typography } from 'antd'
import { GithubOutlined } from '@ant-design/icons'
import { useEffect, useState } from 'react'
import { api, type Account } from './api'
import { ThemeToggle } from './ThemeToggle'
import { SiteFooter } from './SiteFooter'

interface Credentials { email: string; password: string }
interface LoginPanelProps {
  registration: boolean
  alternateHref: string
  onAuthSuccess: (account: Account) => void
  initialError?: string
}

export function LoginPanel({ registration, alternateHref, onAuthSuccess, initialError }: LoginPanelProps) {
  const [availability, setAvailability] = useState<'checking' | 'enabled' | 'disabled' | 'unavailable'>('checking')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(initialError ?? '')
  const [form] = Form.useForm<Credentials>()
  const emailLabel = registration ? '邮箱' : '账号'
  const action = registration ? '注册' : '登录'
  const trimEmail = registration ? (value?: string) => value?.trim() : undefined

  useEffect(() => {
    let active = true
    api<{ enabled: boolean }>('/auth/registration').then(({ enabled }) => {
      if (active) setAvailability(enabled === true ? 'enabled' : 'disabled')
    }).catch(() => {
      if (active) setAvailability('unavailable')
    })
    return () => { active = false }
  }, [])

  async function submit({ email, password }: Credentials) {
    setLoading(true)
    setError('')
    try {
      const result = await api<Account>(registration ? '/auth/register' : '/auth/login', { email: email.trim(), password })
      form.resetFields(['password'])
      onAuthSuccess(result)
    } catch (err) {
      setError(err instanceof Error ? err.message : `${action}失败，请重试。`)
    } finally {
      setLoading(false)
    }
  }

  return <><main className="auth-page">
    <div className="auth-language-menu"><a className="auth-github-link" href="https://github.com/liguobao/dsh-harness-remote" target="_blank" rel="noreferrer"><GithubOutlined /> GitHub</a><ThemeToggle className="auth-theme-toggle" /></div>
    <section className="auth-content">
      <div className="auth-logo-stack"><a className="auth-home-link" href="/" aria-label="返回首页"><img className="auth-brand-icon" src="/brand-whale.webp" alt="" width="48" height="48" /><Typography.Title>DeepSeek Harness Remote</Typography.Title></a></div>
      <Card className="auth-panel">
        <div className="auth-intro"><Typography.Title level={3} className="auth-title">{action}</Typography.Title></div>
        {error && <Alert className="selfhost-auth-error" type="error" showIcon message={error} />}
        {registration && availability !== 'enabled' ? (
          availability === 'checking'
            ? <Typography.Paragraph className="auth-method-hint" role="status">正在检查注册状态…</Typography.Paragraph>
            : <Alert showIcon type={availability === 'disabled' ? 'info' : 'error'} message={availability === 'disabled' ? '此服务器未开放注册。' : '暂时无法检查注册状态，请刷新后重试。'} />
        ) : <Form form={form} layout="vertical" onFinish={submit} requiredMark={false} className="auth-form">
          <Form.Item name="email" label={emailLabel} rules={[
            { required: true, whitespace: true, message: `请输入${emailLabel}` },
            { max: 254, transform: trimEmail, message: `${emailLabel}不能超过 254 个字符` },
            ...(registration ? [{ type: 'email' as const, transform: trimEmail, message: '请输入有效的邮箱地址' }] : []),
          ]}>
            <Input size="large" placeholder={`请输入${emailLabel}`} autoComplete="username" inputMode={registration ? 'email' : undefined} autoCapitalize={registration ? 'none' : undefined} />
          </Form.Item>
          <Form.Item name="password" label="密码" extra={registration ? '使用 12 至 128 个字符' : undefined} rules={[
            { required: true, message: '请输入密码' },
            ...(registration ? [{ async validator(_rule: unknown, value?: string) {
              if (value && (value.length < 12 || value.length > 128)) throw new Error('密码须为 12 至 128 个字符')
            } }] : [{ max: 1024, message: '密码不能超过 1024 个字符' }]),
          ]}>
            <Input.Password size="large" placeholder="请输入密码" autoComplete={registration ? 'new-password' : 'current-password'} />
          </Form.Item>
          <Form.Item className="auth-submit-item"><Button loading={loading} block type="primary" size="large" htmlType="submit">{action}</Button></Form.Item>
        </Form>}
        {(registration || availability === 'enabled') && <p className="auth-switch">
          {registration ? <a href={alternateHref}>返回登录</a> : <a href={alternateHref}>注册账号</a>}
        </p>}
      </Card>
    </section>
  </main><SiteFooter /></>
}
