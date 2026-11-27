export interface Account { account: string; isAdmin?: boolean }
export interface Device {
  deviceId: string; name: string; role: 'host' | 'client'; platform: string;
  clientVersion: string; harnessVersion?: string; online: boolean; lastSeenAt?: number;
  revoked: boolean; revokedAt?: number; groupId?: string;
}
export interface DeviceCounts { active: number; revoked: number }
export interface DeviceList { items: Device[]; serverUrl: string; transport: string; counts?: DeviceCounts; nativeWebAvailable?: true }
export type DeviceStatus = 'active' | 'revoked' | 'all'
export interface QrSession { qrId: string; scanUrl: string; expiresIn: number; provider?: string }
export type QrPollResult = { status: 'pending' | 'expired' } | { status: 'complete'; token: string; account?: string }
export class RequestError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}
export async function api<T>(path: string, body?: unknown, method?: 'GET' | 'POST' | 'DELETE' | 'PATCH'): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api/v1${path}`, {
      method: method ?? (body === undefined ? 'GET' : 'POST'),
      credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(10000),
    })
  } catch { throw new RequestError('连接失败，请重试。', 0) }
  const data = await response.json()
  if (!response.ok) {
    const messages: Record<string, string> = {
      AUTH_INVALID: '账号或密码错误，请重试。',
      ACCOUNT_AUTH_REQUIRED: '登录已过期，请重新登录。',
      REGISTRATION_DISABLED: '此服务器未开放注册。',
      ACCOUNT_EXISTS: '此邮箱已注册，请直接登录。',
      INVALID_MESSAGE: '请求内容无效，请检查后重试。',
      RATE_LIMITED: '请求频繁，请稍后重试。',
      DEVICE_NOT_FOUND: '设备不存在，请刷新后重试。',
      DEVICE_REVOKED: '该设备已被撤销，请重新登录。',
      DEVICE_NOT_REVOKED: '请先撤销该角色，再彻底删除。',
      QR_EXPIRED: '二维码已过期，请重新生成。',
      QR_ALREADY_APPROVED: '该二维码已被使用。',
    }
    throw new RequestError(messages[data.error?.code] ?? '请求失败，请稍后重试。', response.status)
  }
  return data as T
}
