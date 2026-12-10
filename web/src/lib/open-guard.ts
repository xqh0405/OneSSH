/**
 * 新窗口打开的协议白名单。
 *
 * 终端里的 OSC 8 超链接由**远端主机**决定内容：`ghostty-web` 在按住 Ctrl/Cmd 点击时
 * 直接 `window.open(uri)`，不校验协议。`javascript:` 这类地址在部分浏览器/场景下
 * 会在本页上下文执行——那是「远端内容 → 浏览器动作」的唯一通道，也是唯一可能把
 * 终端输出变成同源脚本的地方。
 *
 * 这里在应用入口给 window.open 包一层：只放行 http(s) 与站内相对路径，
 * 其余一律拒绝并留一条控制台告警。选择包 window.open 而不是改第三方库内部，
 * 是因为库里的链接检测器是私有的，依赖它的字段名会在升级时静默失效。
 */
const SAFE_SCHEMES = /^https?:\/\//i

/** guardOpenTarget 判断一个地址是否允许被 window.open 打开。 */
export function guardOpenTarget(url: string | URL | undefined | null): string | null {
  const raw = String(url ?? '').trim()
  // 无参或空串等价于 about:blank，不是远端可控内容
  if (!raw) return ''
  // 站内相对路径：下载与侧栏链接都走这个形态
  if (raw.startsWith('/') || raw.startsWith('#')) return raw
  if (SAFE_SCHEMES.test(raw)) return raw
  // 大小写与前后空白都可能是绕过手法，这里统一按小写前缀判断
  return null
}

/** installOpenGuard 在应用启动时调用一次；重复调用无副作用。 */
export function installOpenGuard() {
  if (typeof window === 'undefined') return
  const target = window as typeof window & { __onesshOpenGuarded?: boolean }
  if (target.__onesshOpenGuarded) return
  target.__onesshOpenGuarded = true

  const nativeOpen = window.open.bind(window)
  window.open = (url?: string | URL, windowName?: string, features?: string) => {
    const safe = guardOpenTarget(url)
    if (safe === null) {
      // 拒绝时返回 null，与弹窗被拦时的行为一致，调用方无需特判
      console.warn('[onessh] 已拦截非 http(s) 的新窗口打开请求')
      return null
    }
    return nativeOpen(safe, windowName, features)
  }
}
