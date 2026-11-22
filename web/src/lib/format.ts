/** 字节数人类可读（沿用旧 App.tsx 的分档逻辑） */
export function formatBytes(n: number) {
  if (n < 1024) return `${n} B`
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / 1048576).toFixed(1)} MiB`
}

/** 后端时间戳统一为「秒」，与 JS 的毫秒差一个量级——集中转换避免各页面漏乘 1000 */
export function formatTime(unixSec: number) {
  return new Date(unixSec * 1000).toLocaleString()
}

/** 百分比，缺值显破折号 */
export function formatPct(v: number | null | undefined, digits = 1) {
  if (v == null || Number.isNaN(v)) return '—'
  return `${v.toFixed(digits)}%`
}

/**
 * 公钥统一整理成一行 authorized_keys 条目：去掉 MarshalAuthorizedKey 带的换行，
 * 缺算法前缀时补 ssh-ed25519。粘贴进 authorized_keys 或 Git 平台时前缀不能少，
 * 所以复制与展示都用这个结果，避免"看着有前缀、复制出来只有 base64"。
 */
export function publicKeyLine(publicKey: string): string {
  const line = publicKey.trim()
  if (!line) return line
  return /^(ssh-|ecdsa-|sk-)/.test(line) ? line : `ssh-ed25519 ${line}`
}
