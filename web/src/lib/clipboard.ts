/**
 * 浏览器剪贴板复制。
 *
 * 面板常用 http 直接访问（局域网、内网域名），此时页面处于非安全上下文，
 * navigator.clipboard 整个不存在，只调它会让所有复制按钮都失败。
 * 所以逐级降级：Clipboard API → execCommand('copy') → 返回 false 交给调用方提示手动选择。
 */
export async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      // 权限被拒或文档失焦时继续尝试 execCommand，不要直接判失败
    }
  }
  return copyByExecCommand(text)
}

/** 临时 textarea 兜底：http 部署下这是唯一能真正写进剪贴板的路径。 */
function copyByExecCommand(text: string): boolean {
  const ta = document.createElement('textarea')
  ta.value = text
  ta.setAttribute('readonly', '')
  ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0'
  document.body.append(ta)
  ta.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } catch {
    ok = false
  }
  ta.remove()
  return ok
}
