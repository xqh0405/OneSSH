import { expect, test } from '@playwright/test'

// 终端里的 OSC 8 链接内容是远端主机给的，应用入口给 window.open 加了协议白名单。
// 这里直接调 window.open，确认非 http(s) 目标被拦下、站内相对路径放行。
test('window.open 拒绝非 http(s) 目标', async ({ page }) => {
  await page.route((url) => url.pathname.startsWith('/api/'), (route) => route.fulfill({ json: [] }))
  await page.goto('/login')

  const blocked = await page.evaluate(() => window.open('javascript:document.title="pwned"'))
  expect(blocked).toBeNull()
  await expect(page).not.toHaveTitle('pwned')

  const dataBlocked = await page.evaluate(() => window.open('data:text/html,<h1>x</h1>'))
  expect(dataBlocked).toBeNull()

  // 站内相对路径与 http(s) 不能被误伤：前者是文件下载用的形态
  const { guardOpenTarget } = await import('../src/lib/open-guard')
  expect(guardOpenTarget('/api/v1/sftp/1/download')).toBe('/api/v1/sftp/1/download')
  expect(guardOpenTarget('https://example.com/x')).toBe('https://example.com/x')
  expect(guardOpenTarget('javascript:alert(1)')).toBeNull()
  expect(guardOpenTarget('data:text/html,x')).toBeNull()
})
