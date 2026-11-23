import { expect, test } from '@playwright/test'
import type { Host } from '../src/api/types'

test('clearing an existing jump host stays direct and omits jump_host when saved', async ({ page }) => {
  const defaults = {
    port: 22,
    username: 'root',
    auth_type: 'password' as const,
    monitor_enabled: false,
    archived: false,
    tags: [],
    created_at: 1,
  }
  let hosts: Host[] = [
    { ...defaults, id: 1, name: 'bastion', addr: '192.0.2.1' },
    { ...defaults, id: 2, name: 'target', addr: '192.0.2.2', jump_host_id: 1 },
  ]

  // All API traffic stays in this browser fixture; no real gateway is needed.
  await page.route((url) => url.pathname.startsWith('/api/'), async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path === '/api/v1/hosts' && request.method() === 'GET') {
      return route.fulfill({ json: hosts })
    }
    if (path === '/api/v1/keys' && request.method() === 'GET') {
      return route.fulfill({ json: [] })
    }
    if (path === '/api/v1/hosts/2' && request.method() === 'PUT') {
      const payload = request.postDataJSON()
      hosts = hosts.map((host) => host.id === 2
        ? { ...host, ...payload, jump_host_id: hosts.find((item) => item.name === payload.jump_host)?.id }
        : host)
      return route.fulfill({ json: hosts[1] })
    }
    await route.abort()
    throw new Error(`Unexpected fixture API: ${request.method()} ${path}`)
  })

  await page.goto('/hosts')
  await page.getByRole('button', { name: 'target 操作', exact: true }).click()
  await page.getByRole('menuitem', { name: '编辑', exact: true }).click()

  const dialog = page.getByRole('dialog', { name: '编辑主机', exact: true })
  const jumpHost = dialog.getByRole('combobox', { name: '跳板主机', exact: true })
  await expect(jumpHost).toHaveText('bastion')
  await jumpHost.click()
  await page.getByRole('option', { name: '直连（不使用跳板）', exact: true }).click()
  // This fails with the old Controller.onChange(undefined) fallback to bastion.
  await expect(jumpHost).toHaveText('直连（不使用跳板）')

  const savedRequest = page.waitForRequest((request) =>
    new URL(request.url()).pathname === '/api/v1/hosts/2' && request.method() === 'PUT')
  await dialog.getByRole('button', { name: '保存', exact: true }).click()
  const payload = (await savedRequest).postDataJSON()
  expect(payload).toMatchObject({ name: 'target', addr: '192.0.2.2', username: 'root' })
  expect(payload).not.toHaveProperty('jump_host')
  expect(payload).not.toHaveProperty('password')
  await expect(dialog).not.toBeVisible()

  await page.reload()
  await page.getByRole('button', { name: 'target 操作', exact: true }).click()
  await page.getByRole('menuitem', { name: '编辑', exact: true }).click()
  await expect(jumpHost).toHaveText('直连（不使用跳板）')
})

test('paginates the host list and resets to the first page when the filter changes', async ({ page }) => {
  const defaults = {
    port: 22,
    username: 'root',
    auth_type: 'password' as const,
    monitor_enabled: false,
    archived: false,
    tags: [],
    created_at: 1,
  }
  // 12 台主机：默认每页 10 台时第一页满、第二页只剩 2 台
  const hosts: Host[] = Array.from({ length: 12 }, (_, index) => ({
    ...defaults,
    id: index + 1,
    name: `host-${String(index + 1).padStart(2, '0')}`,
    addr: `192.0.2.${index + 1}`,
  }))

  await page.route((url) => url.pathname.startsWith('/api/'), async (route) => {
    const request = route.request()
    const path = new URL(request.url()).pathname
    if (path === '/api/v1/hosts' && request.method() === 'GET') return route.fulfill({ json: hosts })
    if (path === '/api/v1/keys' && request.method() === 'GET') return route.fulfill({ json: [] })
    await route.abort()
    throw new Error(`Unexpected fixture API: ${request.method()} ${path}`)
  })

  await page.goto('/hosts')
  const rows = page.locator('table tbody tr')
  const pager = page.getByRole('navigation', { name: '分页' })

  // 第一页正好 10 行，页脚给出区间与总数
  await expect(rows).toHaveCount(10)
  await expect(pager).toContainText('第 1–10 台，共 12 台')

  await page.getByRole('button', { name: '下一页', exact: true }).click()
  await expect(rows).toHaveCount(2)
  await expect(pager).toContainText('第 11–12 台，共 12 台')
  // 第二页剩下的正是最后两台，行序与列表顺序一致
  await expect(rows.nth(0)).toContainText('host-11')
  await expect(rows.nth(1)).toContainText('host-12')

  // 过滤条件一变就回到第一页：否则会停在一个已经换了内容的页上
  await page.getByRole('textbox', { name: '搜索名称、地址或用户名' }).fill('host-')
  await expect(rows).toHaveCount(10)
  await expect(pager).toContainText('第 1–10 台，共 12 台')

  // 每页条数放大到 20 后一页装得下全部，页脚随之收起
  await pager.getByRole('combobox', { name: '每页台数' }).click()
  await page.getByRole('option', { name: '20 台/页', exact: true }).click()
  await expect(rows).toHaveCount(12)
  await expect(pager).toHaveCount(0)
})
