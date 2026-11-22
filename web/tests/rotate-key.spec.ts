import { expect, test, type Page, type Route } from '@playwright/test'
import type { Host, KeyRotation, RotateKeyResult, SSHKey } from '../src/api/types'

const keyHost: Host = {
  id: 1,
  name: 'web-1',
  addr: '192.0.2.10',
  port: 22,
  username: 'root',
  auth_type: 'key',
  key_id: 1,
  monitor_enabled: true,
  archived: false,
  tags: [],
  created_at: 1,
}

const passwordHost: Host = {
  ...keyHost,
  id: 2,
  name: 'legacy',
  auth_type: 'password',
  key_id: undefined,
}

const keys: SSHKey[] = [
  { id: 1, name: 'old-key', public_key: 'ssh-ed25519 AAAAOLD old\n', created_at: 1 },
  { id: 2, name: 'new-key', public_key: 'ssh-ed25519 AAAANEW new\n', created_at: 2 },
]

const success: RotateKeyResult = {
  host: { ...keyHost, key_id: 2 },
  new_key: { id: 2, name: 'new-key' },
  steps: [
    { name: '备份 authorized_keys', ok: true },
    { name: '写入新公钥', ok: true },
    { name: '新密钥验证登录', ok: true },
    { name: '切换主机密钥引用', ok: true },
    { name: '移除旧公钥', ok: true },
  ],
  rolled_back: false,
  warnings: [],
}

const historyItem: KeyRotation = {
  id: 1,
  host_id: 1,
  host_name: 'web-1',
  old_key_id: 1,
  old_key_name: 'old-key',
  new_key_id: 2,
  new_key_name: 'new-key',
  ok: true,
  steps: [],
  warnings: [],
  created_at: 1_700_000_000,
}

/** 接口全部留在浏览器里，页面本身仍由 vite 提供 */
async function stub(page: Page, rotate: (route: Route) => Promise<void> | void) {
  await page.route(
    (url) => url.pathname === '/api/v1/hosts',
    (route) => route.fulfill({ json: [keyHost, passwordHost] }),
  )
  await page.route((url) => url.pathname === '/api/v1/keys', (route) =>
    route.fulfill({ json: keys }),
  )
  await page.route((url) => url.pathname === '/api/v1/hosts/1/rotations', (route) =>
    route.fulfill({ json: [historyItem] }),
  )
  await page.route((url) => url.pathname === '/api/v1/hosts/1/rotate-key', (route) => rotate(route))
}

test('轮换密钥成功后逐条展示步骤', async ({ page }) => {
  await stub(page, (route) => route.fulfill({ json: success }))
  await page.goto('/hosts')

  await page.getByRole('button', { name: 'web-1 操作', exact: true }).click()
  await page.getByRole('menuitem', { name: '轮换密钥', exact: true }).click()

  const dialog = page.getByRole('dialog')
  await expect(dialog.getByText('生成新密钥', { exact: true })).toBeVisible()
  await dialog.getByRole('button', { name: '开始轮换', exact: true }).click()

  await expect(dialog.getByText('已切换到 new-key', { exact: false })).toBeVisible()
  for (const step of success.steps) {
    await expect(dialog.getByText(step.name, { exact: true })).toBeVisible()
  }
})

test('轮换失败时说明回滚状态并列出失败步骤', async ({ page }) => {
  await stub(page, (route) =>
    route.fulfill({
      status: 502,
      json: {
        error: '新密钥验证失败: permission denied',
        host: keyHost,
        new_key: { id: 2, name: 'new-key' },
        steps: [
          { name: '备份 authorized_keys', ok: true },
          { name: '写入新公钥', ok: true },
          { name: '新密钥验证登录', ok: false, detail: 'permission denied' },
        ],
        rolled_back: true,
        warnings: [],
      },
    }),
  )
  await page.goto('/hosts')

  await page.getByRole('button', { name: 'web-1 操作', exact: true }).click()
  await page.getByRole('menuitem', { name: '轮换密钥', exact: true }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: '开始轮换', exact: true }).click()

  await expect(dialog.getByText('新密钥验证失败: permission denied', { exact: true })).toBeVisible()
  await expect(dialog.getByText('目标机 authorized_keys 已回滚，主机密钥引用未变。')).toBeVisible()
  await expect(dialog.getByText('新密钥验证登录', { exact: true })).toBeVisible()
})

test('密码认证主机的轮换入口不可用', async ({ page }) => {
  await stub(page, (route) => route.fulfill({ json: success }))
  await page.goto('/hosts')

  await page.getByRole('button', { name: 'legacy 操作', exact: true }).click()
  const item = page.getByRole('menuitem', { name: '轮换密钥（仅密钥认证）', exact: true })
  await expect(item).toHaveAttribute('aria-disabled', 'true')
})

test('轮换历史展示旧钥到新钥', async ({ page }) => {
  await stub(page, (route) => route.fulfill({ json: success }))
  await page.goto('/hosts')

  await page.getByRole('button', { name: 'web-1 操作', exact: true }).click()
  await page.getByRole('menuitem', { name: '轮换历史', exact: true }).click()

  const dialog = page.getByRole('dialog')
  await expect(dialog.getByText('old-key → new-key', { exact: true })).toBeVisible()
  await expect(dialog.getByText('成功', { exact: true })).toBeVisible()
})
