import { expect, test, type Page } from '@playwright/test'
import type { Host, SSHKey } from '../src/api/types'

const key: SSHKey = {
  id: 1,
  name: 'deploy-key',
  public_key: 'ssh-ed25519 AAAAC3NzaTESTPUBLICKEY deploy-key\n',
  created_at: 1_700_000_000,
}

const privateKey =
  '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n'

async function stub(page: Page, privateKeyStatus = 200) {
  await page.route((url) => url.pathname === '/api/v1/keys', (route) =>
    route.fulfill({ json: [key] }),
  )
  await page.route((url) => url.pathname === '/api/v1/hosts', (route) => route.fulfill({ json: [] as Host[] }))
  await page.route((url) => url.pathname === '/api/v1/keys/1/private-key', (route) =>
    privateKeyStatus === 200
      ? route.fulfill({ json: { private_key: privateKey } })
      : route.fulfill({ status: privateKeyStatus, json: { error: '解密私钥失败' } }),
  )
}

test('确认后复制私钥到剪贴板', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'], {
    origin: 'http://127.0.0.1:4173',
  })
  await stub(page)
  await page.goto('/keys')

  await page.getByRole('button', { name: '复制私钥 deploy-key', exact: true }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog).toBeVisible()
  await expect(dialog.getByText('的私钥会以明文返回并写入剪贴板')).toBeVisible()

  await dialog.getByRole('button', { name: '复制私钥', exact: true }).click()
  await expect(page.getByText('私钥已复制到剪贴板')).toBeVisible()

  const copied = await page.evaluate(() => navigator.clipboard.readText())
  expect(copied).toBe(privateKey)
})

test('接口失败时提示错误且不关闭说明', async ({ page }) => {
  await stub(page, 500)
  await page.goto('/keys')

  await page.getByRole('button', { name: '复制私钥 deploy-key', exact: true }).click()
  const dialog = page.getByRole('alertdialog')
  await dialog.getByRole('button', { name: '复制私钥', exact: true }).click()

  await expect(page.getByText('解密私钥失败')).toBeVisible()
  // 私钥没有拿到，页面不能出现任何私钥内容
  await expect(page.locator('body')).not.toContainText('BEGIN OPENSSH PRIVATE KEY')
})
