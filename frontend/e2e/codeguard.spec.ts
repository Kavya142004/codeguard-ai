import { expect, test, type Page } from '@playwright/test'

// Needs the demo data: python -m app.cli seed
const password = process.env.DEMO_PASSWORD ?? ''

async function signIn(page: Page, email: string) {
  await page.goto('/login')
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('heading', { name: /Hello/ })).toBeVisible()
}

async function scan(page: Page, code: string) {
  await page.getByRole('tab', { name: 'Paste code' }).click()
  await page.getByLabel('Code', { exact: true }).fill(code)
  await page.getByRole('button', { name: 'Start scan' }).click()
}

test('create a project, find a problem, accept it, fix it', async ({ page }) => {
  await signIn(page, 'dev@example.com')
  await page.getByRole('link', { name: 'Projects', exact: true }).click()
  await page.getByRole('button', { name: 'New project' }).click()
  await page.getByLabel('Name', { exact: true }).fill(`Test ${Date.now()}`)
  await page.getByRole('button', { name: 'Create project' }).click()

  await scan(page, 'def run():\n    return eval(input())\n')
  await expect(page.getByText('Gate not passed')).toBeVisible()
  await page.getByRole('link', { name: 'Dynamic code execution' }).click()
  await expect(page.getByText('How to fix it')).toBeVisible()
  await expect(page.getByText('The way of the input')).toBeVisible()
  await page.getByRole('button', { name: 'Accept the risk' }).click()
  await expect(page.getByRole('button', { name: 'Open again' })).toBeVisible()
  await page.getByRole('link', { name: 'Back to the scan' }).click()
  await expect(page.getByText('Gate passed')).toBeVisible()

  await page.getByRole('heading', { level: 1 }).getByRole('link').click()
  await scan(page, 'import json\n\ndef run(text):\n    return json.loads(text)\n')
  await expect(page.getByText('1 fixed')).toBeVisible()
})

test('repair a finding automatically and download the patch', async ({ page }) => {
  await signIn(page, 'dev@example.com')
  await page.getByRole('link', { name: 'Projects', exact: true }).click()
  await page.getByRole('link', { name: 'Online shop' }).first().click()
  await scan(page, 'import requests\n\ndef load(url):\n    return requests.get(url, verify=False)\n')
  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'All automatic fixes' }).click()
  expect((await download).suggestedFilename()).toBe('codeguard.patch')
  await page.getByRole('link', { name: 'TLS verification disabled' }).click()
  await expect(page.getByText('+    return requests.get(url, verify=True)')).toBeVisible()
})

test('a normal user cannot open admin pages', async ({ page }) => {
  await signIn(page, 'dev@example.com')
  await page.goto('/app/users')
  await expect(page).toHaveURL(/\/app$/)
})
