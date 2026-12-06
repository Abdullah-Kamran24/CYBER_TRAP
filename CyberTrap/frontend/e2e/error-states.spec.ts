import { expect, test } from '@playwright/test'
import { mockApi } from './fixtures'

test('API offline shows an actionable message instead of fake data', async ({ page }) => {
  await mockApi(page, { offline: true })
  await page.goto('/')
  await expect(page).toHaveURL(/\/login$/)
  await expect(page.getByText(/Cannot reach the CyberTrap API/)).toBeVisible({ timeout: 15_000 })
})

test('incomplete schema (503) is reported', async ({ page }) => {
  await mockApi(page, { schemaIncomplete: true })
  await page.goto('/settings')
  await expect(page.getByText('Schema incomplete').first()).toBeVisible()
  await expect(page.getByText('missing').first()).toBeVisible()
})
