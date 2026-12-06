import { expect, test } from '@playwright/test'
import { mockApi, SSH_ID, XSS } from './fixtures'

test.describe('investigation workflow', () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
  })

  test('session link navigates to the investigation and timeline renders', async ({ page }) => {
    await page.goto('/monitoring?tab=sessions')
    await page.getByRole('link', { name: /Investigate/ }).last().click()
    await expect(page).toHaveURL(new RegExp(`/sessions/${SSH_ID}$`))
    await expect(page.getByRole('list', { name: 'Session timeline' })).toBeVisible()
    await expect(page.getByText('Decoy login accepted').first()).toBeVisible()
    await expect(page.getByText('ML anomaly flag (synthetic baseline): +15').first()).toBeVisible()
  })

  test('malicious-looking strings are displayed literally and never executed', async ({ page }) => {
    let dialog = false
    page.on('dialog', async (d) => {
      dialog = true
      await d.dismiss()
    })
    await page.goto(`/sessions/${SSH_ID}`)
    await expect(page.getByText(XSS).first()).toBeVisible()
    await page.goto('/monitoring')
    await expect(page.getByText(XSS, { exact: false }).first()).toBeVisible()
    expect(await page.locator('img[src="x"]').count()).toBe(0)
    expect(dialog).toBe(false)
  })

  test('unknown session shows a 404 state', async ({ page }) => {
    await page.goto('/sessions/does-not-exist')
    await expect(page.getByText('Session not found')).toBeVisible()
  })

  test('chatbot posts the question and renders evidence', async ({ page }) => {
    const chatLog: unknown[] = []
    await page.unroute('**/api/**')
    await mockApi(page, { chatLog })
    await page.goto('/chatbot')
    await page.getByRole('textbox', { name: 'Question' }).fill('Show high and critical risk sessions')
    await page.getByRole('textbox', { name: 'Question' }).press('Enter')
    await expect(page.getByText('Found 2 high or critical risk sessions')).toBeVisible()
    await expect(page.getByText(/Evidence · 2 records/)).toBeVisible()
    expect(chatLog).toEqual([{ question: 'Show high and critical risk sessions' }])
  })

  test('report downloads the JSON attachment', async ({ page }) => {
    await page.goto(`/reports?session=${SSH_ID}`)
    await expect(page.getByLabel('Investigation report preview')).toBeVisible()
    const downloadPromise = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Download JSON' }).click()
    const download = await downloadPromise
    expect(download.suggestedFilename()).toMatch(/^cybertrap-investigation-5c7fe2839b1f-\d{4}-\d{2}-\d{2}\.json$/)
  })

  test('unknown route shows the friendly 404 page', async ({ page }) => {
    await page.goto('/no/such/page')
    await expect(page.getByText('Page not found').first()).toBeVisible()
  })
})

test('risk evidence and related decoy activity appear in the investigation', async ({ page }) => {
  await mockApi(page)
  await page.goto(`/sessions/${SSH_ID}`)
  await expect(page.getByText('Evidence supporting the decision')).toBeVisible()
  await expect(page.getByText('19:07:35 $ whoami')).toBeVisible()
  await expect(page.getByText('Possibly related activity (same source IP)')).toBeVisible()
  await expect(page.getByText('Filename: admin_panel_backup.txt', { exact: false }).first()).toBeVisible()
})

test('timeline filters and replay show recorded events only', async ({ page }) => {
  await mockApi(page)
  await page.goto(`/sessions/${SSH_ID}`)
  const timeline = page.getByRole('list', { name: 'Session timeline' })
  await expect(timeline.getByRole('listitem').first()).toBeVisible()
  const all = await timeline.getByRole('listitem').count()
  expect(all).toBeGreaterThan(1)
  await page.getByLabel('Event type').selectOption('login')
  expect(await timeline.getByRole('listitem').count()).toBeLessThan(all)
  await page.getByLabel('Event type').selectOption('all')
  await page.getByRole('button', { name: 'Step forward' }).click()
  await expect(page.getByText(/Replay step 1 of/)).toBeVisible()
  await expect(timeline.getByRole('listitem')).toHaveCount(1)
  await page.getByRole('button', { name: 'Show all events' }).click()
  await expect(timeline.getByRole('listitem')).toHaveCount(all)
})

test('related activity is presented as a possible correlation, not identity', async ({ page }) => {
  await mockApi(page)
  await page.goto(`/sessions/${SSH_ID}`)
  await expect(page.getByText(/A shared IP address is not proof of the same attacker/)).toBeVisible()
})
