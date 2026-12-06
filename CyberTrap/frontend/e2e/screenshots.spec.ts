import { mkdirSync } from 'node:fs'
import { expect, test } from '@playwright/test'

/**
 * Captures a full-page screenshot of every major feature using the REAL
 * backend (no mocked API). Skipped unless SCREENSHOTS=1.
 *
 * Prerequisites: pipeline has run, Flask is on 127.0.0.1:5000, and you are signed in
 * (set E2E_STORAGE_STATE to a Playwright storage state with the admin session cookie).
 * Run:  npm run screenshots
 * Output: ../docs/screenshots/*.png
 */

const OUT = '../docs/screenshots'
const PAGES: [string, string][] = [
  ['/', '01-dashboard'],
  ['/monitoring', '02-live-monitoring'],
  ['/attackers', '03-attackers'],
  ['/sessions', '04-sessions'],
  ['/ml', '05-ai-ml-detection'],
  ['/deception', '06-deception-events'],
  ['/chatbot', '07-chatbot'],
  ['/reports', '08-reports'],
  ['/lab', '09-lab-management'],
  ['/settings', '10-settings'],
]

test.describe('feature screenshots (real backend)', () => {
  test.skip(process.env.SCREENSHOTS !== '1', 'Set SCREENSHOTS=1 to capture screenshots against the real backend.')
  test.use({ viewport: { width: 1440, height: 900 }, storageState: process.env.E2E_STORAGE_STATE })

  test.beforeAll(() => {
    mkdirSync(OUT, { recursive: true })
  })

  for (const [path, name] of PAGES) {
    test(name, async ({ page }) => {
      await page.goto(path)
      await expect(page.locator('h1').first()).toBeVisible()
      await page.waitForTimeout(1500)
      await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true })
    })
  }

  test('highest-risk session investigation and chatbot', async ({ page, request }) => {
    const response = await request.get('/api/sessions?limit=200')
    const sessions = (await response.json()).items as { session_id: string; risk_score: number | null }[]
    const top = [...sessions].sort((a, b) => (b.risk_score ?? -1) - (a.risk_score ?? -1))[0]
    test.skip(!top, 'No sessions stored yet')
    await page.goto(`/sessions/${encodeURIComponent(top.session_id)}`)
    await page.waitForTimeout(1500)
    await page.screenshot({ path: `${OUT}/11-session-investigation.png`, fullPage: true })
    await page.goto(`/chatbot?session=${encodeURIComponent(top.session_id)}`)
    await page.getByRole('button', { name: 'Why this risk?' }).click()
    await page.waitForTimeout(1500)
    await page.screenshot({ path: `${OUT}/12-chatbot-why-risk.png`, fullPage: true })
  })
})
