import { expect, test } from '@playwright/test'
import { mockApi } from './fixtures'

test.describe('dashboard and navigation', () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
  })

  test('overview loads SOC metrics, alerts and attackers from the API', async ({ page }) => {
    await page.goto('/')
    await expect(page.getByRole('heading', { level: 1, name: 'Security Operations Dashboard' })).toBeVisible()
    for (const label of ['Total events', 'Total sessions', 'Unique source IPs', 'Active connections', 'Failed logins',
      'Decoy accesses', 'Decoy downloads', 'High-risk sessions', 'Critical sessions', 'Honeytoken triggers']) {
      await expect(page.getByText(label, { exact: true }).first()).toBeVisible()
    }
    await expect(page.getByText('Recent live alerts')).toBeVisible()
    await expect(page.getByText('HTTP decoy downloaded').first()).toBeVisible()
    await expect(page.getByText('Recent attackers')).toBeVisible()
    await expect(page.getByText('SSH versus HTTP activity')).toBeVisible()
    await expect(page.getByRole('status').filter({ hasText: 'API ready' }).first()).toBeVisible()
  })

  test('the sidebar has exactly the ten sections and every one renders', async ({ page }) => {
    await page.goto('/')
    const nav = page.getByRole('navigation', { name: 'Sections' })
    await expect(nav.getByRole('link')).toHaveCount(10)
    const routes = [
      ['Live Monitoring', 'Live Security Monitoring'],
      ['Attackers', 'Attackers'],
      ['Sessions', 'Sessions'],
      ['AI/ML Detection', 'AI/ML Detection'],
      ['Deception Events', 'Deception Events'],
      ['Investigation Chatbot', 'Investigation Chatbot'],
      ['Reports', 'Reports'],
      ['Lab Management', 'Lab Management'],
      ['Settings', 'Settings'],
      ['Dashboard', 'Security Operations Dashboard'],
    ]
    for (const [link, heading] of routes) {
      await nav.getByRole('link', { name: link }).click()
      await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible()
    }
  })

  test('service filter is applied server-side and resets paging', async ({ page }) => {
    await page.goto('/monitoring?tab=sessions')
    await page.getByLabel('Service', { exact: true }).last().selectOption('SSH')
    await expect(page).toHaveURL(/service=SSH/)
    await expect(page.getByRole('cell', { name: '172.20.0.3' })).toBeVisible()
    await expect(page.getByRole('cell', { name: '172.20.0.4' })).toHaveCount(0)
  })

  test('live monitoring quick filters and search go to the API', async ({ page }) => {
    const requested: string[] = []
    page.on('request', (r) => { if (r.url().includes('/api/events')) requested.push(r.url()) })
    await page.goto('/monitoring')
    await page.getByRole('button', { name: 'Honeytoken triggers' }).click()
    await expect(page).toHaveURL(/category=honeytoken/)
    await page.getByRole('button', { name: 'Critical' }).click()
    await expect(page).toHaveURL(/risk=Critical/)
    await page.getByLabel('Source IP or session').fill('172.20.0.4')
    await page.getByLabel('Source IP or session').press('Enter')
    await expect(page).toHaveURL(/q=172.20.0.4/)
    await expect.poll(() => requested.some((u) => u.includes('category=honeytoken') && u.includes('risk_level=Critical') && u.includes('q=172.20.0.4')),
      { message: requested.join('\n') }).toBe(true)
  })

  test('ML page describes an unsupervised model, not an attack classifier', async ({ page }) => {
    await page.goto('/ai')
    await expect(page.getByText('75.3%')).toBeVisible()
    await expect(page.getByText(/unsupervised Isolation Forest/)).toBeVisible()
    await expect(page.getByText('Synthetic evaluation data').first()).toBeVisible()
  })

  test('mobile 375px has no horizontal page overflow', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 800 })
    for (const path of ['/', '/monitoring', '/deception', '/chatbot', `/sessions/5c7fe2839b1f`]) {
      await page.goto(path)
      await expect(page.locator('h1').first()).toBeVisible()
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)
      expect(overflow, `overflow on ${path}`).toBeLessThanOrEqual(1)
    }
  })

  test('keyboard navigation reaches the skip link and sidebar', async ({ page }) => {
    await page.goto('/')
    await expect(page.locator('h1').first()).toBeVisible()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('link', { name: 'Skip to content' })).toBeFocused()
    await page.keyboard.press('Tab')
    await page.keyboard.press('Tab')
    const focused = await page.evaluate(() => document.activeElement?.tagName)
    expect(['A', 'BUTTON', 'INPUT']).toContain(focused)
  })
})

test.describe('notifications', () => {
  test('bell shows unread count, live notifications and opens the session', async ({ page }) => {
    await mockApi(page)
    await page.goto('/')
    // One stored unread notification plus one delivered by the live stream.
    await expect(page.getByTestId('notification-count')).toHaveText('2')
    await expect(page.getByRole('status').filter({ hasText: 'Honeytoken triggered' }).first()).toBeVisible()
    await page.getByTestId('notification-bell').click()
    const dialog = page.getByRole('dialog', { name: 'Notifications' })
    await expect(dialog.getByText('SSH login failed')).toBeVisible()
    await dialog.getByText('HTTP decoy downloaded').click()
    await expect(page).toHaveURL(/\/sessions\/HTTP_84ab80ecf85a4b70b0a957fc16f492d1$/)
  })
})

test.describe('authentication', () => {
  test('anonymous visitors see the administrator login, not the dashboard', async ({ page }) => {
    await mockApi(page, { anonymous: true })
    await page.goto('/monitoring')
    await expect(page).toHaveURL(/\/login$/)
    await expect(page.getByRole('heading', { name: 'CyberTrap' })).toBeVisible()
    await expect(page.getByText('Security Operations Dashboard')).toHaveCount(0)
  })

  test('wrong password is refused and the right one opens the dashboard', async ({ page }) => {
    await page.unroute('**/api/**')
    await mockApi(page, { anonymous: true })
    await page.goto('/login')
    await page.getByLabel('Username').fill('admin')
    await page.getByLabel('Password').fill('wrong-one')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByRole('alert')).toContainText('Invalid username or password')
    await page.unroute('**/api/**')
    await mockApi(page)
    await page.getByLabel('Password').fill('Correct-Horse-42')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByRole('heading', { level: 1, name: 'Security Operations Dashboard' })).toBeVisible()
  })
})

test.describe('attackers, deception, reports and lab', () => {
  test.beforeEach(async ({ page }) => {
    await mockApi(page)
  })

  test('attacker profile separates observed facts, inferences and unavailable data', async ({ page }) => {
    await page.goto('/attackers')
    await page.getByRole('link', { name: /Attacker A: 1 sessions/ }).click()
    await expect(page.getByRole('heading', { level: 1, name: 'Attacker A' })).toBeVisible()
    await expect(page.getByText('Observed facts')).toBeVisible()
    await expect(page.getByText('Inferred characteristics')).toBeVisible()
    await expect(page.getByText(/Physical device and MAC address/)).toBeVisible()
    await expect(page.getByText('SSH decoy file accessed')).toBeVisible()
    await expect(page.getByText('+20').first()).toBeVisible()
  })

  test('deception page distinguishes decoy access from honeytoken use', async ({ page }) => {
    await page.goto('/deception')
    await expect(page.getByRole('heading', { level: 1, name: 'Deception Events' })).toBeVisible()
    await expect(page.getByRole('cell', { name: /database_backup\.sql/ }).first()).toBeVisible()
    await expect(page.locator('.badge', { hasText: 'Honeytoken used' }).first()).toBeVisible()
    await expect(page.locator('.badge', { hasText: 'Decoy downloaded' }).first()).toBeVisible()
    await expect(page.getByText(/viewing or downloading the file does not trigger it/)).toBeVisible()
    await page.getByLabel('Protocol').selectOption('SSH')
    await expect(page.getByRole('cell', { name: /admin_passwords\.txt DEC-SSH-001/ })).toBeVisible()
  })

  test('reports show the summary and offer PDF and CSV', async ({ page }) => {
    await page.goto('/reports')
    await expect(page.getByText('Security summary report')).toBeVisible()
    await expect(page.getByText('Honeytoken triggers').first()).toBeVisible()
    const downloadPromise = page.waitForEvent('download')
    await page.getByRole('button', { name: 'PDF report' }).click()
    expect((await downloadPromise).suggestedFilename()).toMatch(/\.pdf$/)
    await expect(page.getByRole('button', { name: 'Download sessions as CSV' })).toBeVisible()
  })

  test('lab management shows every component and keeps controls off by default', async ({ page }) => {
    await page.goto('/lab')
    await expect(page.getByRole('heading', { level: 1, name: 'Lab Management' })).toBeVisible()
    for (const label of ['Cowrie SSH honeypot', 'HTTP honeypot', 'Docker network', 'Ingress gateway', 'Flask backend', 'Database', 'Live pipeline', 'Last successful collection']) {
      await expect(page.getByText(label, { exact: true }).first()).toBeVisible()
    }
    await expect(page.getByText(/Controls are off/)).toBeVisible()
  })

  test('live monitoring shows pipeline status and before-and-after risk updates', async ({ page }) => {
    await page.goto('/monitoring')
    await expect(page.getByText('Event pipeline')).toBeVisible()
    await expect(page.getByText('Running (waiting for new events)').first()).toBeVisible()
    const updates = page.getByRole('list', { name: 'Risk changes, newest first' })
    await expect(updates.getByText('honeytoken.triggered')).toBeVisible()
    await expect(updates.getByText('+30', { exact: true })).toBeVisible()
    await expect(updates.getByRole('link', { name: '172.20.0.4' })).toBeVisible()
  })

  test('lab management shows remote access mode and the public IP check honestly', async ({ page }) => {
    await page.goto('/lab')
    await expect(page.getByText('Remote access to the honeypots')).toBeVisible()
    await expect(page.getByText('Disabled (lab only)').first()).toBeVisible()
    await expect(page.getByText('100.72.14.9')).toBeVisible()
    await expect(page.getByText(/CGNAT detected/)).toBeVisible()
    await expect(page.getByText('./scripts/remote_access.sh enable-public')).toBeVisible()
  })

  test('settings show the audit log and risk thresholds', async ({ page }) => {
    await page.goto('/settings')
    await expect(page.getByText('Administrator audit log')).toBeVisible()
    await expect(page.getByText('admin.login')).toBeVisible()
    await expect(page.getByText('71–100')).toBeVisible()
  })
})
