// node tests/guard-v2-slots.browser.mjs — in-memory bundle and intercepted loopback requests only.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'
import { build } from 'vite'
import zh from '../src/locales/zh.json' with { type: 'json' }

const root = fileURLToPath(new URL('../', import.meta.url))
const entry = `${root}slots-fixture.jsx`
const { output } = await build({
  root, configFile: false, envFile: false, publicDir: false, logLevel: 'error',
  resolve: { alias: { '@': `${root}src` } },
  plugins: [{
    name: 'slots-fixture',
    resolveId(id) { if (id === entry) return id },
    load(id) {
      if (id === entry) return `
        import { createRoot } from 'react-dom/client'
        import i18n from 'i18next'
        import { initReactI18next } from 'react-i18next'
        import zh from './src/locales/zh.json'
        import GuardV2Status from './src/components/GuardV2Status'
        i18n.use(initReactI18next).init({ lng: 'zh', resources: { zh: { translation: zh } } })
          .then(() => createRoot(document.querySelector('main')).render(<GuardV2Status filterEnabled />))
      `
    },
  }],
  build: { write: false, minify: false, rolldownOptions: { input: entry } },
})
const bundle = output.find(item => item.type === 'chunk' && item.isEntry).code
const origin = 'http://127.0.0.1:18473'
const generation = 'a'.repeat(32)
const slots = [1, 2].map(slot => ({ slot, enabled: true, calls: 10, in_flight: 1, http_ok: 4, failed: 3, cancelled: 2 }))
let revision = 0, failure = 0
const calls = [], writes = [], unexpected = [], dialogs = []
const browser = await chromium.launch({
  channel: 'chrome', chromiumSandbox: true,
  args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
})
try {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  page.setDefaultTimeout(5000)
  page.on('pageerror', () => unexpected.push('browser error'))
  page.on('dialog', async dialog => {
    dialogs.push(dialog.message())
    if (dialogs.length === 1) await dialog.dismiss()
    else await dialog.accept()
  })
  await page.route('**/*', route => {
    const req = route.request()
    const url = new URL(req.url())
    if (url.origin === origin && !url.search) {
      if (url.pathname === '/') return route.fulfill({ contentType: 'text/html; charset=utf-8', body: '<main></main><script type="module" src="/fixture.js"></script>' })
      if (url.pathname === '/fixture.js') return route.fulfill({ contentType: 'text/javascript', body: bundle })
      if (url.pathname.startsWith('/api/admin/prompt-filter/guard-v2/')) {
        const call = `${req.method()} ${url.pathname.split('/').at(-1)}`
        calls.push(call)
        const fail = status => route.fulfill({ status, json: { error: 'fixture-internal' } })
        if (call === 'GET status' || call === 'GET execution') return fail(503)
        if (call === 'POST execution' && req.postDataJSON().action === 'deactivate') {
          return route.fulfill({ json: { enabled: true, active: false, degraded: 0, revision: 0, rules: 'off', l1a: false, l1b: 'third_party' } })
        }
        if (call === 'GET slots' || call === 'POST slots') {
          if (call === 'POST slots') {
            const update = req.postDataJSON()
            writes.push(update)
            if (!failure) {
              slots[update.slot - 1].enabled = update.enabled
              revision++
            }
          }
          if (failure) return fail(failure)
          return route.fulfill({ json: { generation, revision, slots } })
        }
      }
    }
    unexpected.push('unexpected request')
    return route.abort()
  })
  const { guardV2: s, guardV2Slots: l, guardV2Execution: e } = zh.promptFilter
  const text = value => page.getByText(value, { exact: true })
  const button = name => page.getByRole('button', { name, exact: true })
  const disable = button(l.disable), enable = button(l.enable)
  await page.goto(origin)
  await Promise.all([page.waitForResponse('**/guard-v2/status'), text(s.title).click()])
  await text(s.unavailable).waitFor()
  assert.deepEqual(calls, ['GET status'])
  await text(l.title).click()
  await disable.first().waitFor()
  assert.deepEqual(await page.locator('tbody tr').first().getByRole('cell').allTextContents(), [l.enabled, '10', '1', '4', '3', '2', l.disable])
  await disable.first().click()
  assert.deepEqual(writes, [])
  await disable.first().click()
  await enable.waitFor()
  assert.ok(await disable.isDisabled())
  await enable.click()
  await disable.nth(1).waitFor()
  assert.deepEqual(dialogs, [l.confirmDisable, l.confirmDisable, l.confirmEnable].map(v => v.replace('{{slot}}', '1')))
  assert.deepEqual(writes, [{ generation, revision: 0, slot: 1, enabled: false }, { generation, revision: 1, slot: 1, enabled: true }])
  failure = 409
  await disable.last().click()
  await text(l.conflict).waitFor()
  assert.equal(await page.locator('tbody').count(), 0)
  assert.deepEqual(calls, ['GET status', 'GET slots', 'POST slots', 'POST slots', 'POST slots'])
  failure = 503
  await button(l.reload).click()
  await text(l.unavailable).waitFor()
  await text(e.title).click()
  await text(e.unknown).waitFor()
  await button(e.deactivate).click()
  await text(e.inactive).waitFor()
  failure = 0
  await button(l.reload).click()
  await disable.nth(1).waitFor()
  assert.deepEqual(calls.slice(5), ['GET slots', 'GET execution', 'POST execution', 'GET slots'])
  assert.equal(await page.getByText(/fixture-internal|a{32}/).count(), 0)
  assert.deepEqual(unexpected, [])
  console.log('Guard V2 slots: Chrome interaction checks passed')
} finally {
  await browser.close()
}
