// Run with node tests/guard-v2-execution.browser.mjs. No dev server or app config.
import assert from 'node:assert/strict'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'
import { build } from 'vite'
import zh from '../src/locales/zh.json' with { type: 'json' }

const root = fileURLToPath(new URL('../', import.meta.url))
const entry = `${root}execution-fixture.jsx`
const { output } = await build({
  root, configFile: false, envFile: false, publicDir: false, logLevel: 'error',
  resolve: { alias: { '@': `${root}src` } },
  plugins: [{
    name: 'execution-fixture',
    resolveId(id) { if (id === entry) return id },
    load(id) {
      if (id === entry) return `
        import { createRoot } from 'react-dom/client'
        import i18n from 'i18next'
        import { initReactI18next } from 'react-i18next'
        import zh from './src/locales/zh.json'
        import GuardV2Status from './src/components/GuardV2Status'
        i18n.use(initReactI18next).init({ lng: 'zh', resources: { zh: { translation: zh } } })
          .then(() => {
            const root = createRoot(document.querySelector('main'))
            window.setMaster = enabled => root.render(<GuardV2Status filterEnabled={enabled} />)
            window.setMaster(true)
          })
      `
    },
  }],
  build: { write: false, minify: false, rolldownOptions: { input: entry } },
})
const bundle = output.find(item => item.type === 'chunk' && item.isEntry).code
const origin = 'http://127.0.0.1:18473'
const inactive = { enabled: true, active: false, revision: 0, rules: 'off', l1a: false, l1b: 'third_party', degraded: 7 }
const draft = { provider: 'openai_compatible', model: 'omni-moderation-latest', slot_count: 1, max_concurrent: 4, rpm_limit: 60, timeout_ms: 5000 }
let profile = { configured: true, revision: 1, available_slots: 2, draft }
let execution = { ...inactive, enabled: false }
let conflict = false
const calls = [], writes = [], unexpected = []
const browser = await chromium.launch({
  channel: 'chrome', chromiumSandbox: true,
  args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
})
try {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  page.setDefaultTimeout(5000)
  page.on('pageerror', () => unexpected.push('browser error'))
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
        if (call === 'GET status') return fail(503)
        if (call === 'GET profile') return profile ? route.fulfill({ json: profile }) : fail(503)
        if (call === 'GET execution') return execution ? route.fulfill({ json: execution }) : fail(404)
        if (call === 'POST execution') {
          const action = req.postDataJSON()
          writes.push(action)
          if (conflict) return fail(409)
          execution = action.action === 'deactivate' ? inactive : { ...inactive, active: true, revision: action.revision, rules: action.rules }
          return route.fulfill({ json: execution })
        }
      }
    }
    unexpected.push('unexpected request')
    return route.abort()
  })
  const { guardV2: s, guardV2Profile: p, guardV2Execution: e } = zh.promptFilter
  const text = value => page.getByText(value, { exact: true })
  const button = name => page.getByRole('button', { name, exact: true })
  const activate = button(e.activate), deactivate = button(e.deactivate)
  const rules = button('L0'), backend = button('L1-B')
  const option = name => page.getByRole('option', { name, exact: true })
  async function chooseRules(name) {
    await rules.click()
    await option(name).click()
    assert.equal(await rules.textContent(), name)
  }
  await page.goto(origin)
  await Promise.all([page.waitForResponse('**/guard-v2/status'), text(s.title).click()])
  await text(s.unavailable).waitFor()
  assert.deepEqual(calls, ['GET status'])
  await text(e.title).click()
  await text(e.disabled).waitFor()
  assert.deepEqual(calls, ['GET status', 'GET execution'])
  assert.ok(await activate.isDisabled())
  assert.ok(await rules.isDisabled())
  assert.ok(await backend.isDisabled())
  execution = inactive
  await button(e.refresh).click()
  await text(e.inactive).waitFor()
  await text(`${e.degraded}: 7`).waitFor()
  await text(e.failurePolicy).waitFor()
  assert.ok(await activate.isDisabled())
  await text(p.title).click()
  await text(`${e.draft}: 1 · ${e.unapplied}`).waitFor()
  assert.ok(await activate.isDisabled())
  profile = { ...profile, available_slots: 1 }
  await button(p.reload).click()
  await text(`${p.available}: 1`).waitFor()
  assert.ok(await page.getByRole('checkbox').isDisabled())
  const local = page.getByRole('radio', { name: e.local, exact: true })
  assert.ok(await local.isDisabled())
  assert.equal(await local.isChecked(), false)
  await backend.click()
  assert.equal(await option(e.third).getAttribute('aria-selected'), 'true')
  assert.equal(await page.getByRole('option').count(), 1)
  await option(e.third).click()
  assert.equal(await backend.textContent(), e.third)
  await page.evaluate(() => window.setMaster(false))
  await text(e.filterOff).waitFor()
  assert.ok(await activate.isDisabled())
  await page.evaluate(() => window.setMaster(true))
  await text(e.inactive).waitFor()
  await chooseRules(e.observe)
  const dialogs = []
  page.on('dialog', async dialog => {
    dialogs.push(dialog.message())
    if (dialogs.length === 1) await dialog.dismiss()
    else await dialog.accept()
  })
  await activate.click()
  assert.deepEqual(writes, [])
  assert.ok(dialogs[0].includes(e.warning))
  await activate.click()
  await page.getByText(`${e.active}: 1 · L0: ${e.observe}`).waitFor()
  assert.deepEqual(writes, [{ action: 'activate', revision: 1, rules: 'observe', l1a: false, l1b: 'third_party' }])
  assert.ok(await activate.isDisabled())
  await chooseRules(e.required)
  conflict = true
  await activate.click()
  await text(e.conflict).waitFor()
  assert.ok(await activate.isDisabled())
  conflict = false
  profile = null
  await button(p.reload).click()
  await text(p.unavailable).waitFor()
  execution = null
  await button(e.refresh).click()
  await text(e.unknown).waitFor()
  assert.ok(await activate.isDisabled())
  await deactivate.click()
  await text(e.inactive).waitFor()
  assert.deepEqual(writes.slice(1), [{ ...writes[0], rules: 'required' }, { action: 'deactivate' }])
  assert.equal(dialogs.length, 3)
  assert.equal(await page.getByText('fixture-internal').count(), 0)
  assert.deepEqual(unexpected, [])
  console.log('Guard V2 execution: Chrome interaction checks passed')
} finally {
  await browser.close()
}
