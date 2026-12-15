// Run: node frontend/tests/guard-v2-profile.browser.mjs
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { fileURLToPath } from 'node:url'
import { chromium } from 'playwright'
import { build } from 'vite'
import zh from '../src/locales/zh.json' with { type: 'json' }

// Bundle only the component in memory. Never load the app bootstrap, env or dev proxy.
const root = fileURLToPath(new URL('../', import.meta.url))
const entry = `${root}guard-browser.jsx`
const { output } = await build({
  root, configFile: false, envFile: false, publicDir: false, logLevel: 'error',
  resolve: { alias: { '@': `${root}src` } },
  plugins: [{
    name: 'isolated-guard',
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
const server = createServer((req, res) => {
  res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'")
  if (req.url === '/') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    res.end('<main></main><script type="module" src="/fixture.js"></script>')
  } else if (req.url === '/fixture.js') {
    res.setHeader('Content-Type', 'text/javascript')
    res.end(bundle)
  } else res.writeHead(404).end()
})

const status = {
  protocol: 'guard-v2', policy_version: 'local-v2-1', mode: 'v2', provider_ready: false,
  requests: 0, provider_calls: 0, incomplete: 0, violations: 0,
  quota: { configured: false, in_flight: 0, max_concurrent: 0, rpm_limit: 0, rpm_used: 0, cooldown_seconds: 0 },
}
const draft = {
  provider: 'openai_compatible', model: 'omni-moderation-latest',
  slot_count: 1, max_concurrent: 4, rpm_limit: 60, timeout_ms: 5000,
}
let profile = { revision: 0, configured: false, available_slots: 0, draft }
let unavailable = false
const calls = []
const writes = []
let browser
try {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${server.address().port}`
  browser = await chromium.launch({
    channel: 'chrome', chromiumSandbox: true,
    args: ['--disable-background-networking', '--no-proxy-server', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'],
  })
  const page = await browser.newPage({ serviceWorkers: 'block' })
  page.setDefaultTimeout(5000)
  let failed = false
  page.on('pageerror', () => { failed = true })
  await page.route('**/*', route => {
    const request = route.request()
    const { origin: target, pathname } = new URL(request.url())
    if (target === origin && request.method() === 'GET' && ['/', '/fixture.js'].includes(pathname)) return route.continue()
    if (target === origin && pathname.startsWith('/api/admin/prompt-filter/guard-v2/')) {
      const call = `${request.method()} ${pathname.split('/').at(-1)}`
      calls.push(call)
      if (call === 'GET status') return route.fulfill({ json: status })
      if (call === 'GET profile') return unavailable
        ? route.fulfill({ status: 503, json: { error: '/fixture.db' } })
        : route.fulfill({ json: profile })
      if (call === 'PUT profile') {
        const update = request.postDataJSON()
        writes.push(update)
        if (unavailable) return route.fulfill({ status: 503, json: { error: '/fixture.db' } })
        if (writes.length === 2) return route.fulfill({ status: 409, json: { error: 'conflict' } })
        profile = { ...profile, configured: true, revision: profile.revision + 1, draft: update.draft }
        return route.fulfill({ json: profile })
      }
    }
    failed = true
    return route.abort()
  })
  const { guardV2: s, guardV2Profile: p } = zh.promptFilter
  const visible = text => page.getByText(text, { exact: true }).waitFor()
  const button = name => page.getByRole('button', { name, exact: true })
  await page.goto(origin)
  await visible(s.title)
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))))
  assert.deepEqual(calls, [])
  await page.getByText(s.title, { exact: true }).click()
  await visible(s.notReady)
  assert.deepEqual(calls, ['GET status'])
  await page.getByText(p.title, { exact: true }).click()
  await visible(p.initial)
  await visible(p.memory)
  await visible(p.notice)
  await visible(p.notReady)
  const fields = ['slot_count', 'max_concurrent', 'rpm_limit', 'timeout_ms']
  const field = key => page.getByRole('spinbutton', { name: p[key] })
  const checkInputs = async expected => {
    assert.equal(await page.locator('input,textarea,select,[contenteditable=true],[role=textbox]').count(), fields.length)
    for (const key of fields) assert.equal(await field(key).inputValue(), String(expected[key]))
  }
  await checkInputs(draft)
  const save = button(p.save)
  await field('slot_count').fill('2')
  await save.click()
  await visible(p.saved)
  await visible(p.configured)
  await visible(p.notReady)
  await visible(s.notReady)
  await field('rpm_limit').fill('81')
  await save.click()
  await visible(p.conflict)
  assert.equal(await field('rpm_limit').inputValue(), '81')
  assert.ok(await save.isDisabled())
  assert.deepEqual(writes, [
    { revision: 0, draft: { ...draft, slot_count: 2 } },
    { revision: 1, draft: { ...draft, slot_count: 2, rpm_limit: 81 } },
  ])
  await button(p.reload).click()
  await page.getByRole('alert').waitFor({ state: 'detached' })
  assert.equal(await field('rpm_limit').inputValue(), '60')
  assert.equal(await field('slot_count').inputValue(), '2')
  await page.getByText(p.title, { exact: true }).click()
  await page.getByText(p.title, { exact: true }).click()
  await visible(p.configured)
  assert.deepEqual(calls, ['GET status', 'GET profile', 'PUT profile', 'PUT profile', 'GET profile'])
  profile = { ...profile, storage: 'sqlite' }
  unavailable = true
  await page.reload()
  await page.getByText(s.title, { exact: true }).click()
  await visible(s.notReady)
  await page.getByText(p.title, { exact: true }).click()
  await visible(p.unavailable)
  assert.equal(await page.getByRole('spinbutton').count(), 0)
  assert.equal(await page.getByText(p.memory).count(), 0)
  assert.equal(await page.getByText('/fixture.db').count(), 0)
  unavailable = false
  await button(p.retry).click()
  await visible(p.sqlite)
  await visible(p.notice)
  await visible(p.notReady)
  assert.equal(await page.getByText(p.memory).count(), 0)
  await checkInputs({ ...draft, slot_count: 2 })
  await field('timeout_ms').fill('950')
  unavailable = true
  await save.click()
  await visible(p.unavailable)
  assert.equal(await field('timeout_ms').inputValue(), '950')
  assert.equal(await page.getByText('/fixture.db').count(), 0)
  await button(p.reload).click()
  await visible(p.unavailable)
  assert.equal(await field('timeout_ms').inputValue(), '950')
  unavailable = false
  await save.click()
  await visible(p.saved)
  await visible(p.sqlite)
  await visible(p.notReady)
  await visible(s.notReady)
  const expected = { revision: 1, draft: { ...draft, slot_count: 2, timeout_ms: 950 } }
  assert.deepEqual(writes.slice(2), [expected, expected])
  await checkInputs(expected.draft)
  assert.deepEqual(calls.slice(5), ['GET status', 'GET profile', 'GET profile', 'PUT profile', 'GET profile', 'PUT profile'])
  assert.equal(failed, false, 'Unexpected request or browser error')
  console.log('Guard V2 profile: Chrome interaction checks passed')
} finally {
  try { await browser?.close() } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
}
