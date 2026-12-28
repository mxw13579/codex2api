import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { chromium } from 'playwright'
import { build } from 'vite'

const root = fileURLToPath(new URL('../', import.meta.url))
let browser, script, css

before(async () => {
  const src = (file) => JSON.stringify(path.join(root, 'src', file))
  const result = await build({
    configFile: false, root, logLevel: 'silent',
    plugins: [react(), tailwindcss(), {
      name: 'settings-harness', enforce: 'pre',
      resolveId(id) { if (id === 'virtual:settings-harness') return '\0settings-harness' },
      load(id) {
        if (id !== '\0settings-harness') return
        return `import React from 'react'; import {createRoot} from 'react-dom/client';
          import {MemoryRouter} from 'react-router-dom';
          import Settings from ${src('pages/Settings.tsx')};
          import {ToastProvider} from ${src('components/ToastProvider.tsx')};
          import {ThemeProvider} from ${src('hooks/useTheme.tsx')};
          import {VisibleChannelsProvider} from ${src('visibleChannels.tsx')};
          import {BrandingProvider} from ${src('branding.tsx')};
          import ${src('i18n.ts')}; import ${src('index.css')};
          createRoot(document.getElementById('root')).render(
            React.createElement(MemoryRouter,{initialEntries:['/settings?tab='+(window.settingsTestTab||'general')]},
              [ThemeProvider,BrandingProvider,ToastProvider,VisibleChannelsProvider].reduceRight((child,Provider) => React.createElement(Provider,null,child),React.createElement(Settings))));`
      },
    }],
    resolve: { alias: { '@': path.join(root, 'src') } },
    define: { 'process.env.NODE_ENV': '"production"', __APP_VERSION__: '"test"' },
    build: { write: false, minify: false, rollupOptions: { input: 'virtual:settings-harness' }, lib: { entry: 'virtual:settings-harness', formats: ['iife'], name: 'SettingsHarness' } },
  })
  const bundle = Array.isArray(result) ? result[0] : result
  script = bundle.output.find(item => item.type === 'chunk').code
  css = bundle.output.filter(item => item.type === 'asset' && item.fileName.endsWith('.css')).map(item => item.source).join('\n')
  browser = await chromium.launch({ headless: true, executablePath: process.env.CHROMIUM_PATH || undefined, args: ['--no-sandbox'] })
})

after(async () => { await browser?.close() })

async function openSettings(t, tab = 'general', overrides = {}) {
  const context = await browser.newContext({ viewport: { width: 1400, height: 1000 }, locale: 'en-US' })
  t.after(() => context.close())
  const page = await context.newPage()
  page.setDefaultTimeout(5000)
  const server = {
    site_name: 'x', test_content: 'hi', github_proxy_url: 'http://old.test', max_concurrency: 2, global_rpm: 0, max_retries: 2,
    downstream_ws_max_connections: 8000, session_slot_buffer_seconds: 5, session_slot_buffer_enabled: true,
    database_label: 'db', cache_label: 'cache', admin_secret: '', admin_auth_source: 'env', ...overrides,
  }
  const puts = []
  await page.addInitScript(tab => { window.settingsTestTab = tab; localStorage.setItem('lang', 'en'); localStorage.setItem('i18nextLng', 'en') }, tab)
  await page.route('**/*', async route => {
    const request = route.request()
    const { pathname } = new URL(request.url())
    const json = (body, status = 200) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })
    if (pathname === '/') return route.fulfill({ contentType: 'text/html', body: '<!doctype html><div id="root"></div>' })
    if (pathname.endsWith('/settings')) {
      if (request.method() === 'PUT') {
        puts.push(request.postDataJSON())
        Object.assign(server, request.postDataJSON())
      }
      return json(server)
    }
    if (pathname.endsWith('/models')) return json({ models: [], items: [] })
    if (pathname.endsWith('/health')) return json({ status: 'ok', available: 1, total: 1 })
    return json({ error: 'not found' }, 404)
  })
  await page.goto('http://settings.test/')
  await page.addStyleTag({ content: css })
  await page.addScriptTag({ content: script })
  const limit = tab === 'general'
    ? page.locator('input[type=number][min="1"][max="65535"]')
    : page.locator('label', { hasText: 'Deduct points at 7-day usage of (%)' }).locator('xpath=ancestor::div[.//input][1]//input')
  await limit.waitFor()
  return { page, puts, server, limit }
}

test('downstream WS limit restores invalid input instead of saving a rewritten value', async t => {
  const { page, puts, server, limit } = await openSettings(t)
  for (const raw of ['0', '-5', '1.5', '99999', '']) {
    await limit.click()
    await limit.press('ControlOrMeta+a')
    await limit.press('Backspace')
    if (raw) await limit.pressSequentially(raw)
    await limit.blur()
    await page.getByText('The previous value was restored.').first().waitFor()
    assert.equal(await limit.inputValue(), '8000', `input ${JSON.stringify(raw)}`)
  }
  assert.deepEqual(puts, [])
  await limit.fill('512')
  await limit.blur()
  await page.waitForFunction(() => document.querySelector('input[max="65535"]').value === '512')
  for (let i = 0; i < 100 && puts.length === 0; i++) await page.waitForTimeout(20)
  assert.deepEqual(puts, [{ downstream_ws_max_connections: 512 }])
  assert.equal(server.downstream_ws_max_connections, 512)
})

test('discard drops the focused edit without saving it', async t => {
  const { page, puts, limit } = await openSettings(t)
  const discard = page.getByRole('button', { name: 'Discard', exact: false })
  const maxRetries = page.locator('input[type=number][max="10"][min="0"]').first()

  // A manual-save field makes the bar visible; the limit is still being edited.
  await maxRetries.fill('7')
  await limit.fill('200')
  await discard.click()
  assert.equal(await limit.inputValue(), '8000')
  assert.equal(await maxRetries.inputValue(), '2')

  // Text fields that autosave on blur take the same path.
  const proxyURL = page.locator('input[value="http://old.test"]')
  const proxyField = await proxyURL.elementHandle()
  await proxyField.fill('http://new.test')
  await discard.click()
  assert.equal(await proxyField.inputValue(), 'http://old.test')

  // The value must stay discarded after later focus changes.
  await limit.click()
  await limit.blur()
  await page.waitForTimeout(200)
  assert.deepEqual(puts, [])
  assert.equal(await discard.count(), 0)
})

test('high-usage penalty fields save separately and restore invalid input', async t => {
  const { page, puts, limit } = await openSettings(t, 'codex', {
    high_usage_7d_threshold_percent: 90, high_usage_score_penalty: 500, auto_pause_7d_threshold: 0.95,
  })
  const penalty = page.locator('label', { hasText: 'Extra points to deduct' }).locator('xpath=ancestor::div[.//input][1]//input')
  const enter = async (input, raw) => {
    await input.click()
    await input.press('ControlOrMeta+a')
    await input.press('Backspace')
    if (raw) await input.pressSequentially(raw)
    await input.blur()
  }
  const rejects = async (input, raw, message, restored) => {
    await enter(input, raw)
    await page.getByText(message).first().waitFor()
    assert.equal(await input.inputValue(), restored, `input ${JSON.stringify(raw)}`)
  }
  for (const raw of ['-5', '101', '']) await rejects(limit, raw, 'Enter a value from 0 to 100.', '90')
  for (const raw of ['-1', '1001', '12.5', '']) await rejects(penalty, raw, 'Enter a whole number from 0 to 1000.', '500')
  assert.deepEqual(puts, [])

  const saves = async (input, raw, patch) => {
    const count = puts.length
    await enter(input, raw)
    for (let i = 0; i < 100 && puts.length === count; i++) await page.waitForTimeout(20)
    assert.deepEqual(puts.slice(count), [patch])
    assert.equal(await input.inputValue(), raw)
  }
  await saves(limit, '89.5', { high_usage_7d_threshold_percent: 89.5 })
  await saves(limit, '0.5', { high_usage_7d_threshold_percent: 0.5 })
  await saves(limit, '0', { high_usage_7d_threshold_percent: 0 })
  await saves(penalty, '1000', { high_usage_score_penalty: 1000 })
  await saves(penalty, '0', { high_usage_score_penalty: 0 })
})
