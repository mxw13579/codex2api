import assert from 'node:assert/strict'
import test from 'node:test'
import { countryName, resolveCountryCode, searchCountryCodes } from './proxyCountry.ts'

test('all 249 ISO regions round-trip by code and localized name', () => {
  const codes = searchCountryCodes('')
  assert.equal(codes.length, 249)
  assert.equal(new Set(codes).size, 249)
  for (const code of codes) {
    assert.match(code, /^[A-Z]{2}$/)
    assert.equal(resolveCountryCode(` ${code.toLowerCase()} `), code)
    for (const language of ['en', 'zh', 'zh-TW']) {
      const name = countryName(code, language)
      assert.ok(name && name !== code, `${code} ${language}`)
      assert.equal(resolveCountryCode(name), code, name)
      assert.equal(searchCountryCodes(name)[0], code, name)
    }
  }
})

test('country labels follow the UI locale and use compact region names', () => {
  assert.equal(countryName('us', 'zh-CN'), '美国')
  assert.equal(countryName('US', 'zh-TW'), '美國')
  assert.equal(countryName('US', 'zh-Hant-HK'), '美國')
  assert.equal(countryName('US', 'en-US'), 'United States')
  assert.equal(countryName('HK', 'zh'), '香港')
  assert.equal(countryName('HK', 'en'), 'Hong Kong')
  assert.equal(countryName('MO', 'zh-HK'), '澳門')
})

test('common aliases, alternate scripts and accents resolve exactly', () => {
  const aliases = {
    HK: ['香港', '中國香港', '中国香港特别行政区', 'HongKong', 'Hong Kong SAR China'],
    MO: ['澳门', '澳門', 'Macau', 'Macao'],
    TW: ['台湾', '臺灣', '中國臺灣'],
    US: ['U.S.A.', 'united states of america', '美國'],
    GB: ['UK', 'Great Britain'],
    KR: ['韩国', '韓國', '南韓', 'Korea'],
    CI: ["Cote d'Ivoire", 'Ivory Coast'],
    TR: ['Turkey', 'Türkiye'],
  }
  for (const [code, names] of Object.entries(aliases)) {
    for (const name of names) assert.equal(resolveCountryCode(name), code, name)
  }
})

test('search pins common regions and exact hits while allowing partial names', () => {
  const first = searchCountryCodes('  ').slice(0, 10)
  for (const code of ['US', 'HK', 'SG', 'JP']) assert.ok(first.includes(code))
  assert.equal(searchCountryCodes(' in ')[0], 'IN')
  assert.equal(searchCountryCodes('Hong K')[0], 'HK')
  assert.ok(searchCountryCodes('國').includes('DE'))
  assert.ok(searchCountryCodes('国').includes('DE'))
  assert.deepEqual(searchCountryCodes('no such region'), [])
})

test('empty, unknown, non-ISO and partial values do not select a country', () => {
  for (const value of [undefined, null, '', ' ', 'ZZ', 'XX', 'EU', 'XK', 'SU', '001', 'Hong K', 'unknown']) {
    assert.equal(resolveCountryCode(value), '')
  }
  assert.equal(countryName('ZZ', 'zh'), '')
  assert.equal(countryName('', 'en'), '')
})
