// ISO 3166-1 alpha-2. Intl also recognises non-country regions and obsolete codes.
const isoCodes = `
  AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ
  BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ
  CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ
  DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR
  GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY
  HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP
  KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY
  MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ
  NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY
  QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ
  TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ
  VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
`.trim().split(/\s+/)

const commonCodes = ['US', 'HK', 'JP', 'SG', 'TW', 'KR', 'GB', 'DE', 'CA', 'AU', 'CN', 'FR', 'NL']
const orderedCodes = [...commonCodes, ...isoCodes.filter(code => !commonCodes.includes(code))]

const compactNames: Record<string, { en: string; zh: string; tw: string }> = {
  HK: { en: 'Hong Kong', zh: '香港', tw: '香港' },
  MO: { en: 'Macao', zh: '澳门', tw: '澳門' },
}

const aliases: Record<string, string[]> = {
  HK: ['Hong Kong SAR', '中国香港', '中國香港', '香港特别行政区', '香港特別行政區'],
  MO: ['Macau', 'Macao SAR', 'Macau SAR', '中国澳门', '中國澳門', '澳门特别行政区', '澳門特別行政區'],
  TW: ['中国台湾', '中國台灣', 'Taiwan, China'],
  CN: ['PRC', 'Mainland China', 'China Mainland', '中国大陆', '中國大陸', '大陆', '大陸', '中华人民共和国', '中華人民共和國'],
  US: ['USA', 'United States of America', '美利坚合众国', '美利堅合眾國'],
  GB: ['UK', 'Great Britain', 'Britain', '大不列颠', '大不列顛'],
  SG: ['新嘉坡', '狮城', '獅城'],
  KR: ['Korea', 'Republic of Korea', 'Korea, Republic of', '韓國', '南韩'],
  KP: ['DPRK', '北韩', '朝鮮'],
  NZ: ['紐西蘭', '新西蘭'],
  AU: ['澳洲'],
  MY: ['大马', '大馬'],
  AE: ['UAE', '阿联酋', '阿聯酋'],
  RU: ['Russian Federation', '俄国', '俄國'],
  VN: ['Viet Nam'],
  TR: ['Turkey', 'Türkiye'],
  CZ: ['Czech Republic'],
  CI: ['Ivory Coast'],
  PS: ['Palestine', '巴勒斯坦'],
  CD: ['Democratic Republic of the Congo', 'DR Congo', '刚果民主共和国', '剛果（金）'],
  CG: ['Republic of the Congo', '刚果共和国', '剛果（布）'],
}

function normalize(value: string): string {
  return value.normalize('NFKD')
    .replace(/\p{M}/gu, '')
    .replace(/臺/g, '台')
    .replace(/&/g, 'and')
    .replace(/[\s.'’(),-]+/g, '')
    .toLowerCase()
}

const shortEnglish = new Intl.DisplayNames('en', { type: 'region', style: 'short' })
const english = new Intl.DisplayNames('en', { type: 'region' })
const simplified = new Intl.DisplayNames('zh', { type: 'region' })
const traditional = new Intl.DisplayNames('zh-TW', { type: 'region' })
const hongKong = new Intl.DisplayNames('zh-HK', { type: 'region' })
const byName = new Map<string, string>()
const countries = orderedCodes.map(code => {
  const en = english.of(code)!
  const zh = simplified.of(code)!
  const tw = traditional.of(code)!
  const display = compactNames[code] ?? { en, zh, tw }
  const names = [code, en, zh, tw, shortEnglish.of(code)!, hongKong.of(code)!, ...Object.values(display), ...(aliases[code] ?? [])]
  const keywords = [...new Set(names.map(normalize))]
  for (const name of keywords) byName.set(name, code)
  return { code, ...display, keywords }
})
const byCode = new Map(countries.map(country => [country.code, country]))

export function resolveCountryCode(value?: string | null): string {
  return value ? byName.get(normalize(value)) ?? '' : ''
}

export function countryName(code: string, language: string): string {
  const country = byCode.get(code.trim().toUpperCase())
  if (!country) return ''
  if (!/^zh(?:[-_]|$)/i.test(language)) return country.en
  return /^zh[-_](?:tw|hk|mo|hant)\b/i.test(language) ? country.tw : country.zh
}

export function searchCountryCodes(query: string): string[] {
  const term = normalize(query)
  const exact = byName.get(term)
  const matches = countries.filter(({ code, keywords }) =>
    code !== exact && keywords.some(keyword => keyword.includes(term)),
  ).map(country => country.code)
  return exact ? [exact, ...matches] : matches
}
