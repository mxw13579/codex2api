export const profileLimits = {
  slot_count: [1, 64], max_concurrent: [1, 256], rpm_limit: [1, 100000], timeout_ms: [100, 30000],
} as const

type Field = keyof typeof profileLimits
export const profileFields = Object.keys(profileLimits) as Field[]
type Inputs = Record<Field, string>
const fixed = { provider: 'openai_compatible', model: 'omni-moderation-latest' } as const
type Draft = typeof fixed & Record<Field, number>
export type ProfileUpdate = { revision: number; draft: Draft }
type Profile = ProfileUpdate & { configured: boolean; available_slots: number; storage?: 'sqlite' }

function exact(value: unknown, keys: string[]): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === keys.length && keys.every(key => Object.prototype.hasOwnProperty.call(value, key))
}

function integer(value: unknown, min: number, max: number): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max
}

function validDraft(value: unknown): value is Draft {
  return exact(value, ['provider', 'model', ...profileFields]) && value.provider === fixed.provider &&
    value.model === fixed.model && profileFields.every(key => {
      const [min, max] = profileLimits[key]
      return integer(value[key], min, max)
    })
}

export function parseProfile(value: unknown): Profile | null {
  const keys = ['revision', 'draft', 'configured', 'available_slots']
  if (!exact(value, keys) && !(exact(value, [...keys, 'storage']) && value.storage === 'sqlite')) return null
  const { revision, draft, configured, available_slots } = value
  if (!integer(revision, 0, 2147483647) || !validDraft(draft) || typeof configured !== 'boolean' ||
      !integer(available_slots, 0, 64)) return null
  const profile = { revision, draft, configured, available_slots }
  return Object.prototype.hasOwnProperty.call(value, 'storage') ? { ...profile, storage: 'sqlite' } : profile
}

export function profileUpdate(revision: number, inputs: Inputs): ProfileUpdate | null {
  if (!integer(revision, 0, 2147483647) || !exact(inputs, profileFields)) return null
  const draft = { ...fixed } as Draft
  for (const key of profileFields) {
    if (typeof inputs[key] !== 'string' || !/^[1-9]\d{0,5}$/.test(inputs[key])) return null
    draft[key] = Number(inputs[key])
  }
  return validDraft(draft) ? { revision, draft } : null
}

export function profileEditor(profile: Profile) {
  const inputs = Object.fromEntries(profileFields.map(key => [key, String(profile.draft[key])])) as Inputs
  return { profile, inputs, conflict: false }
}

export type ProfileEditor = ReturnType<typeof profileEditor>

export async function saveProfile(editor: ProfileEditor, write: (update: ProfileUpdate) => Promise<unknown>) {
  const update = profileUpdate(editor.profile.revision, editor.inputs)
  if (editor.conflict) return { editor, message: 'conflict' }
  if (!update) return { editor, message: 'invalid' }
  try {
    const saved = parseProfile(await write(update))
    if (saved?.configured && saved.revision === update.revision + 1 &&
        profileFields.every(key => saved.draft[key] === update.draft[key])) {
      return { editor: profileEditor(saved), message: 'saved' }
    }
  } catch (error) {
    const status = error && typeof error === 'object' && 'status' in error ? error.status : null
    if (status === 409) return { editor: { ...editor, conflict: true }, message: 'conflict' }
    if (status === 400) return { editor, message: 'invalid' }
  }
  return { editor, message: 'unavailable' }
}
