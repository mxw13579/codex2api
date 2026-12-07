// ChipInput 的取值规则（纯函数，node --test 直接测）。
//
// 缺省模式：标签去掉首尾空白，逗号键和输入/粘贴里的逗号都切分成标签，去重不区分大小写。
// literal 模式：逗号是普通字符（只有回车添加），标签原样保留、不去首尾空白，去重区分
// 大小写；只拒绝全是空白的输入。给 developer_prompt 的识别标记这类整段文本用：标记
// 本身常带逗号，首尾空白交给后端统一处理（后端对每个标记做 strings.TrimSpace）。

/** current 里是否已有 candidate（缺省模式不区分大小写）。 */
export function chipValueExists(current: string[], candidate: string, literal = false): boolean {
  if (literal) return current.includes(candidate)
  const lower = candidate.toLowerCase()
  return current.some((value) => value.toLowerCase() === lower)
}

/** 回车或点选项添加一个标签；没有可加的（全空白或重复）时返回 null。 */
export function appendChipValue(current: string[], tag: string, literal = false): string[] | null {
  if (!tag.trim()) return null
  const candidate = literal ? tag : tag.trim()
  if (chipValueExists(current, candidate, literal)) return null
  return [...current, candidate]
}

/**
 * 输入框内容变化（含粘贴）。缺省模式把最后一个逗号之前的各段加成标签，next 为新列表
 * （没有新增时为 null），draft 为留在输入框里的剩余部分；literal 模式不切分。
 */
export function splitChipDraft(current: string[], text: string, literal = false): { next: string[] | null; draft: string } {
  if (literal || !text.includes(',')) return { next: null, draft: text }
  const parts = text.split(',')
  const existing = new Set(current.map((item) => item.toLowerCase()))
  const toAdd: string[] = []
  for (let i = 0; i < parts.length - 1; i++) {
    const trimmed = parts[i].trim()
    if (!trimmed) continue
    const lowered = trimmed.toLowerCase()
    if (existing.has(lowered)) continue
    existing.add(lowered)
    toAdd.push(trimmed)
  }
  return { next: toAdd.length > 0 ? [...current, ...toAdd] : null, draft: parts[parts.length - 1] }
}

/** 按下这个键是否提交当前草稿为标签（literal 模式下逗号不提交）。 */
export function chipCommitKey(key: string, literal = false): boolean {
  return key === 'Enter' || (!literal && key === ',')
}
