export function supportsPersistentEffort(model: string): boolean {
  return model.trim().toLowerCase() === 'gpt-6.3-astra'
}

// Payload 规则在协议转换之后执行；空列表、通配符和混选都不能启用此选项。
export function persistentPayloadOption(models: string[]) {
  if (models.length !== 1 || !supportsPersistentEffort(models[0])) return undefined
  return { label: 'persistent', value: 'disabled' }
}
