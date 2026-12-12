import { Globe } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { resolveCountryCode } from '@/lib/proxyCountry'
import { cn } from '@/lib/utils'

// Keep the SVGs as local assets so rendering a single flag only loads that image.
const flags = import.meta.glob<string>('/node_modules/flag-icons/flags/4x3/[a-z][a-z].svg', {
  exhaustive: true,
  eager: true,
  import: 'default',
  query: '?url&no-inline',
})

interface ProxyCountryFlagProps {
  code?: string
  className?: string
}

export default function ProxyCountryFlag({ code, className }: ProxyCountryFlagProps) {
  const { t } = useTranslation()
  const country = resolveCountryCode(code)
  const src = flags[`/node_modules/flag-icons/flags/4x3/${country.toLowerCase()}.svg`]
  if (!src) {
    return (
      <Globe
        role="img"
        aria-label={t('accounts.multiProxyUnknownCountry')}
        className={cn('inline-block size-4 shrink-0 text-muted-foreground', className)}
      />
    )
  }
  return (
    <img
      src={src}
      alt={country}
      loading="lazy"
      width={16}
      height={12}
      className={cn('inline-block aspect-4/3 w-4 shrink-0 rounded-[2px] ring-1 ring-black/10 dark:ring-white/15', className)}
    />
  )
}
