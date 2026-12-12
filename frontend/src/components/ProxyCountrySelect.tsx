import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { Check, ChevronDown, Search } from 'lucide-react'
import { Popover } from 'radix-ui'
import { useTranslation } from 'react-i18next'
import { countryName, resolveCountryCode, searchCountryCodes } from '@/lib/proxyCountry'
import { cn } from '@/lib/utils'
import ProxyCountryFlag from './ProxyCountryFlag'

interface ProxyCountrySelectProps {
  value: string
  onChange: (code: string) => void
  disabled?: boolean
  label: string
  className?: string
}

export default function ProxyCountrySelect({ value, onChange, disabled, label, className }: ProxyCountrySelectProps) {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = useState(false)
  const code = resolveCountryCode(value)
  const auto = t('accounts.proxyCountryAuto')
  const current = code ? countryName(code, i18n.language) : auto

  return (
    <Popover.Root modal open={open && !disabled} onOpenChange={setOpen}>
      <Popover.Trigger
        type="button"
        disabled={disabled}
        aria-label={`${label} · ${current}`}
        title={current}
        className={cn(
          'inline-flex h-9 w-22 min-w-0 shrink-0 items-center justify-between gap-1 rounded-md border border-input bg-background px-2 text-xs font-medium shadow-xs',
          'hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50',
          className,
        )}
      >
        <ProxyCountryFlag code={code} />
        <span className="truncate">{code || auto}</span>
        <ChevronDown aria-hidden className="size-3 shrink-0 text-muted-foreground" />
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          data-select-dropdown="true"
          aria-label={label}
          align="start"
          sideOffset={6}
          collisionPadding={8}
          className="pointer-events-auto z-[1000] flex max-h-[min(22rem,var(--radix-popover-content-available-height))] w-72 max-w-[var(--radix-popover-content-available-width)] flex-col overflow-hidden rounded-md border bg-popover text-popover-foreground shadow-lg"
        >
          <CountryOptions
            value={code}
            label={label}
            onChange={next => {
              setOpen(false)
              onChange(next)
            }}
          />
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  )
}

function CountryOptions({ value, label, onChange }: Pick<ProxyCountrySelectProps, 'value' | 'label' | 'onChange'>) {
  const { t, i18n } = useTranslation()
  const listId = useId()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const activeRef = useRef<HTMLDivElement>(null)
  const options = useMemo(() => {
    const codes = searchCountryCodes(query)
    return query.trim() ? codes : ['', ...codes]
  }, [query])

  useEffect(() => {
    activeRef.current?.scrollIntoView({ block: 'nearest' })
  }, [active, options])

  return (
    <>
      <div className="flex shrink-0 items-center gap-2 border-b px-3">
        <Search aria-hidden className="size-4 text-muted-foreground" />
        <input
          role="combobox"
          aria-label={t('accounts.proxyCountrySearch')}
          aria-controls={listId}
          aria-expanded="true"
          aria-autocomplete="list"
          aria-activedescendant={options.length ? `${listId}-${active}` : undefined}
          autoComplete="off"
          spellCheck={false}
          placeholder={t('accounts.proxyCountrySearch')}
          className="h-10 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-muted-foreground md:text-sm"
          value={query}
          onChange={event => {
            setQuery(event.target.value)
            setActive(0)
          }}
          onKeyDown={event => {
            if (event.nativeEvent.isComposing) return
            if (event.key === 'Enter') {
              event.preventDefault()
              if (options.length) onChange(options[active])
            } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
              event.preventDefault()
              const step = event.key === 'ArrowDown' ? 1 : -1
              if (options.length) setActive((active + step + options.length) % options.length)
            }
          }}
        />
      </div>
      <div id={listId} role="listbox" aria-label={label} className="min-h-0 touch-pan-y overflow-y-auto overscroll-contain p-1">
        {options.map((code, index) => (
          <div
            key={code}
            ref={index === active ? activeRef : undefined}
            id={`${listId}-${index}`}
            role="option"
            aria-selected={code === value}
            className={cn(
              'flex min-h-10 cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm hover:bg-accent md:min-h-8',
              index === active && 'bg-accent text-accent-foreground',
            )}
            onMouseDown={event => event.preventDefault()}
            onClick={() => onChange(code)}
          >
            <span aria-hidden className="flex w-4 shrink-0"><ProxyCountryFlag code={code} /></span>
            <span className="flex-1">{code ? countryName(code, i18n.language) : t('accounts.proxyCountryAuto')}</span>
            <span className="text-xs text-muted-foreground">{code}</span>
            {code === value && <Check aria-hidden className="size-4 shrink-0" />}
          </div>
        ))}
      </div>
      {!options.length && <p role="status" className="pb-3 pt-1 text-center text-sm text-muted-foreground">{t('accounts.proxyCountryEmpty')}</p>}
    </>
  )
}
