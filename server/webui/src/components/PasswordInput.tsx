import { useState } from 'react'
import { Copy, Check, Eye, EyeOff, Settings2, Wand2 } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { DEFAULT_PASSWORD_OPTIONS, MAX_LENGTH, MIN_LENGTH, generatePassword, type PasswordOptions } from '@/lib/password'

const OPTIONS_KEY = 'password-generator-options'

function loadOptions(): PasswordOptions {
  try {
    const saved = JSON.parse(localStorage.getItem(OPTIONS_KEY) ?? 'null')
    return saved ? { ...DEFAULT_PASSWORD_OPTIONS, ...saved } : DEFAULT_PASSWORD_OPTIONS
  } catch {
    return DEFAULT_PASSWORD_OPTIONS
  }
}

interface Props {
  id?: string
  value: string
  onChange: (value: string) => void
  required?: boolean
  /** Called with a generated password, e.g. to fill a confirmation field too. */
  onGenerate?: (value: string) => void
}

/** A new-password field with a generator, a show/hide toggle and copy. */
export function PasswordInput({ id, value, onChange, required, onGenerate }: Props) {
  const [visible, setVisible] = useState(false)
  const [showOptions, setShowOptions] = useState(false)
  const [options, setOptions] = useState<PasswordOptions>(loadOptions)
  const [copied, setCopied] = useState(false)
  const [error, setError] = useState('')

  const update = (patch: Partial<PasswordOptions>) => {
    const next = { ...options, ...patch }
    setOptions(next)
    try { localStorage.setItem(OPTIONS_KEY, JSON.stringify(next)) } catch { /* private mode */ }
  }

  const generate = () => {
    try {
      const pw = generatePassword(options)
      setError('')
      onChange(pw)
      onGenerate?.(pw)
      setVisible(true) // so it can be read and passed on
      setCopied(false)
    } catch (e: any) {
      setError(e.message)
    }
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch { /* clipboard blocked */ }
  }

  const iconBtn = 'shrink-0 h-9 w-9 inline-flex items-center justify-center rounded-md border border-border text-muted-foreground hover:text-foreground hover:bg-secondary transition-colors cursor-pointer'

  return (
    <div className="space-y-2">
      <div className="flex gap-1.5">
        <Input id={id} type={visible ? 'text' : 'password'} autoComplete="new-password" className="font-mono"
          value={value} onChange={e => onChange(e.target.value)} required={required} />
        <button type="button" className={iconBtn} onClick={() => setVisible(v => !v)} aria-label={visible ? 'Hide password' : 'Show password'} title={visible ? 'Hide' : 'Show'}>
          {visible ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
        </button>
        <button type="button" className={iconBtn} onClick={copy} disabled={!value} aria-label="Copy password" title="Copy">
          {copied ? <Check className="w-4 h-4 text-success" /> : <Copy className="w-4 h-4" />}
        </button>
        <Button type="button" variant="outline" onClick={generate} className="shrink-0"><Wand2 className="w-4 h-4" /> Generate</Button>
        <button type="button" className={iconBtn} onClick={() => setShowOptions(v => !v)} aria-expanded={showOptions} aria-label="Generator options" title="Options">
          <Settings2 className="w-4 h-4" />
        </button>
      </div>
      {error && <p className="text-xs text-destructive">{error}</p>}

      {showOptions && (
        <div className="rounded-lg border border-border p-3 space-y-3">
          <div className="space-y-1">
            <Label htmlFor={`${id ?? 'pw'}-length`} className="text-xs">Length</Label>
            <Input id={`${id ?? 'pw'}-length`} type="number" min={MIN_LENGTH} max={MAX_LENGTH} value={options.length}
              onChange={e => update({ length: Number(e.target.value) })} />
            <p className="text-[11px] text-muted-foreground">Between {MIN_LENGTH} and {MAX_LENGTH}.</p>
          </div>
          <div className="flex flex-wrap gap-x-4 gap-y-1.5 text-sm">
            {([['upper', 'A-Z'], ['lower', 'a-z'], ['digits', '0-9'], ['symbols', '!@#$%^&*']] as const).map(([k, l]) => (
              <label key={k} className="flex items-center gap-1.5 cursor-pointer">
                <input type="checkbox" checked={options[k]} onChange={e => update({ [k]: e.target.checked })} /> <span className="font-mono">{l}</span>
              </label>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1">
              <Label htmlFor={`${id ?? 'pw'}-mindigits`} className="text-xs">Minimum digits</Label>
              <Input id={`${id ?? 'pw'}-mindigits`} type="number" min={0} disabled={!options.digits} value={options.minDigits}
                onChange={e => update({ minDigits: Number(e.target.value) })} />
            </div>
            <div className="space-y-1">
              <Label htmlFor={`${id ?? 'pw'}-minsymbols`} className="text-xs">Minimum special characters</Label>
              <Input id={`${id ?? 'pw'}-minsymbols`} type="number" min={0} disabled={!options.symbols} value={options.minSymbols}
                onChange={e => update({ minSymbols: Number(e.target.value) })} />
            </div>
          </div>
          <label className="flex items-center gap-1.5 text-sm cursor-pointer">
            <input type="checkbox" checked={options.avoidAmbiguous} onChange={e => update({ avoidAmbiguous: e.target.checked })} />
            Avoid look-alike characters (O 0 o I l 1)
          </label>
        </div>
      )}
    </div>
  )
}
