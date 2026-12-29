import { useState } from 'react'
import { Lock } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { t } from '../i18n'
import { rt } from './texts'

/** User and password of Windows. The password stays in this field until it is used, and is kept nowhere. */
export function DesktopLogin({ name, user: before, onDone, onCancel }: { name: string; user: string; onDone: (user: string, password: string) => void; onCancel: () => void }) {
  const [user, setUser] = useState(before)
  const [password, setPassword] = useState('')
  const ready = user.trim() !== '' && password !== ''
  return (
    <form className="w-full max-w-sm rounded-lg border border-border bg-card p-5 text-xs font-medium text-foreground animate-fade-in"
      onSubmit={e => { e.preventDefault(); if (ready) { setPassword(''); onDone(user.trim(), password) } }}>
      <p className="flex items-start gap-2 text-sm font-semibold leading-snug break-words"><Lock className="w-4 h-4 mt-0.5 shrink-0 text-primary" />{rt('desktopTitle', { name })}</p>
      <label className="block mt-4">{rt('desktopUser')}
        <Input autoFocus={!before} autoComplete="off" spellCheck={false} maxLength={300} placeholder={rt('desktopHint')} className="mt-1.5" value={user} onChange={e => setUser(e.target.value)} /></label>
      <label className="block mt-3">{rt('withPassword')}
        <Input type="password" autoFocus={!!before} autoComplete="off" className="mt-1.5" value={password} onChange={e => setPassword(e.target.value)} /></label>
      <p className="mt-3 font-normal text-muted-foreground">{rt('desktopPassword', { name })}</p>
      <div className="mt-4 flex justify-end gap-2">
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>{t('common.cancel')}</Button>
        <Button type="submit" size="sm" disabled={!ready}>{rt('logIn')}</Button>
      </div>
    </form>
  )
}
