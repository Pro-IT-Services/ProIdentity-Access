import { useEffect, useState } from 'react'
import { api, type Passkey, type SetupStatus } from '../api/client'
import { TwoFactorSetup } from '@/components/TwoFactorSetup'
import { useAuthStore } from '../stores/useAuthStore'
import { Shield, Fingerprint, Trash2, Plus, CheckCircle, KeyRound } from 'lucide-react'
import { startRegistration } from '@simplewebauthn/browser'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Separator } from '@/components/ui/separator'
import { PasswordInput } from '@/components/PasswordInput'

export default function Profile() {
  const user = useAuthStore(s => s.user)
  const [passkeys, setPasskeys] = useState<Passkey[]>([])
  const [totpEnabled, setTotpEnabled] = useState(user?.totp_enabled ?? false)
  const [setup, setSetup] = useState<SetupStatus | null>(null)
  const [enrolling, setEnrolling] = useState(false)
  const [passkeyName, setPasskeyName] = useState('My Device')
  const [passkeyPassword, setPasskeyPassword] = useState('')
  const [passkeyCode, setPasskeyCode] = useState('')
  const [disableCode, setDisableCode] = useState('')
  const [pwForm, setPwForm] = useState({ current: '', next: '', confirm: '' })
  const [msg, setMsg] = useState('')
  const [error, setError] = useState('')

  useEffect(() => { api.listPasskeys().then(d => setPasskeys(d ?? [])) }, [])
  useEffect(() => { setTotpEnabled(user?.totp_enabled ?? false) }, [user])
  useEffect(() => { api.setupStatus().then(setSetup).catch(() => {}) }, [])

  const flash = (m: string) => { setMsg(m); setTimeout(() => setMsg(''), 3000) }
  const err = (e: string) => { setError(e); setTimeout(() => setError(''), 5000) }

  const disableTOTP = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      await api.totpDisable(disableCode)
      setTotpEnabled(false); setDisableCode('')
      flash('2FA disabled')
    } catch (e: any) { err(e.message) }
  }

  const addPasskey = async () => {
    try {
      const options = await api.passkeyRegisterBegin(passkeyPassword, passkeyCode)
      setPasskeyPassword(''); setPasskeyCode('')
      const attestation = await startRegistration(options.publicKey)
      const result = await api.passkeyRegisterFinish(passkeyName, attestation)
      setPasskeys(prev => [...prev, { ...result, user_id: user?.id ?? '', created_at: new Date().toISOString() }])
      flash('Passkey registered!')
    } catch (e: any) { err(e.message) }
  }

  const deletePasskey = async (id: string) => {
    await api.deletePasskey(id)
    setPasskeys(prev => prev.filter(p => p.id !== id))
  }

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault()
    if (pwForm.next !== pwForm.confirm) { err('New passwords do not match'); return }
    if (pwForm.next.length < 8) { err('Password must be at least 8 characters'); return }
    try {
      await api.changePassword(pwForm.current, pwForm.next)
      setPwForm({ current: '', next: '', confirm: '' })
      flash('Password changed!')
    } catch (e: any) { err(e.message) }
  }

  return (
    <div className="p-6 max-w-2xl mx-auto space-y-4">
      <div className="mb-2">
        <h1 className="text-2xl font-semibold">Profile & Security</h1>
        <p className="text-muted-foreground text-sm">{user?.username} · {user?.email}</p>
      </div>

      {msg && (
        <Alert variant="success">
          <CheckCircle className="w-4 h-4" />
          <AlertDescription>{msg}</AlertDescription>
        </Alert>
      )}
      {error && <Alert variant="destructive"><AlertDescription>{error}</AlertDescription></Alert>}

      {/* Change Password */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-3">
            <KeyRound className="w-5 h-5 text-primary" />
            <div>
              <CardTitle className="text-sm">Change Password</CardTitle>
              <CardDescription>Update your account password</CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleChangePassword} className="space-y-3">
            <div className="space-y-1.5">
              <Label>Current Password</Label>
              <Input type="password" value={pwForm.current} onChange={e => setPwForm(p => ({ ...p, current: e.target.value }))} required />
            </div>
            <div className="space-y-1.5">
              <Label>New Password</Label>
              <PasswordInput value={pwForm.next} onChange={v => setPwForm(p => ({ ...p, next: v }))}
                onGenerate={v => setPwForm(p => ({ ...p, confirm: v }))} required />
            </div>
            <div className="space-y-1.5">
              <Label>Confirm Password</Label>
              <Input type="password" autoComplete="new-password" value={pwForm.confirm} onChange={e => setPwForm(p => ({ ...p, confirm: e.target.value }))} required />
            </div>
            <Button type="submit" size="sm">Update Password</Button>
          </form>
        </CardContent>
      </Card>

      {/* TOTP */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-3">
            <Shield className="w-5 h-5 text-primary" />
            <div className="flex-1">
              <CardTitle className="text-sm">Two-Factor Authentication</CardTitle>
              <CardDescription>{setup?.method === 'proidentity' ? 'Codes and approvals in the ProIdentity app' : 'TOTP via authenticator app'}</CardDescription>
            </div>
            <Badge variant={totpEnabled ? 'success' : 'muted'}>{totpEnabled ? 'Enabled' : 'Disabled'}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {!totpEnabled && !enrolling && (
            <Button size="sm" onClick={() => setEnrolling(true)}>
              <Shield /> Enable 2FA
            </Button>
          )}
          {!totpEnabled && enrolling && setup && (
            <TwoFactorSetup method={setup.method} email={setup.email} askPassword
              onDone={() => { setEnrolling(false); setTotpEnabled(true); flash('2FA enabled') }}
              onCancel={() => setEnrolling(false)} />
          )}
          {totpEnabled && setup?.require_2fa && (
            <p className="text-xs text-muted-foreground">Your organisation requires 2FA, so it can't be turned off here.</p>
          )}
          {totpEnabled && !setup?.require_2fa && (
            <form onSubmit={disableTOTP} className="flex gap-2 items-end">
              <div className="flex-1 space-y-1.5">
                <Label className="text-xs text-muted-foreground">Enter current code to disable</Label>
                <Input className="text-center tracking-widest font-mono" value={disableCode}
                  onChange={e => setDisableCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000" maxLength={6} />
              </div>
              <Button type="submit" variant="destructive">Disable 2FA</Button>
            </form>
          )}
        </CardContent>
      </Card>

      {/* Passkeys */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex items-center gap-3">
            <Fingerprint className="w-5 h-5 text-primary" />
            <div className="flex-1">
              <CardTitle className="text-sm">Passkeys</CardTitle>
              <CardDescription>Biometric or hardware key authentication</CardDescription>
            </div>
            <Badge variant="muted">{passkeys.length}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {passkeys.map((pk, i) => (
            <div key={pk.id}>
              {i > 0 && <Separator className="mb-3" />}
              <div className="flex items-center gap-3">
                <Fingerprint className="w-4 h-4 text-muted-foreground" />
                <div className="flex-1">
                  <p className="text-sm">{pk.name}</p>
                  <p className="text-xs text-muted-foreground">Added {new Date(pk.created_at).toLocaleDateString()}</p>
                </div>
                <Button variant="ghost" size="icon" onClick={() => deletePasskey(pk.id)} className="hover:text-destructive hover:bg-destructive/10">
                  <Trash2 />
                </Button>
              </div>
            </div>
          ))}
          <Separator />
          <p className="text-xs text-muted-foreground">A passkey signs you in without your password, so adding one asks for your password{totpEnabled ? ' and a 2FA code' : ''} again.</p>
          <div className="space-y-1.5">
            <Label className="text-xs text-muted-foreground">Device name</Label>
            <Input value={passkeyName} onChange={e => setPasskeyName(e.target.value)} placeholder="My MacBook" />
          </div>
          <div className="flex gap-2 items-end">
            <div className="flex-1 space-y-1.5">
              <Label htmlFor="passkey-password" className="text-xs text-muted-foreground">Your password</Label>
              <Input id="passkey-password" type="password" autoComplete="current-password" value={passkeyPassword} onChange={e => setPasskeyPassword(e.target.value)} />
            </div>
            {totpEnabled && (
              <div className="w-28 space-y-1.5">
                <Label htmlFor="passkey-code" className="text-xs text-muted-foreground">2FA code</Label>
                <Input id="passkey-code" className="text-center tracking-widest font-mono" inputMode="numeric" autoComplete="one-time-code" maxLength={6}
                  value={passkeyCode} onChange={e => setPasskeyCode(e.target.value.replace(/\D/g, '').slice(0, 6))} placeholder="000000" />
              </div>
            )}
            <Button onClick={addPasskey} disabled={!passkeyPassword || (totpEnabled && passkeyCode.length !== 6)}>
              <Plus /> Add Passkey
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
