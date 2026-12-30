import { useCallback, useEffect, useState } from 'react'
import { Download, Monitor, Package, Plus, Server } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { problemOf, service, type Access, type Installer, type InstallerLines, type Outside, type Problem, type Updates, type Version } from './api'
import { FormDialog, Review, useDraft } from './Changes'
import { Command, dateTime, LocalOnly, Notice, ProblemText, usePolling, Way } from './parts'
import { rt } from './texts'

/** Putting the agent on many computers, and which of them has which version. For whoever may confirm changes. */
export function InstallPage({ active, access }: { active: boolean; access: Access }) {
  const [list, setList] = useState<Installer[] | null>(null)
  const [updates, setUpdates] = useState<Updates | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [dialog, setDialog] = useState<'new' | { show: Installer } | { stop: Installer } | { address: Updates } | null>(null)
  const load = useCallback(async () => {
    try {
      setList(await service.Installers())
      setUpdates(await service.Updates())
      setProblem(null)
    } catch (e) { setProblem(problemOf(e)) }
  }, [])
  usePolling(active, load, 10_000)
  const done = () => { setDialog(null); void load() }
  const all = async (goOn: boolean) => {
    try { await service.UpdateNow(goOn); toast(rt('updateAsked'), 'success') } catch (e) { setProblem(problemOf(e)) }
    void load()
  }
  const u = updates, old = u?.devices.filter(d => d.version !== u.version).length ?? 0

  return (
    <div className="max-w-3xl mx-auto px-6 py-5 space-y-8">
      {problem && <ProblemText problem={problem} />}
      <section aria-label={rt('installers')}>
        <div className="flex items-start gap-4">
          <div className="min-w-0 flex-1"><h2 className="text-sm font-semibold">{rt('installers')}</h2><p className="mt-0.5 text-xs text-muted-foreground">{rt('installersText')}</p></div>
          <Button size="sm" onClick={() => setDialog('new')}><Plus className="w-3.5 h-3.5" />{rt('newInstaller')}</Button>
        </div>
        {list && !list.length && <p className="mt-3 text-sm text-muted-foreground">{rt('noInstallers')}</p>}
        {!!list?.length && (
          <ul className="mt-3 rounded-lg border border-border bg-card/60 divide-y divide-border">
            {list.map(i => (
              <li key={i.id} className="flex items-center gap-4 px-4 py-3">
                <Package className={cn('w-4 h-4 shrink-0', i.works ? 'text-primary' : 'text-muted-foreground')} />
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-semibold truncate">{i.group || rt('groupGone')}</p>
                  <p className="mt-0.5 text-[11px] text-muted-foreground">{rt('installerCount', { used: i.used, n: i.computers, when: dateTime(i.until), by: i.by })}{i.own && <> · {rt('installerOwn')}</>}{i.outside && <> · {rt('installerOutside')}</>}</p>
                </div>
                <span className={cn('text-xs', i.works ? 'text-success font-medium' : 'text-muted-foreground')}>{rt(i.works ? 'installerWorks' : i.stopped ? 'installerStopped' : i.used >= i.computers ? 'installerFull' : i.group ? 'installerEnded' : 'groupGone')}</span>
                <div className="flex gap-1">
                  {i.works && <Button size="sm" variant="outline" onClick={() => setDialog({ show: i })}>{rt('show')}</Button>}
                  {!i.stopped && <Button size="sm" variant="ghost" onClick={() => setDialog({ stop: i })}>{rt('stop')}</Button>}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {u && (
        <section aria-label={rt('versions')}>
          <h2 className="text-sm font-semibold">{rt('versions')}</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">{rt('versionsText')}</p>
          {u.problem ? <div className="mt-3"><ProblemText problem={{ code: u.problem, detail: u.detail }} /></div> : (
            <div className={cn('mt-3 flex items-center gap-4 rounded-lg border px-4 py-3 text-sm', u.state === 'stopped' && old ? 'border-warning/40 bg-warning/10' : 'border-border bg-card/60')}>
              <p className="min-w-0 flex-1">{u.devices.length === 0 ? rt('versionReady', { version: u.version }) : old === 0 ? rt('versionAll', { version: u.version }) : u.state === 'stopped' ? rt('versionStopped', { version: u.version, name: u.stopped }) : u.state === 'testing' ? rt('versionTesting', { version: u.version }) : rt('versionWide', { version: u.version })}</p>
              {old > 0 && <div className="flex gap-1.5 shrink-0">
                {u.state === 'stopped' && <Button size="sm" variant="outline" onClick={() => void all(true)}>{rt('updateGoOn')}</Button>}
                <Button size="sm" variant={u.state === 'stopped' ? 'ghost' : 'outline'} onClick={() => void all(false)}>{rt('updateNow')}</Button>
              </div>}
            </div>
          )}
          {u.no_news && <p className="mt-2 text-xs text-muted-foreground">{rt('noNews')}</p>}
          {u.devices.length > 0 && (
            <ul className="mt-3 rounded-lg border border-border bg-card/60 divide-y divide-border">
              {u.devices.map(d => (
                <li key={d.id} className="grid grid-cols-[minmax(0,3fr)_minmax(0,3fr)_minmax(0,4fr)] items-center gap-4 px-4 py-2.5 text-sm">
                  <span className="font-medium truncate" title={d.name}>{d.name}</span>
                  <span className="text-muted-foreground truncate">{d.version || rt('versionUnknown')}{!!d.version && !d.signed && <span className="text-[11px]"> ({rt('versionSaid')})</span>}</span>
                  <span className={cn('text-xs text-right', d.late || d.back ? 'text-warning' : d.old || d.trying ? 'text-muted-foreground' : 'text-success')}>{stateOf(d)}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {u && (
        <section aria-label={rt('serverAddress')}>
          <h2 className="text-sm font-semibold">{rt('serverAddress')}</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">{rt('addressText')}</p>
          <div className="mt-3 flex items-center gap-4 rounded-lg border border-border bg-card/60 px-4 py-3">
            <div className="min-w-0 flex-1 text-sm"><p className="font-medium truncate selectable">{u.address}</p>
              {u.moved && <p className={cn('mt-0.5 text-xs', u.unheard.length ? 'text-warning' : 'text-muted-foreground')}>{u.unheard.length ? rt('unheard', { names: u.unheard.join(', ') }) : rt('allHeard')}</p>}</div>
            <Button size="sm" variant="outline" onClick={() => setDialog({ address: u })}>{rt('change')}</Button>
          </div>
        </section>
      )}

      {dialog === 'new' ? <Make access={access} onClose={() => setDialog(null)} onMade={i => { setDialog({ show: i }); void load() }} />
        : dialog && 'show' in dialog ? <Files installer={dialog.show} onClose={done} />
        : dialog && 'stop' in dialog ? <Stop installer={dialog.stop} onClose={done} />
        : dialog && <Address from={dialog.address} onClose={() => setDialog(null)} onDone={done} />}
    </div>
  )
}

const stateOf = (d: Version) => d.late ? rt('versionLate') : d.back ? rt('versionBack', { version: d.back }) : d.trying ? rt('versionTries') : d.old ? rt('versionOld') : d.version ? rt('upToDate') : ''

function Make({ access, onClose, onMade }: { access: Access; onClose: () => void; onMade: (i: Installer) => void }) {
  const [group, setGroup] = useState(access.groups[0]?.id ?? '')
  const [computers, setComputers] = useState('30')
  const [days, setDays] = useState('7')
  const [own, setOwn] = useState(false)
  const [outside, setOutside] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<Problem | null>(null)
  const n = Number(computers), d = Number(days), ready = !!group && n >= 1 && n <= 1000 && d >= 1 && d <= 90 && !busy
  const make = async () => {
    if (!ready) return
    setBusy(true)
    try { onMade(await service.NewInstaller(group, n, d, own && !outside, outside)) } catch (e) { setProblem(problemOf(e)); setBusy(false) }
  }
  const digits = (set: (s: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => set(e.target.value.replace(/\D/g, '').slice(0, 4))
  return (
    <DashboardDialog open title={rt('newInstaller')} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready} onClick={() => void make()}>{rt('makeInstaller')}</Button>
    </>}>
      <form className="pt-1.5 text-xs font-medium text-foreground" onSubmit={e => { e.preventDefault(); void make() }}>
        <label className="block">{rt('group')}
          <select autoFocus className="mt-1.5 h-9 w-full rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring" value={group} onChange={e => setGroup(e.target.value)}>
            {access.groups.map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
          </select>
        </label>
        <p className="mt-1.5 font-normal text-muted-foreground">{rt('groupText')}</p>
        <div className="mt-4 grid grid-cols-2 gap-4">
          <label>{rt('forComputers')}<Input inputMode="numeric" className="mt-1.5" value={computers} onChange={digits(setComputers)} /></label>
          <label>{rt('forDays')}<Input inputMode="numeric" className="mt-1.5" value={days} onChange={digits(setDays)} /></label>
        </div>
        <label className="mt-4 flex items-center gap-2.5 text-sm font-normal cursor-pointer">
          <input type="checkbox" className="w-4 h-4 accent-[hsl(var(--primary))]" checked={outside} onChange={e => setOutside(e.target.checked)} />{rt('forOutside')}
        </label>
        {outside ? <Forward /> : <label className="mt-2.5 flex items-center gap-2.5 text-sm font-normal cursor-pointer">
          <input type="checkbox" className="w-4 h-4 accent-[hsl(var(--primary))]" checked={own} onChange={e => setOwn(e.target.checked)} />{rt('ownAllowed')}
        </label>}
        {problem && <div className="mt-4 font-normal"><ProblemText problem={problem} /></div>}
        <button type="submit" className="hidden" />
      </form>
    </DashboardDialog>
  )
}

/** What only a person can do: the router, or a command on the server. */
function Forward() {
  const [x, setX] = useState<Outside | null>(null)
  useEffect(() => { service.Outside().then(setX, () => {}) }, [])
  if (!x) return null
  return <div className="mt-3 font-normal"><Notice><p>{x.lacks ? `${x.lacks}.` : rt(x.to ? 'outsideForward' : 'outsideOpen', { port: x.port, to: x.to })}</p></Notice></div>
}

function Files({ installer: i, onClose }: { installer: Installer; onClose: () => void }) {
  const [lines, setLines] = useState<InstallerLines | null>(null)
  const [windows, setWindows] = useState(true)
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState('')
  const [problem, setProblem] = useState<Problem | null>(null)
  useEffect(() => { service.InstallerLines(i.id).then(setLines, e => setProblem(problemOf(e))) }, [i.id])
  const save = async () => {
    setSaving(true)
    setProblem(null)
    try { setSaved(await service.SaveInstaller(i.id)) } catch (e) { setProblem(problemOf(e)) } finally { setSaving(false) }
  }
  return (
    <DashboardDialog open wide title={rt('installerFor', { group: i.group })} onClose={onClose} footer={<Button size="sm" variant="ghost" onClick={onClose}>{rt('done')}</Button>}>
      {i.outside && <div className="mb-4"><Forward /></div>}
      <div role="radiogroup" className="mt-1 mb-4 grid grid-cols-2 gap-1 p-1 rounded-md bg-secondary/60">
        <Way icon={Monitor} label="Windows" active={windows} onClick={() => setWindows(true)} />
        <Way icon={Server} label={rt('linuxOrMac')} active={!windows} onClick={() => setWindows(false)} />
      </div>
      {lines && (windows ? <>
        <Button size="sm" disabled={saving} onClick={() => void save()}><Download className="w-3.5 h-3.5" />{rt(saving ? 'savingInstaller' : 'saveInstaller')}</Button>
        {saved && <p role="status" className="mt-2 text-xs text-success break-all">{rt('savedInstaller', { path: saved })}</p>}
        <p className="mt-3">{rt('dontRename')}</p>
        <p className="mt-4 text-xs font-medium text-foreground">{rt('scriptLine')}</p><Command text={lines.script} />
        <p className="mt-4 text-xs font-medium text-foreground">{rt('intuneLine')}</p><Command text={lines.arguments} />
      </> : <><p>{rt('unixText')}</p><Command text={lines.unix} /></>)}
      {lines?.local_only && <LocalOnly />}
      {lines && <p className="mt-4 text-xs">{rt(i.outside ? 'installerSafeOutside' : 'installerSafe')}</p>}
      {problem && <div className="mt-4"><ProblemText problem={problem} /></div>}
    </DashboardDialog>
  )
}

function Stop({ installer, onClose }: { installer: Installer; onClose: () => void }) {
  const [problem, setProblem] = useState<Problem | null>(null)
  return (
    <DashboardDialog open title={rt('stopTitle')} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="destructive" size="sm" onClick={() => service.StopInstaller(installer.id).then(onClose, e => setProblem(problemOf(e)))}>{rt('stop')}</Button>
    </>}>{rt('stopText')}{problem && <div className="mt-4"><ProblemText problem={problem} /></div>}</DashboardDialog>
  )
}

function Address({ from, onClose, onDone }: { from: Updates; onClose: () => void; onDone: () => void }) {
  const draft = useDraft(onDone), [address, setAddress] = useState('')
  const go = () => { if (address.trim()) void draft.go(() => service.SetAddress(from.list, address)) }
  if (draft.draft) return <Review draft={draft.draft} onBack={draft.back} onDone={onDone} />
  return (
    <FormDialog title={rt('serverAddress')} ready={!!address.trim()} draft={draft} onClose={onClose} onGo={go}>
      <form onSubmit={e => { e.preventDefault(); go() }}>
        <Notice><p>{rt('addressText')}</p></Notice>
        <label className="mt-4 block text-xs font-medium text-foreground">{rt('addressNew')}<Input autoFocus autoComplete="off" spellCheck={false} placeholder={rt('addressHint')} className="mt-1.5" value={address} onChange={e => setAddress(e.target.value)} /></label>
      </form>
    </FormDialog>
  )
}
