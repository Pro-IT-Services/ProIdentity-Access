import { useCallback, useEffect, useRef, useState } from 'react'
import { CircleDot, ClipboardPaste, Copy, KeyRound, Loader2, Lock, Power } from 'lucide-react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { StatusDot } from '../components/ui/StatusDot'
import { toast } from '../components/ui/Toast'
import { cn } from '../lib/cn'
import { isMac } from '../lib/platform'
import { ClipboardGetText, ClipboardSetText } from '../../wailsjs/runtime/runtime'
import { fromBase64, problemOf, service, toBase64, type Approve, type Other } from './api'
import { Copies, useCopies } from './Copies'
import { FilesButton, FilesSide, Menu } from './Files'
import { Again, Approving, Ended, nobody, Tool, watchedNow, WatchedBefore, WatchedBy, wantsPhone, type Watch } from './parts'
import { fontIsThere, look, theme } from './Screen'
import { LookAgain } from './Target'
import { rt, why } from './texts'

/** A terminal that somebody has asked for. Lives as long as its tab. */
export interface TerminalOf { device: string; name: string; user: string; keyFile: string; through?: string /* the device that reaches it, if it has no program of ours */; mac?: boolean; why?: string /* for others who have to agree */; files?: boolean /* also those for which somebody has to agree */ }

/** Names with which somebody has got in since the app has started. Nothing of a login is ever stored. */
export const usedUsers = new Set<string>()

type Phase =
  | { at: 'connecting' | 'logging-in' | 'password' | 'ready' }
  | { at: 'approve'; approve: Approve }
  | { at: 'passphrase'; wrong: boolean }
  | { at: 'end'; why: string; code: number; detail: string; other?: Other }

/** Copies what is selected, and says whether there was anything. */
function copy(term: Terminal): boolean {
  if (!term.hasSelection()) return false
  void ClipboardSetText(term.getSelection())
  term.clearSelection()
  return true
}

async function paste(term: Terminal) {
  const text = await ClipboardGetText()
  if (text) term.paste(text)
  term.focus()
}

/** active: visible, and nothing lies above it, so the keys belong here. */
export function TerminalTab({ tab, visible, active, light, onLook, onLogin, onChange }: {
  tab: TerminalOf; visible: boolean; active: boolean; light: boolean; onLook?: () => void; onLogin: () => void; onChange: (now: { running: boolean; watched: boolean }) => void
}) {
  const [phase, setPhase] = useState<Phase>({ at: 'connecting' })
  const [watch, setWatch] = useState<Watch>(nobody)
  const [may, setMay] = useState({ to: false, from: false }) // copy files: what the person has approved
  const [files, setFiles] = useState<boolean | null>(null) // are shown beside the terminal. null: not yet
  const lastFolder = useRef('')
  const { list: copies, before, begins } = useCopies()
  const place = useRef<HTMLDivElement>(null)
  const term = useRef<Terminal | null>(null)
  const fit = useRef<FitAddon | null>(null)
  const session = useRef('') // '' while there is none
  const run = useRef(0) // grows with every try: what an earlier one still hears doesn't count

  // Wails doesn't keep the order of calls, so the next one waits for the answer to the last.
  const keys = useRef<Uint8Array[]>([])
  const resized = useRef(false)
  const sending = useRef(false)
  const send = useCallback(async () => {
    if (sending.current) return
    sending.current = true
    try {
      while (session.current && (keys.current.length || resized.current)) {
        if (resized.current) {
          resized.current = false
          await service.Resize(session.current, term.current!.cols, term.current!.rows)
          continue
        }
        const all = new Uint8Array(keys.current.reduce((n, k) => n + k.length, 0))
        keys.current.reduce((at, k) => { all.set(k, at); return at + k.length }, 0)
        keys.current = []
        await service.Input(session.current, toBase64(all))
      }
    } catch (e) {
      if (problemOf(e).code === 'too-long') toast(why('too-long'), 'warning')
      // Anything else: the session has ended, and next says why.
    } finally {
      sending.current = false
    }
  }, [])

  const connect = useCallback(async (passphrase = '') => {
    const mine = ++run.current
    const t = term.current!
    if (session.current) void service.Close(session.current) // it was waiting to be approved
    session.current = ''
    setPhase({ at: 'connecting' })
    setWatch(nobody)
    let id: string
    try {
      id = await service.Connect(tab.device, { user: tab.user, key_file: tab.keyFile, passphrase, phone: wantsPhone(), cols: t.cols, rows: t.rows, before: before(), why: tab.why ?? '', files: !!tab.files })
    } catch (e) {
      const p = problemOf(e)
      if (mine !== run.current) return
      setPhase(p.code === 'passphrase' ? { at: 'passphrase', wrong: passphrase !== '' } : { at: 'end', why: p.code, code: 0, detail: p.detail })
      return
    }
    if (mine !== run.current) {
      void service.Close(id)
      return
    }
    session.current = id
    begins(id)
    keys.current = []
    for (;;) {
      const step = await service.Next(id)
      if (mine !== run.current) return
      switch (step.do) {
        case 'approve':
          if (step.approve) {
            setPhase({ at: 'approve', approve: step.approve })
            setMay({ to: !!step.approve.copy_to, from: !!step.approve.copy_from })
          }
          break
        case 'approved':
          setPhase({ at: 'connecting' })
          break
        case 'password':
          setPhase({ at: 'password' })
          break
        case 'ready':
          t.reset()
          usedUsers.add(tab.user)
          setPhase({ at: 'ready' })
          resized.current = true // the window may have changed meanwhile
          void send()
          break
        case 'output':
          // The next output is fetched when this one is shown, so a flood can't pile up here.
          await new Promise<void>(shown => t.write(fromBase64(step.output ?? ''), shown))
          break
        case 'watched': { // before anything is shown to them
          const time = Date.now()
          setWatch(w => watchedNow(w, step.watchers ?? [], time))
          break
        }
        case 'end': {
          const time = Date.now()
          session.current = ''
          setWatch(w => watchedNow(w, [], time))
          setPhase({ at: 'end', why: step.why ?? 'error', code: step.code ?? 0, detail: step.detail ?? '', other: step.other })
          return
        }
      }
    }
  }, [tab, send])

  useEffect(() => {
    const t = new Terminal({ ...look, cursorBlink: true, theme: theme(light) })
    const f = new FitAddon()
    t.loadAddon(f)
    term.current = t
    fit.current = f
    const encoder = new TextEncoder()
    t.onData(s => { if (session.current) { keys.current.push(encoder.encode(s)); void send() } })
    t.onBinary(s => { if (session.current) { keys.current.push(Uint8Array.from(s, c => c.charCodeAt(0))); void send() } })
    t.onResize(() => { resized.current = true; void send() })
    t.attachCustomKeyEventHandler(e => {
      if (e.altKey || (isMac ? !e.metaKey || e.ctrlKey : !e.ctrlKey || e.metaKey)) return true
      const key = e.key.toLowerCase()
      // Ctrl+C copies if something is selected, otherwise it goes to the device. Ctrl+V and
      // Ctrl+Shift+V paste: the browser does that by itself if the terminal leaves the key.
      // On a Mac Cmd copies and pastes, and Ctrl always goes to the device.
      if (key === 'v') return false
      if (key === 'c' && (isMac || e.shiftKey || t.hasSelection())) {
        if (e.type === 'keydown') copy(t)
        e.preventDefault()
        return false
      }
      return true
    })

    let gone = false
    void fontIsThere().finally(() => {
      if (gone || !place.current) return
      t.open(place.current)
      f.fit()
      void connect()
    })
    const size = new ResizeObserver(() => { if (place.current?.offsetParent && t.element) f.fit() })
    size.observe(place.current!)
    return () => {
      gone = true
      run.current++
      size.disconnect()
      if (session.current) void service.Close(session.current)
      session.current = '' // useCopies forgets it
      t.dispose()
    }
  }, [connect])

  useEffect(() => { if (term.current) term.current.options.theme = theme(light) }, [light])
  useEffect(() => { onChange({ running: phase.at === 'ready', watched: watch.now.length > 0 }) }, [phase.at === 'ready', watch.now.length > 0])
  useEffect(() => { if (active && phase.at === 'ready') term.current?.focus() }, [active, phase.at])

  const logIn = async (password: string) => {
    setPhase({ at: 'logging-in' })
    // If it fails, the session has ended, and next says why.
    await service.Password(session.current, password).catch(() => {})
  }

  const running = phase.at === 'ready'
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null)
  return (
    <div className={cn('flex-1 min-h-0 flex-col', visible ? 'flex' : 'hidden')}>
      <div className="flex items-center gap-2 h-9 px-4 border-b border-border text-xs text-muted-foreground shrink-0">
        <StatusDot status={running ? 'connected' : phase.at === 'end' ? 'disconnected' : 'connecting'} />
        <span className="font-mono truncate selectable">{tab.user}@{tab.name}</span>
        {tab.through && <span className="truncate">{rt('through', { name: tab.through })}</span>}
        <span className="shrink-0">{running ? rt('running') : phase.at === 'end' ? rt('ended') : ''}</span>
        {running && (
          <span className="flex items-center gap-1 shrink-0" title={rt('recordedHint')}><CircleDot className="w-3 h-3 text-destructive" />{rt('recorded')}</span>
        )}
        {watch.now.length > 0 && <WatchedBy names={watch.now} />}
        {watch.before.length > 0 && <WatchedBefore list={watch.before} />}
        <div className="ml-auto flex items-center gap-0.5 shrink-0">
          {running && (may.to || may.from) && (
            <FilesButton on={!!files} copies={copies} onClick={() => setFiles(f => !f)} />
          )}
          <Tool icon={Copy} label={rt('copy')} onClick={() => { if (term.current) { copy(term.current); term.current.focus() } }} />
          <Tool icon={ClipboardPaste} label={rt('paste')} disabled={!running} onClick={() => { if (term.current) void paste(term.current) }} />
          <Tool icon={Power} label={rt('disconnect')} disabled={!running} onClick={() => { if (session.current) void service.Close(session.current) }} />
        </div>
      </div>

      <div className="flex flex-1 min-h-0">
      <div className="relative flex-1 min-w-0">
        <div
          ref={place}
          className="remote-terminal absolute inset-0 bg-background"
          onContextMenu={e => {
            e.preventDefault()
            if (isMac) setMenu({ x: e.clientX, y: e.clientY }) // there nobody expects that the button pastes
            else if (term.current && !copy(term.current) && running) void paste(term.current)
          }}
        />
        {menu && term.current && <Menu at={menu} onClose={() => setMenu(null)} items={[
          ...(term.current.hasSelection() ? [[rt('copy'), () => { copy(term.current!); term.current!.focus() }] as [string, () => void]] : []),
          ...(running ? [[rt('paste'), () => void paste(term.current!)] as [string, () => void]] : []),
        ]} />}
        {phase.at !== 'ready' && phase.at !== 'end' && (
          <div className="absolute inset-0 flex items-center justify-center p-6 bg-background">
            {phase.at === 'approve' ? <Approving approve={phase.approve} onCancel={() => void service.Close(session.current)} onAgain={() => void connect()} /> : phase.at === 'password' ? (
              <Secret key="password" icon={Lock} title={rt('passwordFor', { user: tab.user, name: tab.name })} text={tab.through ? rt('passwordThrough', { name: tab.name, through: tab.through }) : rt('passwordText')} onDone={logIn} />
            ) : phase.at === 'passphrase' ? (
              <Secret key="passphrase" icon={KeyRound} title={rt('passphraseOf', { file: tab.keyFile })} text={rt('passphraseText')}
                problem={phase.wrong ? why('passphrase') : ''} onDone={p => void connect(p)} />
            ) : (
              <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="w-4 h-4 animate-spin" />
                {phase.at === 'logging-in' ? rt('loggingIn') : rt('connecting', { name: tab.name })}
              </p>
            )}
          </div>
        )}
      </div>
      {files !== null && (running || copies.length > 0) && <FilesSide hidden={!files} running={running} session={session} may={may} copies={copies} active={active} start={lastFolder} mac={tab.mac} />}
      </div>

      {phase.at === 'end' && (
        <Ended {...phase} why={phase.why === 'exit' && tab.through ? 'hung-up' : phase.why === 'no-ssh' && tab.mac ? 'no-ssh-mac' : phase.why} device={tab.name} user={tab.user}>
          {phase.why === 'identity' && onLook ? <LookAgain onClick={onLook} /> : phase.why === 'login' ? <Button size="sm" autoFocus onClick={onLogin}>{rt('loginAgain')}</Button> : <Again other={phase.other} onClick={() => void connect()} />}
        </Ended>
      )}
    </div>
  )
}

/** Asks for a password. It stays in this field until it is used, and is kept nowhere. */
function Secret({ icon: Icon, title, text, problem, onDone }: {
  icon: React.ElementType; title: string; text: string; problem?: string; onDone: (secret: string) => void
}) {
  const [secret, setSecret] = useState('')
  return (
    <form
      className="w-full max-w-sm rounded-lg border border-border bg-card p-5 animate-fade-in"
      onSubmit={e => { e.preventDefault(); if (secret) { setSecret(''); onDone(secret) } }}
    >
      <label className="block">
        <span className="flex items-start gap-2 text-sm font-semibold leading-snug break-words min-w-0"><Icon className="w-4 h-4 mt-0.5 shrink-0 text-primary" />{title}</span>
        <span className="block mt-1.5 text-xs text-muted-foreground">{text}</span>
        <Input type="password" autoFocus autoComplete="off" className="mt-3" value={secret} onChange={e => setSecret(e.target.value)} />
      </label>
      {problem && <p role="alert" className="mt-2 text-xs text-destructive">{problem}</p>}
      <div className="mt-4 flex justify-end"><Button type="submit" size="sm" disabled={!secret}>{rt('logIn')}</Button></div>
    </form>
  )
}
