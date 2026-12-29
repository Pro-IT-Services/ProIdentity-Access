import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, Check, Lock, ShieldAlert, ShieldCheck, X } from 'lucide-react'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { cn } from '../lib/cn'
import { formatBytes } from '../lib/format'
import { EventsOn } from '../../wailsjs/runtime/runtime'
import { problemOf, service, type CopyLine, type Found, type Problem, type Where } from './api'
import { rt, scanWhy, threatName, why } from './texts'

/** On a Mac it may not be this person who isn't allowed to, but everybody who comes from outside. */
export const onMac = (p: Problem, mac?: boolean): Problem => mac && p.code === 'file-denied' ? { ...p, code: 'file-denied-mac' } : p

/** Says why something with files hasn't gone. The person's own Cancel says it already. */
export const failed = (e: unknown, mac?: boolean) => {
  const { code, detail } = onMac(problemOf(e), mac)
  if (code !== 'file-cancelled') toast(detail && NAMED.includes(code.replace('file-', '')) ? `${why(code)} ${detail}` : why(code), 'warning')
}

/** The copies of one tab. Its session changes when somebody connects again; the list stays, and what has
 *  broken off can go on. */
export function useCopies() {
  const [list, setList] = useState<CopyLine[]>([])
  const sessions = useRef<string[]>([])
  useEffect(() => EventsOn('remote.copies', (now: { session: string; copies: CopyLine[] }) => {
    if (sessions.current.includes(now.session)) setList(now.copies)
  }), [])
  useEffect(() => () => { if (sessions.current.length) void service.Forget(sessions.current.at(-1)!) }, [])
  /** Notes the new session, and before that gives the last one. */
  const before = useCallback(() => sessions.current.at(-1) ?? '', [])
  const begins = useCallback((session: string) => { sessions.current = [...sessions.current.slice(-1), session] }, [])
  return { list, before, begins }
}

const NOWHERE = 'none'
interface Over { where: Where; label: string }

/** Dropping files from other programs on an element. Their paths go straight from the system to Go; the page
 *  only says where they belong. at: the place under the mouse, or null if nothing can be dropped there. offered: see Hands. */
export function useDrop(session: React.RefObject<string>, at: ((e: { clientX: number; clientY: number }) => Over | null) | null, offered?: (where: Where) => void) {
  const [over, setOver] = useState<Over | null>(null)
  const waits = useRef<Where | null>(null)
  const place = useRef(at)
  place.current = at
  useEffect(() => EventsOn('remote.dropped', () => {
    const where = waits.current
    waits.current = null
    if (where && session.current) service.Put(session.current, 'dropped', where).then(how => { if (how === 'press') offered?.(where) }, failed)
  }), [])
  const files = (e: React.DragEvent) => e.dataTransfer.types.includes('Files')
  const onDragOver = (e: React.DragEvent) => {
    if (!files(e)) return
    const now = place.current?.(e) ?? null
    e.preventDefault()
    e.stopPropagation()
    e.dataTransfer.dropEffect = now ? 'copy' : NOWHERE
    setOver(before => JSON.stringify(before) === JSON.stringify(now) ? before : now)
  }
  return {
    over,
    events: {
      onDragOver,
      onDragEnter: onDragOver, // at the edge of a line only this comes. Without it a button let go there drops nothing
      onDragLeave: (e: React.DragEvent) => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOver(null) },
      onDrop: (e: React.DragEvent) => {
        if (!files(e)) return
        e.preventDefault()
        e.stopPropagation()
        const now = place.current?.(e)
        setOver(null)
        if (!now) return
        waits.current = now.where
        // Not the generated function: it leaves out the point. On a Mac this does nothing, there Go knows it already.
        ;(window as any).runtime.ResolveFilePaths(e.clientX, e.clientY, [...e.dataTransfer.items].filter(i => i.kind === 'file').map(i => i.getAsFile()))
      },
    },
  }
}

/** The real ending stands apart, so a long name can't hide it. */
export function FileName({ name, className }: { name: string; className?: string }) {
  const at = name.lastIndexOf('.'), end = at > 0 && name.length - at < 12 ? name.slice(at) : ''
  return <span className={cn('flex min-w-0 whitespace-pre', className)} title={name}><span className="truncate" style={{ whiteSpace: 'pre' }}>{name.slice(0, name.length - end.length)}</span><span className="shrink-0">{end}</span></span>
}

/** What is copied, and what was. runs: there is a session in which something can go on. */
export function Copies({ list, runs, mac }: { list: CopyLine[]; runs: boolean; mac?: boolean /* the device is one */ }) {
  const newest = [...list].reverse(), asks = (c: CopyLine) => c.state === 'asks' || c.check === 'password' // a question first, or nobody would see it
  return <ul className="divide-y divide-border" aria-label={rt('copies')}>{[...newest.filter(asks), ...newest.filter(c => !asks(c))].map(c => <Line key={c.id} c={c} runs={runs} mac={mac} />)}</ul>
}

function Line({ c, runs, mac }: { c: CopyLine; runs: boolean; mac?: boolean }) {
  const act = (what: Parameters<typeof service.CopyDo>[1]) => void service.CopyDo(c.id, what).catch(failed)
  const names = c.names ?? [], over = c.state === 'done' || c.state === 'stopped', Icon = c.to ? ArrowUp : ArrowDown
  // The files go to the device and to the scanner at once. What takes longer is shown: mostly the scanner, at the end.
  const checks = !over && !!c.check && c.state !== 'asks' && (c.state === 'waits' || c.bytes >= c.total), done = checks ? c.checked ?? 0 : c.bytes
  const part = c.total ? done / c.total : c.of ? c.files / c.of : 0
  const label = names.join(', ') + (c.more ? ` + ${c.more}` : '')
  return (
    <li className="px-3 py-2 text-xs">
      <div className="flex items-center gap-2 min-w-0">
        <Icon className={cn('w-3.5 h-3.5 shrink-0', over ? 'text-muted-foreground' : 'text-primary')} aria-label={rt(c.to ? 'toDevice' : 'fromDevice')} />
        <span className="flex min-w-0 font-medium" title={label}><FileName name={names[0] ?? ''} /></span>
        {names.length + c.more > 1 && <span className="shrink-0 text-muted-foreground" title={label}>{rt('moreFiles', { n: names.length + c.more - 1 })}</span>}
        <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">{c.state === 'runs' && !checks ? `${Math.floor(part * 100)} %` : c.state === 'done' ? formatBytes(c.how === 'some' ? c.bytes : c.total) : ''}</span>
        <button type="button" onClick={() => act(over ? 'remove' : c.state === 'asks' ? 'no' : 'cancel')} aria-label={over ? rt('removeLine') : rt('cancelCopy')} title={over ? rt('removeLine') : rt('cancelCopy')}
          className="shrink-0 p-1 -mr-1 rounded text-muted-foreground hover:text-foreground hover:bg-secondary cursor-pointer"><X className="w-3 h-3" /></button>
      </div>
      <div className="mt-0.5 text-muted-foreground" style={{ paddingLeft: '1.375rem' }}>
        {c.check === 'password' ? <Password key={`${c.locked} ${c.tries}`} c={c} /> : checks ? c.check === 'waits' ? <p role="status">{rt('waitsForScanner')}</p> : <>
          <div role="progressbar" aria-label={rt('checkingAll')} aria-valuenow={part < 1 ? Math.floor(part * 100) : undefined} className="h-1 my-1.5 rounded-full bg-secondary overflow-hidden">
            <div className={cn('h-full rounded-full bg-primary', part < 1 ? 'transition-[width] duration-200' : 'animate-pulse')} style={{ width: `${part * 100}%` }} /></div>
          <p className="tabular-nums">{part > 0 && part < 1 ? rt('checking', { n: Math.floor(part * 100) }) : rt('checkingAll')}</p>
        </> : c.state === 'waits' && <p>{rt(c.how === 'ready' ? 'copyReady' : 'copyWaits')}</p>}
        {c.state === 'runs' && !checks && c.check !== 'password' && <>
          <div role="progressbar" aria-valuenow={Math.floor(part * 100)} aria-label={label} className="h-1 my-1.5 rounded-full bg-secondary overflow-hidden"><div className="h-full rounded-full bg-primary transition-[width] duration-200" style={{ width: `${part * 100}%` }} /></div>
          <p className="flex gap-2 min-w-0 tabular-nums"><span className="shrink-0">{formatBytes(c.bytes)} / {formatBytes(c.total)}</span>{c.of > 1 && <span className="shrink-0">· {rt('copyCount', { n: Math.min(c.files + 1, c.of), of: c.of })}</span>}</p>
        </>}
        {c.state === 'asks' && (
          <div role="alert" className="mt-1 text-foreground">
            {c.same?.length ? <>
              <p>{rt(c.same.length > 1 ? 'copyReplaceMany' : 'copyReplace')}</p>
              <ul className="my-1 max-h-24 overflow-y-auto font-medium">{c.same.map(n => <li key={n}><FileName name={n} /></li>)}</ul>
            </> : <p className="mb-1.5">{rt(c.waits ? 'copyFull' : 'copyLarge', { size: formatBytes(c.total), waits: formatBytes(c.waits) })}</p>}
            <div className="flex gap-1.5"><Button size="sm" onClick={() => act('yes')}>{c.same?.length ? rt('replace') : rt('yesCopy')}</Button>
              <Button size="sm" variant="ghost" onClick={() => act('no')}>{rt('cancelCopy')}</Button></div>
          </div>
        )}
        {c.state === 'done' && <>
          <p className="flex items-center gap-1.5 min-w-0"><Check className="w-3 h-3 shrink-0 text-success" />
            <span className={cn(c.how !== 'held' && c.how !== 'some' && 'truncate')} title={c.folder}>{c.folder ? rt('copyIn', { folder: last(c.folder) }) : c.how === 'dragged' ? rt('copyDragged') : !c.to ? rt(c.how === 'held' ? 'copyHeld' : 'copyInClipboard') : c.how === 'some' ? rt('copySome', { n: c.files, of: c.of }) : rt(c.how === 'ready' ? 'copyReady' : 'copyPasted')}</span>
            {!c.to && c.folder && <button type="button" onClick={() => act('show')} className="shrink-0 text-primary hover:underline cursor-pointer">{rt('showFolder')}</button>}</p>
          {c.how === 'held' && <Button size="sm" variant="outline" className="my-1.5" onClick={() => act('clipboard')}>{rt('intoClipboard')}</Button>}
          {!c.scan ? <p>{rt('notScanned')}</p> : c.scan === 'clean' ? <p className="flex items-center gap-1.5"><ShieldCheck className="w-3 h-3 shrink-0 text-success" />{rt('scanClean')}</p> : <FoundList c={c} />}
        </>}
        {c.state === 'stopped' && (c.why === 'threat' || c.why === 'unchecked') && <><FoundList c={c} />{(c.why === 'unchecked' || names.length + c.more + c.of > 2) && <p className="mt-1">{rt('wholeCopy')}</p>}</>}
        {c.state === 'stopped' && c.why !== 'threat' && c.why !== 'unchecked' && <>
          <p className="text-warning">{why(onMac({ code: `file-${c.why}`, detail: '' }, mac).code)}</p>
          {c.detail && NAMED.includes(c.why) && <p className="font-medium break-words line-clamp-2" title={c.detail}>{c.detail}</p>}
          {c.again && runs && <Button size="sm" variant="outline" className="mt-1.5" onClick={() => act('again')}>{rt('goOnCopy')}</Button>}
        </>}
        {over && c.makers?.map(m => <p key={m.name} className="break-words">{m.by ? rt('madeBy', { name: m.name, by: m.by }) : rt('madeByNobody', { name: m.name })}</p>)}
        {c.left > 0 && <p>{rt('copyLeft', { n: c.left })}</p>}
      </div>
    </li>
  )
}

/** What a scanner has said about the files that aren't clean. Without its word nobody has looked at them. */
function FoundList({ c }: { c: CopyLine }) {
  const list: Found[] = c.found?.length ? c.found : [{ name: c.detail, result: c.why === 'threat' ? 'threat' : 'unchecked', word: c.why === 'threat' ? '?' : 'no-scanner' }]
  return (
    <ul className="space-y-1">
      {list.map(f => (
        <li key={f.name} className="flex gap-1.5 min-w-0">
          <ShieldAlert className={cn('w-3 h-3 mt-0.5 shrink-0', f.result === 'threat' ? 'text-destructive' : 'text-warning')} />
          <div className="min-w-0"><p className={cn('break-words', f.result === 'threat' ? 'text-destructive' : 'text-warning')}>{f.result === 'threat' ? rt(c.to ? 'scanThreatThere' : 'scanThreatHere', { threat: threatName(f.word) }) : rt('scanUnchecked', { why: scanWhy(f.word) })}</p>
            {(c.of > 1 || (c.names?.length ?? 0) > 1) && <p className="font-medium break-words line-clamp-2" title={f.name}>{f.name}</p>}</div>
        </li>
      ))}
      {!!c.others && <li>{rt('scanOthers', { n: c.others })}</li>}
    </ul>
  )
}

/** The question for the password of an archive. It stays in this field until it is used, and is kept nowhere. */
function Password({ c }: { c: CopyLine }) {
  const [password, setPassword] = useState('')
  const answer = (p: string) => { setPassword(''); void service.CopyPassword(c.id, p).catch(failed) }
  const left = c.tries ?? 3
  return (
    <form role="alert" className="mt-1 text-foreground" onSubmit={e => { e.preventDefault(); if (password) answer(password) }} onKeyDown={e => e.stopPropagation()}>
      <p>{rt('scanPassword')}</p>
      <p className="flex items-center gap-1.5 mt-1 font-medium min-w-0"><Lock className="w-3 h-3 shrink-0" /><FileName name={c.locked ?? ''} /></p>
      {left < 3 && <p className="mt-1 text-warning">{rt('scanPasswordWrong')} {left === 1 ? rt('scanTry') : rt('scanTries', { n: left })}</p>}
      <Input autoFocus type="password" autoComplete="off" aria-label={rt('withPassword')} className="mt-1.5 h-8 text-xs" value={password} onChange={e => setPassword(e.target.value)} />
      <div className="flex gap-1.5 mt-1.5"><Button size="sm" type="submit" disabled={!password}>{rt('scanCheck')}</Button>
        <Button size="sm" type="button" variant="ghost" onClick={() => answer('')}>{rt('scanNoPassword')}</Button></div>
    </form>
  )
}

/** With these the detail is the name that it is about. */
const NAMED = ['exists', 'name', 'changed', 'not-found', 'denied', 'in-use', 'refused']

/** The last part of a path, of this computer or of a server. */
export const last = (path: string) => path.split(/[\\/]/).filter(Boolean).at(-1) ?? path
