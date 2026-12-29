import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowUp, Download, File, FileQuestion, Folder as FolderIcon, FolderOpen, FolderPlus, HardDrive, House, Link2, Loader2, Pencil, RefreshCw, Trash2, Upload } from 'lucide-react'
import { DashboardDialog } from '../components/dashboard/DashboardDialog'
import { Button } from '../components/ui/Button'
import { Input } from '../components/ui/Input'
import { toast } from '../components/ui/Toast'
import { t } from '../i18n'
import { cn } from '../lib/cn'
import { formatBytes } from '../lib/format'
import { isMac } from '../lib/platform'
import { problemOf, service, type At, type CopyLine, type Entry, type Folder, type Problem } from './api'
import { Copies, failed, FileName, last, onMac, useDrop } from './Copies'
import { clockDate, keepFocus, ProblemText, Tool } from './parts'
import { rt } from './texts'

const ROW = 26 // pixels
const ICONS = { file: File, folder: FolderIcon, link: Link2, other: FileQuestion }
type Sort = { by: 'name' | 'size' | 'time'; down: boolean }
type Row = Entry & { n: number } // its number in the folder
/** Finder's own keys for what the others do in Explorer. */
const FINDER: Record<string, string> = { Enter: 'F2', 'ctrl+arrowup': 'Backspace', 'ctrl+arrowdown': 'Enter', 'ctrl+o': 'Enter', 'ctrl+backspace': 'Delete', 'ctrl+r': 'F5', Backspace: '' }
const ctrl = (e: { ctrlKey: boolean; metaKey: boolean }) => isMac ? e.metaKey : e.ctrlKey
/** What a question is about, as it was when somebody asked for it: the folder may be loaded again meanwhile. */
type Dialog = { does: 'new' | 'rename' | 'remove' | 'for-good' /* there is no recycle bin */; list: number; folder: string; entries: Row[] } | null

type View = { session: React.RefObject<string>; may: { to: boolean; from: boolean }; copies: CopyLine[]; active: boolean; start: React.MutableRefObject<string> /* the folder of the session before */; mac?: boolean /* the device is one */; windows?: boolean }

/** The button that shows them, beside a terminal, a screen or a Remote Desktop. */
export const FilesButton = ({ on, copies, onClick }: { on: boolean; copies: CopyLine[]; onClick: () => void }) => (
  <button type="button" aria-pressed={on} onMouseDown={keepFocus} onClick={onClick} className={cn('flex items-center gap-1.5 h-7 px-2 mr-1 rounded-md font-medium transition-colors cursor-pointer', on ? 'bg-primary/15 text-primary' : 'hover:text-foreground hover:bg-secondary')}>
    <FolderOpen className="w-3.5 h-3.5" />{rt('files')}{!on && copies.some(c => c.state !== 'done') && <span className="w-1.5 h-1.5 rounded-full bg-primary" />}
  </button>
)

/** Beside what the device shows, as wide as somebody has made it. After the end the copies stay. */
export function FilesSide({ hidden, running, ...view }: View & { hidden: boolean; running: boolean }) {
  const [wide, setWide] = useState(420)
  return (
    <div className={cn('relative shrink-0 border-l border-border', hidden && 'hidden')} style={{ width: wide, maxWidth: '65%' }}>
      <div role="separator" aria-orientation="vertical" className="absolute inset-y-0 -left-1 z-10 w-2 cursor-col-resize touch-none"
        onPointerDown={e => e.currentTarget.setPointerCapture(e.pointerId)} onPointerMove={e => { if (e.buttons & 1) setWide(w => Math.max(300, w - e.movementX)) }} />
      {running ? <FilesView {...view} /> : <div className="h-full overflow-y-auto bg-card/40"><Copies runs={false} list={view.copies} /></div>}
    </div>
  )
}

/** The folders of a device as the person sees them who has logged in there: with SSH, or at the PC, or in the Remote Desktop. */
function FilesView({ session, may, copies, active, start, mac, windows }: View) {
  const [folder, setFolder] = useState<Folder | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  const [busy, setBusy] = useState(false)
  const [selected, setSelected] = useState<string[]>([]) // by name, so they stay when the folder is loaded again
  const [cursor, setCursor] = useState('')
  const anchor = useRef('')
  const [sort, setSort] = useState<Sort>({ by: 'name', down: false })
  const [dialog, setDialog] = useState<Dialog>(null)
  const [menu, setMenu] = useState<{ x: number; y: number } | null>(null)
  const [path, setPath] = useState<string | null>(null) // while somebody types one
  const [place, setPlace] = useState('')
  const list = useRef<HTMLDivElement>(null)
  const asked = useRef(0)

  const go = useCallback(async (at: At) => {
    const mine = ++asked.current
    setBusy(true)
    try {
      const f = await service.Folder(session.current!, at)
      if (mine !== asked.current) return
      setFolder(before => {
        if (before?.parts.join('/') !== f.parts.join('/')) { setSelected([]); setCursor(''); list.current?.scrollTo(0, 0) }
        return f
      })
      start.current = '/' + f.parts.join('/')
      setProblem(null)
    } catch (e) {
      const p = onMac(problemOf(e), mac)
      if (mine !== asked.current || p.code === 'closed') return // the session says why
      if (folderShown.current) failed(e, mac)
      else if (at.path) void go({ list: 0, entry: -1 })
      else setProblem(p)
    } finally {
      if (mine === asked.current) setBusy(false)
    }
  }, [])
  const folderShown = useRef(false)
  folderShown.current = !!folder
  useEffect(() => { void go({ list: 0, entry: -1, path: start.current }) }, [go])
  useEffect(() => { if (active) service.Place().then(setPlace, () => {}) }, [active]) // another tab may have changed it

  const here = (entry = -1, up = 0): At => ({ list: folder!.number, entry, up })
  const again = () => { if (folder) void go(here()) }
  const drives = windows && !folder?.parts.length // all of a PC, and nothing can come there or go
  const shown = (parts: string[]) => windows ? parts.length ? parts.join('\\') + (parts.length === 1 ? '\\' : '') : rt('thisComputer') : '/' + parts.join('/')
  // What has arrived there is shown at once.
  const arrived = copies.filter(c => c.to && c.state === 'done').length
  useEffect(() => { if (arrived) again() }, [arrived])

  const entries = useMemo(() => {
    const all = (folder?.entries ?? []).map((e, n) => ({ ...e, n }))
    if (sort.by !== 'name') all.sort((a, b) => a[sort.by as 'size' | 'time'] - b[sort.by as 'size' | 'time'] || a.n - b.n)
    if (sort.down) all.reverse()
    return sort.by === 'name' && !sort.down ? all : [...all.filter(e => e.kind === 'folder'), ...all.filter(e => e.kind !== 'folder')]
  }, [folder, sort])
  const chosen = entries.filter(e => selected.includes(e.name))
  const copyable = chosen.length > 0 && chosen.every(e => e.ok)

  // Only the rows in sight are drawn: a folder can have ten thousand.
  const [sight, setSight] = useState({ top: 0, height: 600 })
  useEffect(() => {
    const box = list.current!
    const look = () => setSight({ top: box.scrollTop, height: box.clientHeight })
    const size = new ResizeObserver(look)
    size.observe(box)
    box.addEventListener('scroll', look)
    return () => { size.disconnect(); box.removeEventListener('scroll', look) }
  }, [])
  const first = Math.max(0, Math.floor(sight.top / ROW) - 8), rows = entries.slice(first, first + Math.ceil(sight.height / ROW) + 16)

  const pick = (e: Entry, how: { ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }) => {
    setCursor(e.name)
    if (how.shiftKey && anchor.current) {
      const [a, b] = [entries.findIndex(x => x.name === anchor.current), entries.findIndex(x => x.name === e.name)].sort((a, b) => a - b)
      setSelected(entries.slice(Math.max(a, 0), b + 1).map(x => x.name))
      return
    }
    anchor.current = e.name
    setSelected(before => !ctrl(how) ? [e.name] : before.includes(e.name) ? before.filter(n => n !== e.name) : [...before, e.name])
  }
  const ask = (does: 'new' | 'rename' | 'remove') => setDialog({ does, list: folder!.number, folder: shown(folder!.parts), entries: chosen })
  const open = (e: Row) => { if (e.kind === 'folder' || e.kind === 'link') void go(here(e.n)) }

  const get = (clipboard: boolean) => { if (copyable) service.Get(session.current!, folder!.number, chosen.map(e => e.n), clipboard).catch(failed) }
  const put = (from: 'clipboard' | 'files' | 'folder') => {
    service.Put(session.current!, from, here()).then(how => { if (how === 'none' && from === 'clipboard') toast(rt('noFilesCopied'), 'info') }, failed)
  }
  const change = async (what: Promise<void | 'asks'>, then?: () => void) => {
    setBusy(true)
    await what.then(how => { if (how !== 'asks') { setDialog(null); then?.() } }, e => failed(e, mac))
    setBusy(false)
    again()
  }

  const onKey = (e: React.KeyboardEvent) => {
    if (!folder || e.altKey || (isMac ? e.ctrlKey : e.metaKey)) return
    const at = entries.findIndex(x => x.name === cursor), pressed = ctrl(e) ? `ctrl+${e.key.toLowerCase()}` : e.key, key = isMac ? FINDER[pressed] ?? pressed : pressed
    const to = { ArrowDown: at + 1, ArrowUp: Math.max(at - 1, 0), Home: 0, End: entries.length - 1, PageDown: at + 15, PageUp: at - 15 }[key]
    if (to !== undefined) {
      const n = Math.min(Math.max(to, 0), entries.length - 1)
      if (entries[n]) {
        pick(entries[n], { ctrlKey: false, metaKey: false, shiftKey: e.shiftKey })
        const box = list.current!
        if (n * ROW < box.scrollTop) box.scrollTop = n * ROW
        else if ((n + 1) * ROW > box.scrollTop + box.clientHeight) box.scrollTop = (n + 1) * ROW - box.clientHeight
      }
    } else if (key === 'Enter' && at >= 0) open(entries[at])
    else if (key === 'Backspace') void go(here(-1, 1))
    else if (key === 'F5') again()
    else if (key === 'F2' && may.to && chosen.length === 1) ask('rename')
    else if (key === 'Delete' && may.to && chosen.length) ask('remove')
    else if (key === 'ctrl+a') setSelected(entries.map(x => x.name))
    else if (key === 'ctrl+c' && may.from) get(true)
    else if (key === 'ctrl+v' && may.to) put('clipboard')
    else return
    e.preventDefault()
    e.stopPropagation()
  }

  // Dropped on a folder it goes into that one, everywhere else into the one that is shown.
  const dragging = useRef(false) // our own files, which mustn't come back
  const { over, events } = useDrop(session, may.to && folder && !drives && !dialog ? e => {
    if (dragging.current) return null
    const n = Number((document.elementFromPoint(e.clientX, e.clientY)?.closest('[data-folder]') as HTMLElement | null)?.dataset.folder ?? -1)
    return { where: here(n), label: n < 0 ? folder.parts.at(-1) ?? '/' : folder.entries[n].name }
  } : null)
  const drag = (e: React.DragEvent, x: Row) => {
    e.preventDefault() // the system goes on with it, see explorer.Drag
    if (!may.from) return
    const what = selected.includes(x.name) ? chosen : [x]
    if (!selected.includes(x.name)) pick(x, { ctrlKey: false, metaKey: false, shiftKey: false })
    if (!what.every(y => y.ok)) { toast(rt('cantCopy'), 'info'); return }
    dragging.current = true
    service.Drag(session.current!, folder!.number, what.map(y => y.n)).catch(failed).finally(() => { dragging.current = false })
  }

  useEffect(() => { if (active && folder && !dialog) list.current?.focus({ preventScroll: true }) }, [!!folder])

  const header = (by: Sort['by'], label: string, className: string) => (
    <button type="button" onClick={() => setSort(s => ({ by, down: s.by === by ? !s.down : by !== 'name' }))} aria-label={label}
      className={cn('flex items-center gap-1 h-6 text-[11px] font-medium cursor-pointer hover:text-foreground', className)}>{label}{sort.by === by && <ArrowUp className={cn('w-3 h-3', sort.down && 'rotate-180')} />}</button>
  )
  const size = chosen.reduce((n, e) => n + (e.kind === 'file' ? e.size : 0), 0)
  return (
    <div className="flex flex-col min-h-0 h-full bg-card/40 text-xs" {...events}>
      <div className="flex items-center gap-0.5 h-9 pl-1.5 pr-1 border-b border-border shrink-0">
        <Tool icon={House} label={rt('ownFolder')} onClick={() => void go({ list: 0, entry: -1 })} />
        <Tool icon={ArrowUp} label={rt('up')} disabled={!folder?.parts.length} onClick={() => void go(here(-1, 1))} />
        {path !== null ? (
          <form className="flex-1 min-w-0" onSubmit={e => { e.preventDefault(); const p = path.trim(); setPath(null); if (p && folder) void go({ ...here(), path: p }) }}>
            <Input autoFocus aria-label={rt('typePath')} className="h-7 px-2 text-xs font-mono" value={path} onChange={e => setPath(e.target.value)} onBlur={() => setPath(null)}
              onFocus={e => e.target.select()} onKeyDown={e => { if (e.key === 'Escape') { e.stopPropagation(); setPath(null) } }} />
          </form>
        ) : (
          <nav className="flex flex-1 items-center justify-start min-w-0 h-7 overflow-hidden" aria-label={rt('files')}>
            {windows ? <Part current={drives} onClick={() => void go(here(-1, folder?.parts.length))}>{rt('thisComputer')}</Part> : <Part onClick={() => void go(here(-1, folder?.parts.length))}>/</Part>}
            {folder?.parts.map((p, i) => {
              if (i < folder.parts.length - 2) return i === folder.parts.length - 3 && <span key={i} className="shrink-0 px-0.5 text-muted-foreground" title={shown(folder.parts)}>…</span>
              return <Part key={i} current={i === folder.parts.length - 1} onClick={() => void go(here(-1, folder.parts.length - 1 - i))}>{p}</Part>
            })}
            <button type="button" aria-label={rt('typePath')} title={rt('typePath')} onClick={() => folder && setPath(drives ? '' : shown(folder.parts))} className="flex-1 min-w-3 h-full cursor-text" />
          </nav>
        )}
        {busy && <Loader2 className="w-3.5 h-3.5 mx-1 animate-spin text-muted-foreground shrink-0" />}
        <Tool icon={RefreshCw} label={rt('refresh')} disabled={!folder} onClick={again} />
        {may.to && <Tool icon={FolderPlus} label={rt('newFolder')} disabled={!folder || drives} onClick={() => ask('new')} />}
        {may.to && <Tool icon={Pencil} label={rt('rename')} disabled={chosen.length !== 1 || drives} onClick={() => ask('rename')} />}
        {may.to && <Tool icon={Trash2} label={rt('delete')} disabled={!chosen.length || drives} onClick={() => ask('remove')} />}
      </div>

      <div className="flex items-center gap-2 px-3 border-b border-border text-muted-foreground shrink-0">
        {header('name', rt('name'), 'flex-1')}{header('size', rt('size'), 'w-16 justify-end')}{header('time', rt('changed'), 'w-32 justify-end')}
      </div>
      <div ref={list} role="listbox" aria-multiselectable="true" aria-label={rt('files')} tabIndex={0} onKeyDown={onKey}
        onMouseDown={e => { if (!(e.target as HTMLElement).closest('[role=option]')) setSelected([]) }}
        onContextMenu={e => { e.preventDefault(); if (folder) setMenu({ x: e.clientX, y: e.clientY }) }}
        className={cn('group relative flex-1 min-h-16 overflow-y-auto focus:outline-none', over && 'ring-2 ring-inset ring-primary')}>
        {problem ? <div className="p-3"><ProblemText problem={problem} /></div> : folder && !entries.length ? <p className="px-3 py-6 text-center text-muted-foreground">{rt('emptyFolder')}</p> : null}
        <div style={{ height: entries.length * ROW }}>
          <div style={{ transform: `translateY(${first * ROW}px)` }}>
            {rows.map(e => {
              const Icon = drives ? HardDrive : ICONS[e.kind], on = selected.includes(e.name), odd = !e.ok && !drives
              return (
                <div key={e.n} role="option" aria-selected={on} draggable={may.from} data-folder={e.kind === 'folder' ? e.n : undefined} title={odd && may.from ? `${e.name}\n${rt('cantCopy')}` : windows ? e.name : `${e.name}\n${e.mode}`}
                  onMouseDown={x => { if (x.button === 0 && !on || ctrl(x) || x.shiftKey || x.button === 2 && !on) pick(e, x) }}
                  onClick={x => { if (on && selected.length > 1 && !ctrl(x) && !x.shiftKey) pick(e, x) }}
                  onDoubleClick={() => open(e)} onDragStart={x => drag(x, e)} style={{ height: ROW }}
                  className={cn('flex items-center gap-2 px-3 cursor-default select-none', on ? 'bg-primary/15 text-foreground' : 'hover:bg-secondary/60', cursor === e.name && 'group-focus:ring-1 group-focus:ring-inset group-focus:ring-primary/50',
                    over && over.where.entry === e.n && 'bg-primary/25')}>
                  <Icon className={cn('w-3.5 h-3.5 shrink-0', e.kind === 'folder' ? 'text-primary' : 'text-muted-foreground')} />
                  <FileName name={e.name} className={cn('flex-1', odd && e.kind !== 'link' && 'text-warning')} />
                  <span className="w-16 shrink-0 text-right tabular-nums text-muted-foreground">{e.kind === 'file' ? formatBytes(e.size) : ''}</span>
                  <span className="w-32 shrink-0 text-right whitespace-nowrap tabular-nums text-muted-foreground">{e.time ? clockDate(e.time) : ''}</span>
                </div>
              )
            })}
          </div>
        </div>
      </div>
      {over && <p className="px-3 py-1 bg-primary text-primary-foreground font-medium shrink-0 truncate">{rt('dropHere', { folder: over.label })}</p>}

      <div className="px-3 py-2 border-t border-border shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          {may.from && <Button size="sm" disabled={!copyable} onClick={() => get(false)}><Download className="w-3.5 h-3.5" />{rt('download')}</Button>}
          {may.to && <Button size="sm" variant="outline" disabled={!folder || drives} onClick={() => put('files')}><Upload className="w-3.5 h-3.5" />{rt('upload')}</Button>}
          <span className="ml-auto truncate text-muted-foreground tabular-nums">{chosen.length > 0 && rt('selected', { n: chosen.length, size: formatBytes(size) })}</span>
        </div>
        {may.from && place && <p className="flex items-center gap-1 mt-1.5 min-w-0 text-[11px] text-muted-foreground"><span className="truncate" title={place}>{rt('arrivesIn')} <span className="text-foreground">{last(place)}</span></span>
          <button type="button" className="shrink-0 text-primary hover:underline cursor-pointer" onClick={() => service.ChoosePlace().then(setPlace, failed)}>{rt('change')}</button></p>}
        {folder?.full && <p className="mt-1 text-[11px] text-warning">{rt('fullFolder')}</p>}
        {!copies.length && may.to && may.from && <p className="mt-1 text-[11px] text-muted-foreground">{rt('dropHint')}</p>}
      </div>
      {copies.length > 0 && <div className="max-h-[45%] overflow-y-auto border-t border-border bg-card shrink-0"><Copies runs list={copies} mac={mac} /></div>}

      {menu && <Menu at={menu} onClose={() => setMenu(null)} items={[
        chosen.length === 1 && chosen[0].kind === 'folder' && [rt('open'), () => open(chosen[0])],
        may.from && copyable && [rt('download'), () => get(false)],
        may.from && copyable && [rt('copy'), () => get(true)],
        may.to && !drives && [rt('paste'), () => put('clipboard')],
        may.to && !drives && !chosen.length && [rt('uploadFolder'), () => put('folder')],
        may.to && !drives && !chosen.length && [rt('newFolder'), () => ask('new')],
        may.to && !drives && chosen.length === 1 && [rt('rename'), () => ask('rename')],
        may.to && !drives && chosen.length > 0 && [rt('delete'), () => ask('remove')],
      ].filter(Boolean) as [string, () => void][]} />}
      {dialog && (dialog.does === 'new' || dialog.does === 'rename') && <NameDialog entry={dialog.does === 'new' ? null : dialog.entries[0]} folder={dialog.folder} busy={busy} onClose={() => setDialog(null)}
        onDone={name => void change(dialog.does === 'new' ? service.NewFolder(session.current!, dialog.list, name) : service.Rename(session.current!, dialog.list, dialog.entries[0].n, name), () => { setSelected([name]); setCursor(name) })} />}
      {(dialog?.does === 'remove' || dialog?.does === 'for-good') && <Remove key={dialog.does} entries={dialog.entries} busy={busy} bin={windows && dialog.does === 'remove'} noBin={dialog.does === 'for-good'} onClose={() => setDialog(null)}
        onDone={() => void change(service.Delete(session.current!, dialog.list, dialog.entries.map(e => e.n), dialog.does === 'for-good').catch(e => {
          if (problemOf(e).code !== 'file-no-bin') throw e
          setDialog({ ...dialog, does: 'for-good' }) // only a second yes deletes them
          return 'asks' as const
        }), () => setSelected([]))} />}
    </div>
  )
}

const Part = ({ current, onClick, children }: { current?: boolean; onClick: () => void; children: React.ReactNode }) => (
  <button type="button" onClick={onClick} className={cn('px-1 h-6 rounded truncate whitespace-pre font-mono cursor-pointer hover:bg-secondary', current ? 'text-foreground font-medium' : 'text-muted-foreground max-w-32')}>{children}</button>
)

export function Menu({ at, items, onClose }: { at: { x: number; y: number }; items: [string, () => void][]; onClose: () => void }) {
  const place = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const away = (e: Event) => { if (!place.current?.contains(e.target as Node)) onClose() }
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    addEventListener('pointerdown', away, true)
    addEventListener('keydown', key, true)
    return () => { removeEventListener('pointerdown', away, true); removeEventListener('keydown', key, true) }
  }, [])
  return (
    <div ref={place} role="menu" className="fixed z-40 w-44 py-1 rounded-md border border-border bg-popover shadow-xl" style={{ left: Math.min(at.x, innerWidth - 184), top: Math.min(at.y, innerHeight - items.length * 28 - 16) }}>
      {items.map(([label, does]) => <button key={label} type="button" role="menuitem" onClick={() => { onClose(); does() }} className="block w-full px-3 py-1.5 text-left text-xs text-foreground hover:bg-secondary cursor-pointer">{label}</button>)}
    </div>
  )
}

function NameDialog({ entry, folder, busy, onClose, onDone }: { entry: Entry | null; folder: string; busy: boolean; onClose: () => void; onDone: (name: string) => void }) {
  const [name, setName] = useState(entry?.name ?? '')
  const ready = name.trim() !== '' && name !== entry?.name && !busy
  return (
    <DashboardDialog open title={entry ? rt('renameTitle', { name: entry.name }) : rt('newFolder')} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" onClick={onClose}>{t('common.cancel')}</Button>
      <Button size="sm" disabled={!ready} onClick={() => onDone(name)}>{entry ? rt('rename') : rt('newFolder')}</Button>
    </>}>
      <form onSubmit={e => { e.preventDefault(); if (ready) onDone(name) }}>
        {!entry && <p className="mb-3 break-words">{rt('newFolderIn', { folder })}</p>}
        <Input autoFocus autoComplete="off" spellCheck={false} aria-label={rt('name')} maxLength={250} value={name} onChange={e => setName(e.target.value)}
          onFocus={e => { const end = name.lastIndexOf('.'); e.target.setSelectionRange(0, end > 0 && entry?.kind === 'file' ? end : name.length) }} />
      </form>
    </DashboardDialog>
  )
}

/** Names all of them: these go, and nothing else. bin: into the recycle bin of a PC. noBin: there is none for them. */
function Remove({ entries, busy, bin, noBin, onClose, onDone }: { entries: Entry[]; busy: boolean; bin?: boolean; noBin?: boolean; onClose: () => void; onDone: () => void }) {
  return (
    <DashboardDialog open title={noBin ? rt('noBinTitle') : entries.length === 1 ? rt(bin ? 'binTitle' : 'deleteTitle', { name: entries[0].name }) : rt(bin ? 'binMany' : 'deleteMany', { n: entries.length })} onClose={onClose} footer={<>
      <Button variant="ghost" size="sm" autoFocus onClick={onClose}>{t('common.cancel')}</Button>
      <Button variant="destructive" size="sm" disabled={busy} onClick={onDone}>{rt(bin ? 'toBin' : 'delete')}</Button>
    </>}>
      {(entries.length > 1 || noBin) && <ul className="mb-3 max-h-40 overflow-y-auto text-foreground">{entries.map(e => <li key={e.name}><FileName name={e.name} /></li>)}</ul>}
      <p>{rt(bin ? 'binText' : noBin ? 'noBinText' : 'deleteText')} {entries.some(e => e.kind === 'folder') && rt('deleteFolders')}</p>
    </DashboardDialog>
  )
}
