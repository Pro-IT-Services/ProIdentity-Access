import { ClipboardGetText, ClipboardSetText } from '../../wailsjs/runtime/runtime'
import { isMac as MAC } from '../lib/platform'
import { problemOf, service, type Act, type Combo, type Where } from './api'

const MOVE_MS = 16 // at most 60 movements of the mouse a second
const QUIET_MS = 300
const COPY_MS = 3_000 // the device answers within two seconds
/** What this computer keeps for itself. Windows opens its own menu with the Windows key anyway, so
 *  for the one on the other side there is a button. */
const OURS = ['CapsLock', 'NumLock', 'ScrollLock', 'Dead', 'Process', 'Unidentified', MAC ? 'Alt' : 'Meta']

/** Signs in combinations, by Windows' numbers of their keys. */
const SIGNS: Record<number, string> = { 32: ' ', 107: '+', 109: '-', 187: '+', 188: ',', 189: '-', 190: '.' }

/** They come to where somebody works on the PC. */
export const NOWHERE: Where = { list: 0, entry: -1 }

/** The key by its name. With Ctrl it counts what is printed on it on both keyboards: Ctrl+1 is that also
 *  where the key writes "+", and Ctrl+C where it writes Cyrillic. */
function nameOf(e: KeyboardEvent): string {
  if (MAC && e.key === 'Meta') return 'Control'
  if (e.key.length !== 1) return e.key
  const [, digit] = /^Digit(\d)$/.exec(e.code) ?? [], [, letter] = /^Key([A-Z])$/.exec(e.code) ?? []
  return digit ?? (e.key > '\x7f' && letter ? letter.toLowerCase() : e.key)
}

/** Mouse and keyboard of the person, for one session with a screen. Everything goes in one row, so
 *  that it happens there in the same order. */
export class Hands {
  protected row: (Act | Promise<Act[]>)[] = []
  private sending = false
  protected held = new Map<string, string>() // by the place on the keyboard, because Shift changes the name
  protected copying = 0
  /** The number of our own clipboard when the other one had the same or something newer. As long as there is
   *  nothing new here, Ctrl+V takes what lies there: files too, and text with its fonts. */
  protected level: number | null = null
  private last = 0
  private asked = 0

  /** Combinations that this computer would keep go there, too: see combo. */
  combos = false

  /** files: may be copied from there. copies: hears that something with files hasn't gone. */
  constructor(protected session: string, protected failed: (e: unknown) => void, private files = false) {}

  end() { this.session = '' }

  /** Files have come into the other clipboard, in the place of our text. */
  filesCame() { this.level = null }

  /** Put has said 'press', which only a Remote Desktop does: Windows there knows of the files, and is told now to paste them. */
  offered(_where: Where) {}

  act(...acts: Act[]) {
    const now = performance.now()
    if (acts.some(a => a.do === 'show')) this.asked = 0 // a new picture comes anyway
    else {
      if (now - this.last > QUIET_MS) this.asked = now
      this.last = now
    }
    for (const a of acts) {
      const before = this.row.at(-1)
      if (a.do === 'move' && before && 'do' in before && before.do === 'move') this.row[this.row.length - 1] = a // only where it is now
      else this.row.push(a)
    }
    void this.send()
  }

  /** A new picture stands in the window. Gives how long it took since something was done, or 0 if nobody can say. */
  saw(): number {
    const now = performance.now(), took = this.asked ? now - this.asked : 0
    this.asked = 0
    this.last = now
    return took < 3_000 ? took : 0
  }

  private async send() {
    if (this.sending) return
    this.sending = true
    try {
      while (this.session && this.row.length) {
        const acts: Act[] = []
        while (this.row.length && acts.length < 200) {
          const next = await this.row.shift()!
          acts.push(...(Array.isArray(next) ? next : [next]))
        }
        const began = performance.now()
        await service.Act(this.session, acts).catch(e => { const { code } = problemOf(e); if (code === 'too-long' || code === 'not-pasted' || code === 'files-coming') this.failed(e) }) // anything else: it has ended, and next says why
        const rest = MOVE_MS - (performance.now() - began)
        if (rest > 0 && acts.every(a => a.do === 'move')) await new Promise(r => setTimeout(r, rest))
      }
    } finally {
      this.sending = false
    }
  }

  /** Presses keys together and lets them go again. */
  press(...keys: string[]) {
    this.act(...keys.map(key => ({ do: 'key', key, down: true }) as Act), ...keys.reverse().map(key => ({ do: 'key', key }) as Act))
  }

  /** With Cmd these belong to this Mac: hide, minimise and quit. With Ctrl they always go there. */
  protected stays(e: KeyboardEvent) { return MAC && !this.combos && e.metaKey && !e.ctrlKey && /^[hmq]$/i.test(e.key) }

  /** A key that comes past the browser, which may be slower to tell what is held beside it. */
  combo(k: Combo) {
    const place = CODES.get(k.place) ?? `${k.key}`, sign = String.fromCharCode(k.key), nameAt = (place: string) => place.replace(/^(Meta|Control|Shift|Alt)(Left|Right)$/, '$1')
    if (k.do === 'up') { this.up(place); return }
    for (const other of (k.held ?? []).map(p => CODES.get(p)!)) if (!this.held.has(other)) this.down(other, nameAt(other))
    this.down(place, SIGNS[k.key] ?? (/[0-9A-Z]/.test(sign) ? sign.toLowerCase() : nameAt(place)))
  }

  protected down(place: string, name: string) {
    this.held.set(place, name)
    this.act({ do: 'key', key: name, down: true })
  }

  /** Nothing is held any more, for example because another window has the keys now. */
  letGo() {
    this.held.clear()
    this.act({ do: 'let-go' })
  }

  keyDown(e: KeyboardEvent) {
    if (this.stays(e)) return
    const graph = e.getModifierState('AltGraph')
    if (e.key === 'AltGraph') this.up('ControlLeft') // Windows says that before it, but nobody has pressed it
    this.missed(e)
    if (e.isComposing || e.key === 'AltGraph' || graph && e.key === 'Control' || OURS.includes(e.key)) return
    const ctrl = MAC ? e.metaKey : e.ctrlKey, writes = [...e.key].length === 1
    if (writes && (graph || !ctrl && (MAC || !e.altKey))) return // the character comes as text: see type
    e.preventDefault()
    const name = nameOf(e), only = ctrl && !graph && !e.altKey && !e.shiftKey
    if (only && name.toLowerCase() === 'v') { if (!e.repeat) this.paste(); return }
    if (only && /^[cx]$/i.test(name) && !e.repeat && performance.now() > this.copying) { this.copy(name); return }
    if (MAC && e.metaKey && e.key !== 'Meta' && ![...this.held.values()].includes('Control')) { // Cmd was pressed before we had the keys
      this.down('MetaLeft', 'Control')
    }
    this.down(e.code || name, name)
  }

  /** Lets go what was let go where we haven't seen it. */
  protected missed(e: KeyboardEvent) {
    for (const [place, name] of this.held) {
      if (['Control', 'Shift', 'Alt'].includes(name) && !MAC && name !== e.key && !e.getModifierState(name)) this.up(place)
    }
  }

  keyUp(e: KeyboardEvent) {
    if (MAC && e.key === 'Meta') this.letGo() // the Mac doesn't say when the others were let go meanwhile
    else this.up(e.code || e.key)
  }

  protected up(place: string) {
    const key = this.held.get(place)
    if (key === undefined) return
    this.held.delete(place)
    this.act({ do: 'key', key })
  }

  /** The text here, if there is a new one. It is read only now: macOS may ask the person about it. */
  protected async fresh(): Promise<string> {
    const now = await service.ClipboardNumber().catch(() => null)
    if (now === this.level) return ''
    const text = await ClipboardGetText().catch(() => '')
    if (text) this.level = now
    return text
  }

  /** Characters as our keyboard has made them, whatever keyboard the other side has. */
  type(text: string) { if (text) this.act({ do: 'char', text }) }

  paste() {
    const files = service.Put(this.session, 'clipboard', NOWHERE).catch(e => { this.failed(e); return '' as const })
    this.row.push(files.then(async (how): Promise<Act[]> => {
      if (how === '') return [] // the PC pastes them itself as soon as they are there
      const text = how === 'none' ? await this.fresh() : ''
      if (!text) return [{ do: 'key', key: 'Control', down: true }, { do: 'key', key: 'v', down: true }, { do: 'key', key: 'v' }, ...([...this.held.values()].includes('Control') ? [] : [{ do: 'key', key: 'Control' } as Act])]
      return [{ do: 'paste', text }]
    }))
    this.act()
  }

  /** key: what is pressed there, '' takes the text that was copied there otherwise. */
  copy(key: string) {
    this.copying = performance.now() + COPY_MS
    this.act({ do: 'copy', key })
  }

  /** The answer. Without a text there may be files. Says whether there was anything. */
  async copied(text: string): Promise<boolean> {
    this.copying = 0
    if (text) await ClipboardSetText(text)
    this.level = await service.ClipboardNumber().catch(() => null)
    if (text || !this.files) return !!text
    return service.Take(this.session).then(() => true, e => {
      const { code } = problemOf(e)
      if (code !== 'file-nothing') this.failed(e)
      return code !== 'file-nothing'
    })
  }
}

/** The places on a keyboard (KeyboardEvent.code) as Windows numbers them, in rows. 256 more: "extended". */
const PLACES = new Map<string, number>([
  [1, 'Escape Digit1 Digit2 Digit3 Digit4 Digit5 Digit6 Digit7 Digit8 Digit9 Digit0 Minus Equal Backspace Tab KeyQ KeyW KeyE KeyR KeyT KeyY KeyU KeyI KeyO KeyP BracketLeft BracketRight Enter ControlLeft'],
  [30, 'KeyA KeyS KeyD KeyF KeyG KeyH KeyJ KeyK KeyL Semicolon Quote Backquote ShiftLeft Backslash KeyZ KeyX KeyC KeyV KeyB KeyN KeyM Comma Period Slash ShiftRight NumpadMultiply AltLeft Space'],
  [59, 'F1 F2 F3 F4 F5 F6 F7 F8 F9 F10'], [71, 'Numpad7 Numpad8 Numpad9 NumpadSubtract Numpad4 Numpad5 Numpad6 NumpadAdd Numpad1 Numpad2 Numpad3 Numpad0 NumpadDecimal'],
  [86, 'IntlBackslash F11 F12'], [100, 'F13 F14 F15 F16 F17 F18 F19 F20 F21 F22 F23'], [115, 'IntlRo'], [125, 'IntlYen'],
  [284, 'NumpadEnter ControlRight'], [309, 'NumpadDivide'], [311, 'PrintScreen AltRight'], [327, 'Home ArrowUp PageUp'], [331, 'ArrowLeft'], [333, 'ArrowRight'],
  [335, 'End ArrowDown PageDown Insert Delete'], [347, 'MetaLeft MetaRight ContextMenu'],
].flatMap(([from, row]) => (row as string).split(' ').map((code, i) => [code, (from as number) + i] as [string, number])))
const CODES = new Map([...PLACES].map(([code, place]) => [place, code]))
const MODIFIERS: Record<string, string> = { Control: 'ControlLeft', Shift: 'ShiftLeft', Alt: 'AltLeft', Meta: 'MetaLeft' }

/** The same for a Remote Desktop. Windows there has our keyboard (Login.Layout), so every key goes by its place
 *  and does there what it does here. */
export class DesktopHands extends Hands {
  private locks = -1 // nobody has told the other side yet

  private key(place: string, down: boolean): Act { return { do: 'key', code: PLACES.get(place), down } }

  press(...keys: string[]) {
    const places = keys.map(k => MODIFIERS[k] ?? (k.length === 1 ? `Key${k.toUpperCase()}` : k))
    this.act(...places.map(p => this.key(p, true)), ...places.reverse().map(p => this.key(p, false)))
  }

  /** Caps lock and num lock are as they are here. A Mac has no num lock: there the digits are always digits. */
  private lock(e: KeyboardEvent) {
    const now = ['ScrollLock', 'NumLock', 'CapsLock'].reduce((all, name, i) => all + (e.getModifierState(name) || MAC && name === 'NumLock' ? 1 << i : 0), 0)
    if (now !== this.locks) this.act({ do: 'locks', code: this.locks = now })
  }

  letGo() {
    super.letGo()
    this.locks = -1 // it may change while another window has the keys
  }

  keyDown(e: KeyboardEvent) {
    if (e.code === 'AltRight' && e.key === 'AltGraph') this.up('ControlLeft') // as in Hands. Windows there adds it by itself
    if (this.stays(e)) return
    this.missed(e)
    this.lock(e)
    const cmd = MAC && e.key === 'Meta', place = cmd ? 'ControlLeft' : e.code // Cmd is Ctrl there
    if (!PLACES.has(place) || !MAC && e.key === 'Meta') return
    e.preventDefault()
    if ((MAC ? e.metaKey : e.ctrlKey) && !cmd && !e.altKey && !e.shiftKey && !e.getModifierState('AltGraph')) {
      const name = nameOf(e).toLowerCase()
      if (name === 'v') { if (!e.repeat) this.paste(e.code); return }
      if ((name === 'c' || name === 'x') && !e.repeat && performance.now() > this.copying) { this.copy(name, e.code); return }
    }
    if (MAC && e.metaKey && !cmd && !['Shift', 'Control', 'Alt'].includes(e.key)) { // the Mac doesn't say when it is let go
      this.act(...this.withCtrl(place))
      return
    }
    this.down(place, e.key)
  }

  keyUp(e: KeyboardEvent) {
    this.lock(e)
    if (MAC && e.key === 'Meta') this.letGo()
    else this.up(e.code)
  }

  protected down(place: string, name: string) {
    if (!PLACES.has(place)) return
    this.held.set(place, name)
    this.act(this.key(place, true))
  }

  protected up(place: string) {
    if (this.held.delete(place)) this.act(this.key(place, false))
  }

  /** With Ctrl, as it is held or not. */
  private withCtrl(place: string): Act[] {
    const held = this.held.has('ControlLeft') || this.held.has('ControlRight')
    return [...(held ? [] : [this.key('ControlLeft', true)]), this.key(place, true), this.key(place, false), ...(held ? [] : [this.key('ControlLeft', false)])]
  }

  type() {}

  /** Windows hears of our files or our text, and as soon as it has taken them, Ctrl+V is pressed there. */
  paste(place = 'KeyV') {
    const files = service.Put(this.session, 'clipboard', NOWHERE).catch(e => { this.failed(e); return '' as const })
    this.row.push(files.then(async (how): Promise<Act[]> => {
      if (how === '') return [] // they wait for another copy, and the list says so
      if (how === 'press') this.filesCame()
      const text = how === 'none' ? await this.fresh() : ''
      return [...(text ? [{ do: 'paste', text } as Act] : []), ...this.withCtrl(place)]
    }))
    this.act()
  }

  offered({ drop, monitor = 0, x = 0, y = 0 }: Where) {
    this.filesCame()
    const at = { monitor, x, y, code: 1 }
    this.act(...(drop ? [{ do: 'move', ...at }, { do: 'button', ...at, down: true }, { do: 'button', ...at }] as Act[] : []), ...this.withCtrl('KeyV'))
  }

  copy(key: string, place = '') {
    super.copy(key)
    if (place) this.act(...this.withCtrl(place))
  }
}
