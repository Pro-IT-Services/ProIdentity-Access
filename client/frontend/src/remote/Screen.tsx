import { forwardRef, useEffect, useImperativeHandle, useRef } from 'react'
import { Terminal, type ITerminalOptions, type ITheme } from '@xterm/xterm'
import '@xterm/xterm/css/xterm.css'

const DARK: ITheme = {
  background: '#0f1115', foreground: '#dfe4ea', cursor: '#dfe4ea', cursorAccent: '#0f1115', selectionBackground: '#2f4a78',
  scrollbarSliderBackground: '#7b859340', scrollbarSliderHoverBackground: '#7b859370', scrollbarSliderActiveBackground: '#7b859399',
  black: '#2a2f38', red: '#f0716b', green: '#5fc48a', yellow: '#dcb05c', blue: '#6ea8fe', magenta: '#c594e6', cyan: '#5cc5cf', white: '#cbd2da',
  brightBlack: '#7b8593', brightRed: '#ff918b', brightGreen: '#82dba6', brightYellow: '#f0cb80', brightBlue: '#97c1ff', brightMagenta: '#d9b3f3', brightCyan: '#86dde5', brightWhite: '#ffffff',
}
const LIGHT: ITheme = {
  background: '#f9fafb', foreground: '#1b222c', cursor: '#1b222c', cursorAccent: '#f9fafb', selectionBackground: '#bcd3f7',
  scrollbarSliderBackground: '#5a637040', scrollbarSliderHoverBackground: '#5a637070', scrollbarSliderActiveBackground: '#5a637099',
  black: '#1b222c', red: '#b4231c', green: '#1a7340', yellow: '#855800', blue: '#1f5fc4', magenta: '#8537b0', cyan: '#0c6f7a', white: '#6b7480',
  brightBlack: '#5a6370', brightRed: '#cf3a32', brightGreen: '#23864d', brightYellow: '#976600', brightBlue: '#2f72dd', brightMagenta: '#9a4bc6', brightCyan: '#13808c', brightWhite: '#3d4652',
}
export const theme = (light: boolean) => light ? LIGHT : DARK

/** The font must be there before a terminal opens: it measures the letters once. */
export const fontIsThere = () => document.fonts.load("13px 'JetBrains Mono'")

export const look: ITerminalOptions = {
  fontFamily: "'JetBrains Mono', monospace", fontSize: 13, lineHeight: 1.2, scrollback: 5000, minimumContrastRatio: 4.5,
  linkHandler: { activate: () => {} }, // links come from the device: they lead nowhere
}

export interface ScreenHandle {
  /** Resolves when it is shown, so a flood can't pile up. */
  write(bytes: Uint8Array): Promise<void>
  size(cols: number, rows: number): void
  reset(): void
}

/** Somebody else's terminal, live or recorded. It keeps the size it has there and is made
 *  smaller to fit. Nothing can be typed, and nothing listens to what the terminal would send. */
export const Screen = forwardRef<ScreenHandle, { light: boolean }>(function Screen({ light }, ref) {
  const place = useRef<HTMLDivElement>(null)
  const inner = useRef<HTMLDivElement>(null)
  const term = useRef<Terminal | null>(null)

  const fit = () => {
    const screen = inner.current?.querySelector<HTMLElement>('.xterm-screen'), room = place.current
    if (!screen?.offsetWidth || !room) return
    const scale = Math.min(1, (room.clientWidth - 32) / screen.offsetWidth, (room.clientHeight - 24) / screen.offsetHeight)
    inner.current!.style.width = `${screen.offsetWidth}px`
    inner.current!.style.height = `${screen.offsetHeight}px`
    inner.current!.style.transform = `scale(${scale})`
  }

  useImperativeHandle(ref, () => ({
    write: bytes => new Promise(shown => term.current ? term.current.write(bytes, shown) : shown()),
    size: (cols, rows) => { term.current?.resize(cols, rows); requestAnimationFrame(fit) },
    reset: () => term.current?.reset(),
  }), [])

  useEffect(() => {
    const t = new Terminal({ ...look, theme: theme(light), disableStdin: true, cursorInactiveStyle: 'block' })
    term.current = t
    let gone = false
    void fontIsThere().finally(() => {
      if (gone || !inner.current) return
      t.open(inner.current)
      requestAnimationFrame(fit)
    })
    const size = new ResizeObserver(fit)
    size.observe(place.current!)
    return () => { gone = true; size.disconnect(); t.dispose(); term.current = null }
  }, [])
  useEffect(() => { if (term.current) term.current.options.theme = theme(light) }, [light])

  return (
    <div ref={place} className="absolute inset-0 overflow-hidden bg-background">
      <div className="absolute left-4 top-3"><div ref={inner} className="remote-screen origin-top-left ring-1 ring-border ring-offset-4 ring-offset-background" /></div>
    </div>
  )
})
