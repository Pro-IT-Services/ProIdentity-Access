import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react'
import { Lock, Pause, Scaling, Scan } from 'lucide-react'
import { fromBase64, type Picture as Part } from './api'
import { IconButton } from './parts'
import { rt } from './texts'
import { read, roomFor, type Draw } from './tiles'

/** fit: the whole screen, as large as there is room. Otherwise each of its points is one of ours. */
export type Zoom = 'fit' | 'exact'

export interface PictureHandle {
  /** Draws a part. True: the change is complete and stands in the window, or the window is hidden.
   *  Without wait it may not be there yet, for whoever plays a recording quickly. */
  take(part: Part, wait?: boolean): Promise<boolean>
  /** Shows nothing until the next whole picture. */
  clear(): void
  /** The point of the screen under the mouse, also if the mouse has left the picture while dragging. */
  at(e: { clientX: number; clientY: number }): { x: number; y: number }
  canvas: HTMLCanvasElement | null
}

/** width and scale: so large it is drawn, 1 is point by point. */
export interface Size { width: number; height: number; scale: number }

/** Without this the next picture would come although nobody has seen the last one. A window that
 *  shows nothing, because it lies in the tray for example, gets no frames at all. */
const painted = () => new Promise<void>(done => { requestAnimationFrame(() => done()); setTimeout(done, 1000) })

/** The screen of a device: somebody works on it, watches it or plays a recording of it. */
export const Picture = forwardRef<PictureHandle, { zoom: Zoom; onSize?: (size: Size | null) => void; className?: string; children?: React.ReactNode } & Omit<React.CanvasHTMLAttributes<HTMLCanvasElement>, 'children'>>(
  function Picture({ zoom, onSize, className, children, ...canvas }, ref) {
    const place = useRef<HTMLDivElement>(null)
    const paper = useRef<HTMLCanvasElement>(null)
    const [there, setThere] = useState(false)
    // drawing: of the change whose last part hasn't come yet. No size: only a whole one helps.
    const now = useRef({ width: 0, height: 0, monitor: 0, drawing: [] as Draw[], room: roomFor(0, 0) })
    const wanted = useRef(zoom)
    wanted.current = zoom

    const fit = () => {
      const room = place.current, c = paper.current, { width, height } = now.current
      if (!room?.clientWidth || !c || !width) return
      const ratio = devicePixelRatio, wide = room.clientWidth * ratio, high = room.clientHeight * ratio
      let scale = 1
      if (wanted.current === 'fit') {
        scale = Math.min(wide / width, high / height)
        if (scale > 1 && scale < 1.5) scale = 1 // a little larger would only be blurred
      }
      // On whole points of our screen, otherwise everything is a little blurred.
      const box = room.getBoundingClientRect(), whole = (free: number, from: number) => (Math.round(Math.max(0, free) / 2 + from * ratio) - from * ratio) / ratio
      Object.assign(c.style, { width: `${width * scale / ratio}px`, height: `${height * scale / ratio}px`, left: `${whole(wide - width * scale, box.left)}px`, top: `${whole(high - height * scale, box.top)}px` })
      onSize?.({ width, height, scale })
    }

    useImperativeHandle(ref, () => ({
      canvas: paper.current,
      async take(p, wait = true) {
        const n = now.current
        if (p.first) Object.assign(n, { width: p.width, height: p.height, monitor: p.monitor, drawing: [] })
        else if (n.width !== p.width || n.height !== p.height || n.monitor !== p.monitor) return p.last
        if (!n.drawing.length) n.room = roomFor(p.width, p.height) // a new change
        const draw = await read(fromBase64(p.data), p.width, p.height, n.room)
        const c = paper.current, to = c?.getContext('2d', { alpha: false, willReadFrequently: true })
        if (!c || !to || !n.width) return p.last
        if (p.first) n.drawing.push(() => { if (c.width !== p.width || c.height !== p.height) { c.width = p.width; c.height = p.height } })
        n.drawing.push(draw)
        if (!p.last) return false
        for (const draw of n.drawing) draw(to) // at once, so nobody sees half a change
        n.drawing = []
        setThere(true)
        fit()
        if (wait) await painted()
        return true
      },
      clear() {
        Object.assign(now.current, { width: 0, height: 0, drawing: [] })
        setThere(false)
        onSize?.(null)
      },
      at(e) {
        const r = paper.current!.getBoundingClientRect(), { width, height } = now.current
        const point = (from: number, size: number, count: number) => Math.min(Math.max(Math.floor(from / size * count), 0), count - 1)
        return { x: point(e.clientX - r.left, r.width, width), y: point(e.clientY - r.top, r.height, height) }
      },
    }), [])

    useEffect(() => {
      const size = new ResizeObserver(fit)
      size.observe(place.current!)
      addEventListener('resize', fit) // also when the window comes to a screen with other points
      return () => { size.disconnect(); removeEventListener('resize', fit) }
    }, [])
    useEffect(fit, [zoom])

    return (
      <div className={`absolute inset-0 bg-background ${className ?? ''}`}>
        <div ref={place} className={`absolute inset-0 ${zoom === 'fit' ? 'overflow-hidden' : 'overflow-auto'}`}>
          <canvas ref={paper} {...canvas} className={there ? 'absolute block' : 'hidden'} />
        </div>
        {children}
      </div>
    )
  })

/** Over the last picture, while nothing new comes. */
export function Still({ now }: { now: string }) {
  const Icon = now === 'locked' ? Lock : Pause
  return (
    <div className="absolute inset-0 flex items-center justify-center p-6 bg-background/80">
      <p role="status" className="flex items-center gap-2.5 px-4 py-3 rounded-lg border border-border bg-card text-sm text-foreground shadow-lg">
        <Icon className="w-4 h-4 shrink-0 text-muted-foreground" />{now === 'locked' ? rt('lockedThere') : rt('pausedThere')}
      </p>
    </div>
  )
}

export function ZoomButton({ zoom, onChange }: { zoom: Zoom; onChange: (zoom: Zoom) => void }) {
  return <IconButton icon={zoom === 'fit' ? Scan : Scaling} label={zoom === 'fit' ? rt('zoomExact') : rt('zoomFit')} onClick={() => onChange(zoom === 'fit' ? 'exact' : 'fit')} />
}
