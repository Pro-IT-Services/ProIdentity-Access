/**
 * The pictures of a screen: what has changed, in parts. The format stands in server/remote/screen/tiles,
 * whose Decode says what is right. They come from another computer, so every number is checked
 * before it is used, and nothing of them is looked at outside this page.
 */
const MAX_PART = 96 << 10
const SIZE = 64, MAX_RUN = 8 // of a tile, and so many in one JPEG picture

/** What one part does with the picture. Several parts are one change and are drawn together. */
export type Draw = (to: CanvasRenderingContext2D) => void

const damaged = () => new Error('damaged picture')

async function unpack(packed: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const reader = new Blob([packed]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader()
  const all = new Uint8Array(MAX_PART)
  for (let n = 0; ;) {
    const { done, value } = await reader.read()
    if (done) return all.subarray(0, n)
    if (n + value.length > MAX_PART) { void reader.cancel(); throw damaged() }
    all.set(value, n)
    n += value.length
  }
}

/** Width and height that a JPEG picture names, before anything makes room for it. Only the pieces
 *  that our encoder writes, once each and in its order: with others the browser could find another
 *  size than this. */
function sizeOfJPEG(b: Uint8Array): [number, number] {
  let at = 2, size: [number, number] = [0, 0]
  if (b[0] !== 0xff || b[1] !== 0xd8) throw damaged()
  for (const piece of [0xdb, 0xc0, 0xc4, 0xda]) { // tables, size, tables, the only scan
    if (b[at] !== 0xff || b[at + 1] !== piece || at + 10 > b.length) throw damaged()
    if (piece === 0xc0) {
      if (b[at + 4] !== 8 || b[at + 9] !== 3) throw damaged()
      size = [b[at + 7] << 8 | b[at + 8], b[at + 5] << 8 | b[at + 6]]
    }
    if (piece === 0xda && b[at + 4] !== 3) throw damaged()
    at += 2 + (b[at + 2] << 8 | b[at + 3])
  }
  return size
}

/** What one change may still take. It draws no point twice, so its size says how much memory it needs. */
export interface Room { parts: number; points: number }
export const roomFor = (width: number, height: number): Room => ({ parts: 1024, points: width * height })

/** Reads one part for a screen of width x height. */
export async function read(part: Uint8Array<ArrayBuffer>, width: number, height: number, room: Room): Promise<Draw> {
  if (--room.parts < 0) throw damaged()
  if (part.length < 4 || part.length > MAX_PART) throw damaged()
  const packed = new DataView(part.buffer, part.byteOffset).getUint32(0, true)
  if (packed > part.length - 4) throw damaged()
  let photos = part.subarray(4 + packed)
  const raw = await unpack(part.subarray(4, 4 + packed)).catch(() => { throw damaged() })
  if (raw.length < 4) throw damaged()
  const view = new DataView(raw.buffer, raw.byteOffset, raw.length)
  const end = 4 + view.getUint32(0, true)
  if (end > raw.length) throw damaged()

  const todo: (Draw | Promise<Draw>)[] = []
  let at = 4, exact = raw.subarray(end)
  const number = () => { at += 2; if (at > end) throw damaged(); return view.getInt16(at - 2, true) }
  while (at < end) {
    const kind = raw[at++]
    if (kind === 1) {
      const x0 = number(), y0 = number(), x1 = number(), y1 = number(), dy = number(), h = y1 - y0
      if (x0 < 0 || y0 < 0 || x1 > width || y1 > height || x0 >= x1 || h <= 0 || Math.abs(dy) >= h) throw damaged()
      const left = h - Math.abs(dy)
      todo.push(to => to.drawImage(to.canvas, x0, y0 + Math.max(-dy, 0), x1 - x0, left, x0, y0 + Math.max(dy, 0), x1 - x0, left))
      continue
    }
    if (kind !== 2 && kind !== 3) throw damaged()
    const x = number(), y = number(), w = number(), h = number()
    if (x < 0 || y < 0 || w <= 0 || h <= 0 || w > SIZE * MAX_RUN || h > SIZE || x + w > width || y + h > height) throw damaged()
    if ((room.points -= w * h) < 0) throw damaged()
    if (kind === 2) {
      const n = number()
      if (w > SIZE || n <= 0 || n > 256 || exact.length < n * 3 + w * h) throw damaged()
      const colours = new Uint32Array(n)
      for (let i = 0; i < n; i++) colours[i] = 0xff000000 | exact[i * 3 + 2] << 16 | exact[i * 3 + 1] << 8 | exact[i * 3]
      const tile = new ImageData(w, h), points = new Uint32Array(tile.data.buffer)
      for (let i = 0, from = n * 3; i < points.length; i++, from++) {
        if (exact[from] >= n) throw damaged()
        points[i] = colours[exact[from]]
      }
      exact = exact.subarray(n * 3 + w * h)
      todo.push(to => to.putImageData(tile, x, y))
      continue
    }
    const size = (number() & 0xffff) + (number() & 0xffff) * 65536
    if (size > photos.length) throw damaged()
    const photo = photos.subarray(0, size), [wide, high] = sizeOfJPEG(photo)
    photos = photos.subarray(size)
    if (wide !== w || high !== h) throw damaged()
    todo.push(createImageBitmap(new Blob([photo as Uint8Array<ArrayBuffer>], { type: 'image/jpeg' })).then(
      image => to => { to.drawImage(image, x, y, w, h); image.close() }, () => { throw damaged() }))
  }
  const all = await Promise.all(todo)
  return to => { for (const draw of all) draw(to) }
}
