// Looks into the built page: its content policy is there, and nothing in it is loaded
// from outside. The build scripts run it after every build: node tests/dist.mjs dist
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'

export const policy = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
  "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'"

// Names that look like addresses, the page of React's error texts, made-up examples, and the guide, which opens in the person's browser.
const known = [/^https:\/\/access\.proidentity\.cloud\/wiki\/$/, /^http:\/\/www\.w3\.org\//, /^https:\/\/reactjs\.org\/docs\/error-decoder\.html/, /^https:\/\/[a-z]+\.example\.com$/, /^https:\/\/\.?$/]

/** What is wrong with the page in this folder, one text for each problem. */
export function problems(folder) {
  const found = []
  const files = fs.readdirSync(folder, { recursive: true, withFileTypes: true }).filter(f => f.isFile())
  for (const f of files) {
    const text = fs.readFileSync(path.join(f.parentPath, f.name), 'latin1')
    if (/\.(html|js|css|svg|json|map)$/.test(f.name)) {
      for (const [address] of text.matchAll(/(https?|wss?):\/\/[^"'`\\ )<>]*/g)) {
        if (!known.some(k => k.test(address))) found.push(`${f.name} has the outside address ${address}`)
      }
      for (const [address] of text.matchAll(/(src=|href=|url\(|@import )["']?\/\/[^"')> ]*/g)) found.push(`${f.name} has the outside address ${address}`)
    }
  }
  const index = fs.readFileSync(path.join(folder, 'index.html'), 'utf8')
  const meta = index.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/)
  if (meta?.[1].replaceAll('&#39;', "'") !== policy) found.push(`index.html has another content policy: ${meta?.[1]}`)
  // It counts only for what comes after it.
  if (meta && /<(script|link|style)/.test(index.slice(0, meta.index))) found.push('index.html loads something before its content policy')
  if (/<script(?![^>]*\ssrc=)/.test(index)) found.push('index.html has a script of its own, which the policy blocks')
  for (const font of ['InterVariable', 'JetBrainsMono']) {
    if (!files.some(f => f.name.startsWith(font))) found.push(`the font ${font} is missing`)
  }
  return found
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const found = problems(process.argv[2] || 'dist')
  for (const problem of found) console.error(`  ERROR: ${problem}`)
  process.exitCode = found.length ? 1 : 0
}
