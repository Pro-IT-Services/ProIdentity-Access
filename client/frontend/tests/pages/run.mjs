// Page tests: the built page in a headless browser, with a stand-in for the Go side.
// Run with: npx vite build --outDir <dir>, then node tests/pages/run.mjs <dir>
// (in frontend; Node 22.18 or later, with Chrome or Edge installed, or BROWSER set).
//   --only <regex>  only the tests with such a name
//   --shots <dir>   also saves pictures there, to look at
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { spawn } from 'node:child_process'
import { parseArgs } from 'node:util'
import { cases } from './cases.mjs'
import { openPage, sleep } from './page.mjs'

const { values: options, positionals: [dist = 'dist'] } = parseArgs({
  allowPositionals: true,
  options: { only: { type: 'string', default: '' }, shots: { type: 'string', default: '' } },
})

const browser = [
  process.env.BROWSER,
  'C:/Program Files/Google/Chrome/Application/chrome.exe',
  'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
  '/usr/bin/google-chrome',
  '/usr/bin/chromium',
].find(file => file && fs.existsSync(file))
if (!browser) throw new Error('no Chrome or Edge found; set BROWSER to its program file')

const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' }
const server = http.createServer((request, response) => {
  const file = path.join(dist, request.url === '/' ? 'index.html' : new URL(request.url, 'http://x').pathname)
  if (!fs.existsSync(file)) { response.writeHead(404); response.end(); return }
  response.writeHead(200, { 'content-type': types[path.extname(file)] || 'application/octet-stream' })
  response.end(fs.readFileSync(file))
})
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))

const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'page-tests-'))
const child = spawn(browser, [
  '--headless=new', '--disable-gpu', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
], { stdio: ['ignore', 'ignore', 'pipe'] })
const address = await new Promise((resolve, reject) => {
  let output = ''
  child.stderr.on('data', data => {
    output += data
    const found = output.match(/ws:\/\/\S+/)
    if (found) resolve(found[0])
  })
  setTimeout(() => reject(new Error(`the browser didn't start: ${output}`)), 15_000)
})

// The browser's own protocol (CDP): no package is needed for it.
const socket = new WebSocket(address)
await new Promise(resolve => { socket.onopen = resolve })
const waiting = new Map()
let lastId = 0
socket.onmessage = message => {
  const reply = JSON.parse(message.data)
  waiting.get(reply.id)?.(reply.result ?? reply)
  waiting.delete(reply.id)
}
const send = (method, params = {}, sessionId) => new Promise(resolve => {
  waiting.set(++lastId, resolve)
  socket.send(JSON.stringify({ id: lastId, method, params, sessionId }))
})

let failed = 0
for (const [name, { scenario = {}, run }] of Object.entries(cases)) {
  if (!new RegExp(options.only).test(name)) continue
  const { browserContextId } = await send('Target.createBrowserContext')
  const { targetId } = await send('Target.createTarget', { url: 'about:blank', browserContextId })
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true })
  const page = await openPage({
    send: (method, params) => send(method, params, sessionId),
    url: `http://127.0.0.1:${server.address().port}/`,
    scenario,
    picture: options.shots && (what => path.join(options.shots, `${name} ${what}`.trim().replace(/[^a-z0-9]+/gi, '-') + '.png')),
  })
  try {
    await page.ready()
    await run(page)
    console.log('ok   ', name)
  } catch (e) {
    failed++
    console.log('FAIL ', name, '\n       ', e.message)
  }
  await page.picture('')
  await send('Target.disposeBrowserContext', { browserContextId })
}
console.log(failed ? `${failed} failed` : 'all passed')
process.exitCode = failed ? 1 : 0

await send('Browser.close')
socket.close()
server.close()
if (child.exitCode === null) await new Promise(resolve => child.on('exit', resolve))
await sleep(200)
fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
