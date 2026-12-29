// What the page tests can do with the page, and ask about it.
import fs from 'node:fs'
import path from 'node:path'
import { en } from '../../src/i18n/en.ts'
import { sk } from '../../src/i18n/sk.ts'
import { cs } from '../../src/i18n/cs.ts'
import { pl } from '../../src/i18n/pl.ts'
import { hu } from '../../src/i18n/hu.ts'
import { de } from '../../src/i18n/de.ts'
import { it } from '../../src/i18n/it.ts'
import { es } from '../../src/i18n/es.ts'

export const texts = { en, sk, cs, pl, hu, de, it, es }
export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))

export const config = '[Interface]\nPrivateKey = AAAA\nAddress = 10.7.0.2/32\nDNS = 10.7.0.1\n\n' +
  '[Peer]\nPublicKey = BBBB\nEndpoint = home.example.com:51820\nAllowedIPs = 10.7.0.0/24\n'

const standIn = fs.readFileSync(path.join(import.meta.dirname, 'stand-in.js'), 'utf8')
const q = JSON.stringify

/** Opens the page with a scenario: see stand-in.js, size: [width, height], and mac for the page as it is there. more runs after the stand-in. */
export async function openPage({ send, url, scenario, picture, more = '' }) {
  const [width, height] = scenario.size || [960, 660]
  await send('Page.enable')
  await send('Runtime.enable')
  await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
  if (scenario.mac) await send('Emulation.setUserAgentOverride', { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)', platform: 'MacIntel' })
  await send('Page.addScriptToEvaluateOnNewDocument', { source: `window.__scenario = ${q(scenario)};\n${standIn};\n${more}` })
  await send('Page.navigate', { url })

  const evaluate = async expression => {
    const reply = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })
    if (reply.exceptionDetails) throw new Error(reply.exceptionDetails.exception?.description)
    return reply.result?.value
  }
  const until = async (expression, problem, ms = 4000) => {
    for (const end = Date.now() + ms; !await evaluate(expression); await sleep(40)) {
      if (Date.now() > end) throw new Error(`${problem}. Shown: ${await evaluate('document.body.innerText.replace(/\\s*\\n\\s*/g, " | ").slice(-700)')}`)
    }
  }
  const button = (text, more = '!b.disabled') => `[...document.querySelectorAll('button')].filter(b => b.innerText.trim() === ${q(text)} && ${more}).at(-1)`
  const dictionary = texts[scenario.lang || 'en']
  const t = (key, values = {}) => Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{${name}}`, value), dictionary[key])

  const page = {
    evaluate, send, t,
    ready: () => until('document.body && document.body.innerText.length > 20', 'the page is empty'),
    check: (ok, problem) => { if (!ok) throw new Error(problem) },
    picture: async what => {
      if (!picture) return
      await sleep(350) // until it has moved into place
      const { data } = await send('Page.captureScreenshot', { format: 'png' })
      fs.mkdirSync(path.dirname(picture(what)), { recursive: true })
      fs.writeFileSync(picture(what), Buffer.from(data, 'base64'))
    },

    // What is shown now, was shown at any time, or goes away.
    text: () => evaluate('document.body.innerText'),
    shows: text => until(`document.body.innerText.includes(${q(text)})`, `doesn't show "${text}"`),
    showed: text => until(`window.__seen.some(s => s.includes(${q(text)}))`, `never showed "${text}"`),
    gone: text => until(`!document.body.innerText.includes(${q(text)})`, `still shows "${text}"`),
    hides: async (text, problem = `shows "${text}"`) => page.check(!(await page.text()).includes(text), problem),
    neverShowed: async text => page.check(!await evaluate(`window.__seen.some(s => s.includes(${q(text)}))`), `showed "${text}"`),
    toast: text => until(`!!document.querySelector('.fixed.bottom-4')?.innerText.includes(${q(text)})`, `no message "${text}"`),

    // Buttons by their text. The last one counts: a question is on top of the rest.
    has: text => evaluate(`!!${button(text)}`),
    blocked: text => evaluate(`!${button(text)} && !!${button(text, 'b.disabled')}`),
    inSight: async text => {
      await sleep(150)
      return evaluate(`(() => { const r = ${button(text, 'true')}.getBoundingClientRect(); return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.closest('button') === ${button(text, 'true')} })()`)
    },
    click: async text => {
      await until(`!!${button(text)}`, `no button "${text}"`)
      await evaluate(`${button(text)}.click()`)
    },
    /** In a small window these buttons have only a title. */
    clickInTopBar: async text => {
      const found = `[...document.querySelectorAll('button')].find(b => [b.innerText.trim(), b.title, b.getAttribute('aria-label')].includes(${q(text)}))`
      await until(`!!${found}`, `no button "${text}"`)
      await evaluate(`${found}.click()`)
    },
    key: key => evaluate(`window.dispatchEvent(new KeyboardEvent('keydown', { key: ${q(key)}, bubbles: true }))`),
    type: (selector, text) => evaluate(`(() => {
      const field = [...document.querySelectorAll(${q(selector)})].at(-1)
      const kind = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement : HTMLInputElement
      Object.getOwnPropertyDescriptor(kind.prototype, 'value').set.call(field, ${q(text)})
      field.dispatchEvent(new Event('input', { bubbles: true }))
    })()`),

    // The calls the page made to the Go side.
    calls: name => evaluate(`window.__calls.filter(c => c[0] === ${q(name)}).map(c => c.slice(1))`),
    called: async (name, times) => {
      let got
      for (const end = Date.now() + 2000; Date.now() < end; await sleep(40)) {
        got = (await page.calls(name)).length
        if (got === times) return
      }
      throw new Error(`${name} called ${got} times, not ${times}`)
    },
    calledWith: async (name, ...args) => {
      let got
      for (const end = Date.now() + 2000; Date.now() < end; await sleep(40)) {
        got = (await page.calls(name)).at(-1)
        if (q(got) === q(args)) return
      }
      throw new Error(`${name} got ${q(got)}`)
    },

    // Changes behind the page's back.
    emit: (event, data) => evaluate(`window.__emit(${q(event)}, ${q(data) ?? ''})`),
    signInEnds: () => evaluate('window.__endSignIn()'),
    /** Closes the sign-in sheet that opens then, to see what is below it. */
    closeSignIn: async () => {
      await page.showed(t('app.sessionExpired'))
      await sleep(300)
      await evaluate(`(() => { const sheets = [...document.querySelectorAll('[role=dialog]')]; if (sheets.length > 1) sheets.at(-1).querySelector('button[aria-label]').click() })()`)
      await sleep(300)
    },
    addOnServer: async (id, name) => {
      await evaluate(`window.__state.tunnels.push({ ...window.__state.tunnels[0], id: ${q(id)}, name: ${q(name)}, status: 'disconnected' })`)
      await page.emit('servers.changed')
    },

    // The import page.
    openImport: async () => {
      await page.clickInTopBar(t('topbar.import'))
      await until(`!!document.querySelector('[role=dialog]')`, 'no import page')
    },
    chooseFile: async () => {
      await evaluate(`(() => {
        const files = new DataTransfer()
        files.items.add(new File([${q(config)}], 'Home.conf'))
        const field = document.querySelector('input[type=file][accept=".conf"]')
        field.files = files.files
        field.dispatchEvent(new Event('change', { bubbles: true }))
      })()`)
      await until(`document.querySelector('textarea')?.value.includes('[Peer]')`, 'the file was not read')
    },
    fillImport: async () => { await page.openImport(); await page.chooseFile() },
    pick: text => evaluate(`[...document.querySelectorAll('label')].find(l => l.innerText.includes(${q(text)})).querySelector('input').click()`),

    // The list of connections.
    openList: async () => {
      await sleep(250)
      await page.clickInTopBar(t('common.connections'))
      await until(`!!document.querySelector('[role=dialog]')`, 'the list did not open')
    },
    scrollDown: () => evaluate(`(() => { const s = document.querySelector('[role=dialog] .overflow-y-auto'); s.scrollTop = s.scrollHeight })()`),
    rows: () => evaluate(`[...document.querySelectorAll('[role=dialog] .relative.px-4')].map(r => r.innerText.replace(/\\s*\\n\\s*/g, ' | '))`),
    askToDelete: async name => {
      const bin = `[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label') === ${q(t('common.delete'))} && b.closest('.relative').innerText.includes(${q(name)}))`
      await until(`!!${bin}`, `no delete button for ${name}`)
      await evaluate(`${bin}.click()`)
    },
  }
  return page
}
