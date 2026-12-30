// Compares the texts of remote management in all languages. cases.mjs runs it as the first test.
import path from 'node:path'
import { createServer } from 'vite'

const vite = await createServer({ root: path.join(import.meta.dirname, '../../..'), configFile: false, logLevel: 'error', appType: 'custom', server: { middlewareMode: true, ws: false }, css: { postcss: {} }, optimizeDeps: { noDiscovery: true } })
export const { texts, reasons, rt } = await vite.ssrLoadModule('/src/remote/texts.ts')
const { choice } = await vite.ssrLoadModule('/src/remote/choice.ts')
const { useLanguage } = await vite.ssrLoadModule('/src/i18n/index.ts')
await vite.close()

/** A text as the page shows it in that language. */
export const say = (lang, key, params) => { useLanguage.setState({ lang }); return rt(key, params) }

/** Names of pages and buttons that stand in a sentence: the first text has to contain the others, word for word. */
const NAMES = {
  serverText: ['keysPage'], emptyNoKey: ['keysPage'], installersText: ['devices'], lineWindowsIP: ['installPage', 'newInstaller'], ownWaitsText: ['waitingPage'], onlyKeyNone: ['keysPage'], phoneWaitsText: ['waitingPage'],
  groupNewText: ['rightsPage'], criticalTwo: ['rightsPage'], othersText: ['waitingPage'], othersTextMany: ['waitingPage'], secondText: ['waitingPage'], secondNew: ['keysPage', 'keyAdd', 'nextLost'], checkNone: ['devices'],
  whoGroupText: ['rightsPage'], ruleMissing: ['rightsPage'], emptyAgrees: ['waitingPage'], 'alert.nobodyLeft': ['whoMay'],
  furtherText: ['waitingPage'], furtherOne: ['waitingPage'], addComputerText: ['joinMine'], joinText: ['keysPage', 'addComputer'],
  'alert.apart': ['rightsPage'], 'alert.stopped': ['installPage'], 'alert.permit': ['devices'], 'alert.codes': ['rightsPage'], 'why.busy': ['runningPage'], 'why.outside': ['serverAddress'], 'why.older-state': ['keysPage'], 'why.no-key': ['keysPage'],
  'why.too-few': ['keysPage'], 'why.one-admin': ['rightsPage'], 'why.many-asked': ['waitingPage'], 'why.last-viewer': ['keysPage'], 'why.new-codes': ['keysPage'], 'why.no-invitation': ['keysPage', 'addComputer'], 'why.file-too-large': ['download'],
}
/** The Go side fills these in (words in WebTab.tsx), and knows no forms for a number. */
const FOR_GO = ['through', 'recorded', 'recordedHint', 'recordedHintWeb', 'watchedBy', 'watchedByMany', 'leadsAway', 'noAnswerThere', 'savedFile', 'notSavedFile', 'savedClean', 'savedNote', 'fileChecks', 'fileRefused', 'badFileName', 'pageCrashed']

const names = text => [...new Set([...text.matchAll(/\{(\w+)/g)].map(m => m[1]))].sort().join()
const lines = text => text.split('\n').length
/** What is the same in every language: numbers, and what somebody types or opens. */
const fixed = text => [...text.replace(/(?<=\d)[ ,.\u00a0](?=\d{3}\b)/g, '').matchAll(/\d{2,}|C:\\[\w \\.]+exe|proidentity[-\w]*( remote off| status)|docker\/\S+ status|access\.proidentity\.cloud|vpn\.example\.com|ProIdentity|YubiKey|PuTTYgen|Approval keys|On and off/g)].map(m => m[0]).sort().join()

/** What is wrong with the texts, one line for each. */
export function problems() {
  const found = [], sets = { texts, choice, reasons: { en: Object.fromEntries(Object.keys(reasons.sk).map(k => [k, k])), ...reasons } }
  for (const [set, all] of Object.entries(sets)) {
    for (const [lang, own] of Object.entries(all)) {
      const say = (key, what) => found.push(`${set}, ${lang}, ${key}: ${what}`)
      for (const key of Object.keys(own)) if (!(key in all.en)) say(key, 'English has no such text')
      for (const [key, en] of Object.entries(all.en)) {
        const text = own[key]
        if (!text?.trim()) { say(key, 'is missing'); continue }
        if (lang !== 'en' && text === en && en.replace(/[^\p{L} ]/gu, '').trim().split(/ +/).length > 3) say(key, 'is still English')
        if (names(text) !== names(en)) say(key, `has {${names(text)}} and not {${names(en)}}`)
        if (lines(text) !== lines(en)) say(key, 'has other line breaks')
        if (fixed(text) !== fixed(en)) say(key, `has "${fixed(text)}" and not "${fixed(en)}"`)
        const want = ['sk', 'cs', 'pl'].includes(lang) ? 3 : 2
        for (const [, forms] of text.matchAll(/\{\w+:([^}]*)\}/g)) if (forms.includes('{') || forms.split('|').length !== want) say(key, `needs ${want} forms, not "${forms}"`)
        if (/[{}]/.test(text.replace(/\{\w+(:[^{}]*)?\}/g, ''))) say(key, 'has a bracket too many')
        if (/ {2}|^ | $| [.,;]/.test(text)) say(key, 'has a wrong space')
      }
      if (set !== 'texts') continue
      for (const key of FOR_GO) if (/\{\w+:/.test(own[key])) say(key, 'the Go side knows no forms for a number')
      for (const [key, inside] of Object.entries(NAMES)) for (const name of inside) if (!own[key]?.toLowerCase().includes(own[name]?.toLowerCase())) say(key, `doesn't name "${own[name]}"`)
    }
  }
  return found
}
