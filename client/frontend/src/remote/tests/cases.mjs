// The page tests of remote management: PROIDENTITY_REMOTE=1 npx vite build --outDir <dir>, then
// node tests/pages/run.mjs --cases src/remote/tests/cases.mjs <dir>. The Go side is tested in
// client/internal/remote; here it is made up, so that it can be slow or answer anything.
import fs from 'node:fs'
import zlib from 'node:zlib'
import { sleep } from '../../../tests/pages/page.mjs'
import { problems, say, texts } from './texts.mjs'

/** Made by client/internal/remote/pictures_test.go, which knows what they show. */
const samples = JSON.parse(fs.readFileSync(new URL('pictures.json', import.meta.url), 'utf8'))

const device = (id, name, more) => ({ id, name, computer: `${id}.example.com`, system: 'Debian GNU/Linux 12', connected: true, last_seen: 0, ok: true, group: 'Servers', group_id: 'g1', terminal: true, screen: false, see: false, watch: true, windows: false, ...more })
const pc = more => device('pc01', 'PC-RECEPTION', { system: 'Windows 11 Pro 25H2', windows: true, terminal: false, screen: true, see: true, ...more })

/** A switch without a program of ours, behind SRV-WEB01. */
const target = more => device('t1', 'SWITCH-3', { computer: '', system: '', page: true, target: { through: 'SRV-WEB01', through_id: 'web01', address: '192.0.2.7', at: '', web: [443, 80], ssh: 22, found: true, password: true }, ...more })

/** A Windows Server with our agent, and a Windows without it behind SRV-WEB01. */
const server = more => device('win01', 'SRV-WIN', { system: 'Windows Server 2022', windows: true, terminal: false, screen: true, see: true, desktop: true, ...more })
const old = more => device('t3', 'OLD-SRV', { computer: '', system: '', terminal: false, desktop: true, target: { through: 'SRV-WEB01', through_id: 'web01', address: '192.0.2.20', at: '', web: [], ssh: 0, rdp: 3389, vnc: 0, found: true, password: false }, ...more })

export const standIn = `(() => {
  const scenario = window.__scenario.remote || {}
  const wait = ms => new Promise(r => setTimeout(r, ms))
  const calls = window.__calls
  const steps = [], waiting = []
  window.__step = step => { waiting.length ? waiting.shift()(step) : steps.push(step) }
  window.__output = text => window.__step({ do: 'output', output: btoa(String.fromCharCode(...new TextEncoder().encode(text))) })
  window.__typed = '' // what has arrived, and how many calls were on their way at once
  window.__atOnce = 0
  let now = 0
  let lastText, clipboards = 1
  // A security key that is touched after a moment, or whatever the test says.
  const touch = async () => { await Promise.race([wait(scenario.touch ?? 150), new Promise(r => { window.__cancel = r }).then(() => { throw new Error('key-cancelled: ') })]); if (scenario.touchFails) throw new Error(scenario.touchFails) }
  // Every change names the list that the page has shown. A newer one is there as soon as a test changes scenario.list.
  const list = () => scenario.list ?? 7
  // It gives a draft, and Sign does it. scenario.facts, warnings, others and who stand in it.
  let pending = null
  const change = f => (shown, ...args) => {
    if (shown !== list()) throw new Error('old-list: ')
    if (scenario.draftFails) throw new Error(scenario.draftFails)
    pending = () => f?.(...args)
    return { id: 'd1', facts: scenario.facts ?? [{ what: 'right', more: true, who: 'peter', group: 'Servers', kinds: ['terminal'] }], warnings: scenario.warnings ?? [], others: scenario.others ?? 1, who: scenario.who ?? ['jana'], again: scenario.again }
  }
  const access = () => scenario.access ??= {}
  const none = { changes: [], connections: [], limited: [], new_key: false, alerts: [], problem: '' }
  // The phone answers after a moment, or whatever the test says. scenario.onPhone: what it shows for a connection.
  const asksPhone = (title, fields) => { if (scenario.phoneFails) throw new Error(scenario.phoneFails); return { title, fields: Object.entries(fields).map(([label, value]) => ({ label, value })) } }
  let then = () => {}
  const approves = wish => {
    if (!scenario.approve) return
    const key = access().keys?.length !== 0, may = !!access().phone && (!scenario.approve.why || scenario.byRule), phone = may && (wish || !key)
    steps.push({ do: 'approve', approve: { ...scenario.approve, ...(phone && { phone: scenario.onPhone }), ...(key && may && { other: phone ? 'key' : 'phone' }) } })
  }
  // Whoever confirms with the code from the phone: the right one begins with a 9 and counts once. scenario.byCode: this person does.
  const used = new Set()
  let typed = () => {}
  const asksCode = async () => {
    for (let why; ;) {
      window.__events['remote.key']({ do: 'code', why })
      const code = await Promise.race([new Promise(r => { typed = r }), new Promise(r => { window.__cancel = r }).then(() => null)])
      if (code === null) { window.__events['remote.key']({ do: '' }); throw new Error('key-cancelled: ') }
      window.__events['remote.key']({ do: 'code', why, sent: true })
      await wait(60)
      if (scenario.codeFails) { window.__events['remote.key']({ do: '' }); throw new Error(scenario.codeFails) }
      why = !code.startsWith('9') ? 'wrong-code' : used.has(code) ? 'used-code' : ''
      used.add(code)
      if (!why) { window.__events['remote.key']({ do: '' }); return }
    }
  }
  const confirms = () => access().code ? asksCode() : touch()
  const service = {
    UseCode: () => {},
    KeysThatWork: () => [{ name: 'Security Key NFC, Security Key C NFC by Yubico', connection: 'USB-A, USB-C', firmware: '5.7' }, { name: 'YubiKey 5 Series: 5 NFC, 5C NFC, 5C, 5 Nano, 5C Nano, 5Ci', connection: 'USB-A, USB-C, 5Ci: USB-C + Lightning', firmware: '5.7' }, { name: 'YubiKey 5 FIPS Series', connection: 'USB-A, USB-C, 5Ci: USB-C + Lightning', firmware: '5.7' }, { name: 'YubiKey Bio Series', connection: 'USB-A, USB-C', firmware: '5.7.2' }],
    RegisterComputer: () => { access().own = 'OOOO-1111-2222-3333' },
    InviteComputer: () => { setTimeout(() => { access().joins = scenario.joins }, 400); return 'JJJJ-1111-2222-3333' },
    JoinComputer: typed => { if (typed.replace(/[^A-Z0-9]/g, '') !== 'JJJJ111122223333') throw new Error('other-characters: '); (scenario.state ??= {}).show = 'ready'; Object.assign(access(), { registered: true, code: true }) },
    LetComputerIn: change(() => { delete access().joins; access().computers = [...access().computers, { id: 'c2', model: scenario.joins.name, code: '' }] }),
    RemoveComputer: change((person, id) => { access().computers = access().computers.filter(c => c.id !== id) }),
    SetCodes: change(on => { Object.assign(access(), { codes: on, code: on && access().code, computers: on ? access().computers : [] }) }),
    ConfirmNewPhone: async person => { await touch(); access().new_phones = access().new_phones.filter(p => p.person !== person) },
    CopyRecoveryFile: () => { scenario.state.file_here = false; return true },
    AddPhone: () => { then = () => { access().own_phone = scenario.registers }; return asksPhone('Register phone', { Username: 'anna', Server: 'Example' }) },
    Sign: async (id, onPhone) => {
      if (id !== 'd1' || !pending) throw new Error('nothing: ')
      if (scenario.signFails) throw new Error(scenario.signFails)
      const f = pending
      if (onPhone) { then = f; return asksPhone('Remove approval key', { Username: 'anna', Type: 'Phone', Code: 'HHHH-1111-2222-3333' }) }
      if (!scenario.withoutCode) await confirms()
      if (scenario.again) { // it stands in the list now, and waits for a second look
        const number = scenario.list = scenario.again
        Object.assign(scenario, { again: 0, others: 0, later: f })
        access().news = { ...none, changes: [{ number, by: ['anna'], since: 1798200000, others: 1, who: ['anna'], can: true, mine: true, part: false, facts: scenario.facts }] }
      } else f()
      return null
    },
    SetOneAdmin: change(one => { Object.assign(access(), { one_admin: one, two: !one }); access().news = none }),
    KeepOneAdmin: () => { access().news = none },
    ConfirmPhone: change(() => { access().waiting = [] }),
    ComparePhone: change(() => {}),
    RemovePhone: change((person, key) => { access().phones = access().phones?.filter(k => k.id !== key) }),
    AnswerChange: change((number, yes) => { if (yes) scenario.later?.(); access().news.changes = access().news.changes.filter(c => c.number !== number) }),
    GiveAccess: change(id => { access().news.limited = access().news.limited.filter(w => w.id !== id) }),
    GiveFor: change(() => {}),
    SetRule: change((id, old, n) => { const d = scenario.devices.find(d => d.id === id); d.rules = [...(d.rules ?? []).filter(r => r.id !== old), ...(scenario.others === 0 ? [scenario.made(n)] : [])] }),
    RemoveRule: change(id => { for (const d of scenario.devices) d.rules = d.rules?.filter(r => r.id !== id) }),
    AskAccess: (device, kinds, hours, why) => { if (scenario.askFails) throw new Error(scenario.askFails); access().news = { ...none, limited: [{ id: 'w9', username: 'anna', name: '', device, on: 'x', kinds, hours, why, asked: 0, mine: true }] } },
    RefuseAccess: id => { access().news.limited = access().news.limited.filter(w => w.id !== id) },
    Agree: async id => { await touch(); access().news.connections = access().news.connections.filter(c => c.id !== id) },
    AgreeOnPhone: id => { then = () => { access().news.connections = access().news.connections.filter(c => c.id !== id) }; return asksPhone('Let somebody else connect', { 'Requested by': 'Peter Novák (peter)', Code: 'FFFF-1111-2222-3333', Reason: 'The backup has failed since Friday' }) },
    RefuseConnection: id => { access().news.connections = access().news.connections.filter(c => c.id !== id) },
    SeenAlerts: ids => { access().news.alerts.forEach(a => { a.seen ||= ids.includes(a.id) }) },
    PhoneAnswers: async () => {
      await Promise.race([wait(scenario.phoneTakes ?? 150), new Promise(r => { window.__cancel = r }).then(() => { throw new Error('phone-cancelled: ') })])
      if (scenario.phoneSays) throw new Error(scenario.phoneSays)
      then()
    },
    State: () => ({ show: 'ready', server: 'Example', code: '1111-2222-3333-4444', running: true, end: true, ...scenario.state }),
    ServerCompared: () => { (scenario.state ??= {}).show = 'ready' },
    AskPermit: async (_, domain) => { await wait(50); if (domain.includes('duckdns')) throw new Error('permit-shared: '); return scenario.saves ?? 'C:\\Users\\anna\\Documents\\proidentity-permit-request.json' },
    OpenPermit: async () => { if (scenario.permitFails) throw new Error(scenario.permitFails); scenario.state.permit = { state: 'good', until: 1829800000, company: 'Example Ltd', domain: 'example.com' }; return true },
    Access: () => {
      if (scenario.badAccess) throw new Error('access: an older list')
      if (scenario.accessFails) throw new Error(scenario.accessFails)
      return { list: list(), server: '1111-2222-3333-4444', registered: true, manage: true, recordings: true, phone: false, colleague: true, two: true, confirm: 3, keys: [{ id: 'k1', model: 'YubiKey 5 Series with NFC', code: 'KKKK-1111-2222-3333' }], own: '', next: false,
        waiting: [], people: [], roles: [], groups: [{ id: 'g1', name: 'Servers' }], news: none, ...scenario.access }
    },
    SetUp: async (_, one, code) => { if (!code) await touch() },
    SaveRecoveryFile: () => 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH',
    Finish: () => { scenario.state = { show: 'confirm', code: 'CCCC-1111-2222-3333' } },
    ChooseRecoveryFile: () => 'proidentity-recovery.json',
    Recover: async (code, keep, fresh, byCode, lose) => { if (scenario.recoverClosed && !lose) throw new Error('recordings-lost: '); if (fresh && byCode) { Object.assign(scenario.access, { registered: true, code: true, codes: true, computers: [{ id: 'c1', model: 'PC-NEW', code: '', here: true }] }); return true } if (fresh) await touch(); if (scenario.recoverClosed) return false; Object.assign(scenario.access, { registered: true, keys: [{ id: 'k9', model: 'YubiKey 5C', code: 'KKKK-9999-2222-3333' }] }); return true },
    RegisterKey: async () => { await touch(); Object.assign(scenario.access, scenario.access.registered ? { next: true } : { own: 'OOOO-1111-2222-3333' }) },
    ConfirmOwn: change(() => { Object.assign(scenario.access, { next: false, keys: [...scenario.access.keys, { id: 'k2', model: 'YubiKey 5C', code: 'KKKK-4444-5555-6666' }] }) }),
    AskColleague: () => { Object.assign(scenario.access, { next: false, own: 'OOOO-1111-2222-3333' }) },
    ForgetNewKey: () => { scenario.access.next = false },
    CancelKey: () => window.__cancel?.(),
    PIN: code => typed(code),
    ConfirmKey: (...args) => { if (scenario.changed) { scenario.access.waiting = [scenario.changed]; scenario.changed = null; throw new Error('other-request: ') } return change(() => { scenario.access.waiting = [] })(...args) },
    ...Object.fromEntries(['SetPerson', 'RemovePerson', 'RemoveKey', 'SetRole', 'SetGroup', 'SetDevice', 'RemoveDevice', 'SetCritical', 'SetQuiet', 'EndLimited', 'NewRecordingsKey'].map(name => [name, change()])),
    Known: () => scenario.known,
    Invite: () => {},
    Devices: () => { if (scenario.fails) throw new Error(scenario.fails); return structuredClone({ list: list(), groups: [{ id: 'g1', name: 'Servers' }], devices: scenario.devices || [], arrived: scenario.arrived || [], waiting: scenario.waiting || [], nobody_outside: scenario.nobodyOutside }) },
    LetIn: change((group, ids) => { scenario.arrived = scenario.arrived.map(a => ({ ...a, list: a.list.filter(n => !ids.includes(n.id)) })).filter(a => a.list.length) }),
    ReplaceDevice: change(() => { scenario.waiting = [] }),
    CompareDevice: change(id => { scenario.devices = scenario.devices.map(d => d.id === id ? { ...d, code: undefined } : d) }),
    Installers: () => structuredClone(scenario.installers || []),
    Outside: () => ({ on: true, address: 'vpn.example.com:51850', port: 51850, to: '192.168.1.10', ready: true, ...scenario.outside }),
    LetOutside: () => { scenario.devices.forEach(d => delete d.shut) },
    NewInstaller: (group, computers, days, own, outside) => { if (scenario.needsPermit && scenario.state.permit.state !== 'good') throw new Error('needs-permit: '); const i = { id: 'i9', group: 'Servers', by: 'anna', until: 1798900000, computers, used: 0, stopped: false, own, outside, works: true }; scenario.installers = [i, ...(scenario.installers || [])]; return i },
    StopInstaller: id => { scenario.installers = scenario.installers.map(i => i.id === id ? { ...i, stopped: true, works: false } : i) },
    InstallerLines: () => { if (scenario.linesFail) throw new Error(scenario.linesFail); const word = 'vpn.example.com_MMMM-NNNN-PPPP-QQQQ-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-1cd40fae5e246317181d00ff5d06729f', name = 'ProIdentity-Agent_' + word + '.msi'
      return { version: '0.9.3', name, script: 'msiexec /i "' + name + '" /qn', arguments: 'JOIN=' + word, unix: 's=$(curl -fsS https://vpn.example.com/api/v1/remote/agent/install) && … sudo sh -c "$s" sh https://vpn.example.com ' + word.slice(16), local_only: scenario.localOnly } },
    SaveInstaller: async () => { await wait(300); if (scenario.saveFails) throw new Error(scenario.saveFails); return 'C:/Users/anna/Downloads/ProIdentity-Agent_vpn.example.com_MMMM-NNNN.msi' },
    Updates: () => structuredClone({ list: list(), version: '0.9.3', problem: '', detail: '', state: 'testing', stopped: '', no_news: false, devices: [], address: 'https://vpn.example.com', moved: false, unheard: [], ...scenario.updates }),
    UpdateNow: () => { scenario.updates.state = 'wide' },
    SetAddress: change(address => { Object.assign(scenario.updates ??= {}, { address, moved: true, unheard: ['PC-02'] }) }),
    OwnComputer: () => scenario.own,
    AddOwn: async () => { await wait(300); if (scenario.ownFails) throw new Error(scenario.ownFails); scenario.state.own = false },
    NewLine: () => ({ line: 'curl -fsS https://vpn.example.com/api/v1/remote/agent/install | sudo sh -s -- https://vpn.example.com MMMM-NNNN-PPPP-QQQQ-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', windows: \`[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; iex "& { $(irm https://vpn.example.com/api/v1/remote/agent/install?system=windows) } https://vpn.example.com MMMM-NNNN-PPPP-QQQQ-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH"\`, scanner: 'curl -fsS https://vpn.example.com/api/v1/remote/agent/install | sudo sh -s -- https://vpn.example.com MMMM-NNNN-PPPP-QQQQ-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH scanner', until: 1798300000, ...scenario.line }),
    AddDevice: change((code, name) => { const w = scenario.waiting.pop(); scenario.devices.push({ ...scenario.devices[0], id: 'new', name, computer: w.computer }) }),
    SetTarget: change(n => {
      const way = scenario.devices.find(d => d.id === n.through)
      scenario.devices = [...scenario.devices.filter(d => d.id !== 't1'), { ...way, id: 't1', name: n.name, windows: false, screen: false, see: false, terminal: false, target: { through: way.name, through_id: way.id, address: n.address, at: '', web: n.web, ssh: n.ssh, rdp: n.rdp, vnc: n.vnc, found: false, mine: true, password: false } }]
      scenario.list = list() + 1
    }),
    LookThere: async () => { await wait(scenario.looks ?? 50); const seen = scenario.seen.shift(); if (typeof seen === 'string') throw new Error(seen); scenario.last = seen; return seen },
    KeepTarget: () => { const d = scenario.devices.find(d => d.id === 't1'); Object.assign(d, { page: scenario.last.web, terminal: scenario.last.ssh, desktop: scenario.last.rdp, vnc: scenario.last.vnc }); Object.assign(d.target, { found: true, mine: false, at: scenario.last.at }) },
    ...Object.fromEntries(['Page', 'VNC'].map(name => [name, (_, light, words, phone) => { if (scenario.pageFails) throw new Error(scenario.pageFails); steps.length = 0; approves(phone); return 's1' }])),
    Front: () => {},
    Desktop: (_, phone) => { steps.length = 0; approves(phone); if (!scenario.approve) steps.push({ do: 'login' }); return 's1' },
    LogIn: () => {},
    Connect: (_, login) => { steps.length = 0; if (scenario.approve) { approves(login.phone); return 's1' } if (scenario.noPassword) steps.push({ do: 'ready' }); else steps.push({ do: 'password' }); return 's1' },
    Password: () => window.__step({ do: 'ready' }),
    Next: () => steps.length ? steps.shift() : new Promise(r => waiting.push(r)),
    Input: async (_, keys) => {
      window.__atOnce = Math.max(window.__atOnce, ++now)
      await wait(30 * Math.random())
      window.__typed += new TextDecoder().decode(Uint8Array.from(atob(keys), c => c.charCodeAt(0)))
      now--
    },
    Resize: () => {},
    Screen: (_, control, phone) => { steps.length = 0; approves(phone); return 's1' },
    Act: async (_, acts) => { window.__atOnce = Math.max(window.__atOnce, ++now); await wait(10 * Math.random()); (window.__acts ??= []).push(...acts); now-- },
    Seen: () => {},
    TakeCombos: () => {},
    Close: () => window.__step({ do: 'end', why: 'closed' }),
    CloseAll: () => window.__step({ do: 'end', why: 'closed' }),
    Running: () => scenario.running || [],
    Watch: (_, phone) => { steps.length = 0; if (scenario.approve) approves(phone); else steps.push({ do: 'ready' }); return 'w1' },
    End: id => { scenario.running = scenario.running.filter(r => r.id !== id) },
    Recordings: () => ({ recordings: [], doubtful: [], lists: [], ...scenario.recordings }),
    Open: async () => { await touch(); if (scenario.openFails) throw new Error(scenario.openFails); return scenario.opened },
    Play: () => { window.__batches = structuredClone(scenario.shown); window.__run = (window.__run ?? 0) + 1 },
    Shown: async () => { const run = window.__run; await window.__loads; if (window.__broken) throw new Error(window.__broken); return run === window.__run ? window.__batches.splice(0, 1)[0] ?? [] : [] },
    MoreMarks: async (_, from) => { await window.__more; if (window.__moreFails) throw new Error(window.__moreFails); return scenario.further[from] },
    ClosePlayer: () => {},
    Forget: () => {},
    Folder: (_, at) => {
      if (at.path) window.__at = at.path === '/' ? [] : at.path.replace(/^(?=\\w:)/, '/').replaceAll('\\\\', '/').slice(1).split('/')
      else if (!at.list) window.__at = scenario.own ?? ['root']
      else if (at.up) window.__at = window.__at.slice(0, -at.up)
      else if (at.entry >= 0) window.__at = [...window.__at, scenario.folders['/' + window.__at.join('/')][at.entry].name]
      const entries = scenario.folders['/' + window.__at.join('/')]
      if (!entries) { const e = new Error('file-not-found: x'); window.__at = window.__before; throw e }
      window.__before = window.__at
      return { number: window.__list = (window.__list ?? 0) + 1, parts: window.__at, entries, full: false }
    },
    Delete: (_, list, entries, forGood) => { if (scenario.changeFails) throw new Error(scenario.changeFails); if (scenario.noBin && !forGood) throw new Error('file-no-bin: ') },
    ...Object.fromEntries(['NewFolder', 'Rename'].map(name => [name, () => { if (scenario.changeFails) throw new Error(scenario.changeFails) }])),
    Put: (_, from) => { if (scenario.putFails) throw new Error(scenario.putFails); return from === 'clipboard' ? scenario.clipboardFiles ?? 'none' : from === 'dropped' ? scenario.dropped ?? '' : '' },
    Get: () => {},
    Take: () => { if (scenario.nothingThere) throw new Error('file-nothing: ') },
    Drag: () => {},
    CopyDo: () => {},
    CopyPassword: () => {},
    Scanners: () => scenario.scanners ?? [],
    SetChecked: change(),
    Place: () => 'C:/Users/anna/Downloads',
    ClipboardNumber: () => { if (window.__clipboard !== lastText) { lastText = window.__clipboard; clipboards++ } return clipboards },
    ChoosePlace: () => 'D:/Work',
  }
  window.go.remote = { Service: Object.fromEntries(Object.entries(service).map(([name, f]) => [name, async (...args) => { calls.push([name, ...args]); return f(...args) }])) }
  const runtime = window.runtime, heard = {}
  window.__clipboard = ''
  window.runtime = new Proxy({}, { get: (_, name) => ({
    ClipboardSetText: async text => { window.__clipboard = text; return true },
    ClipboardGetText: async () => window.__clipboard,
    EventsOnMultiple: (name, f) => {
      const all = (heard[name] ??= new Set()).add(f)
      ;(window.__events ??= {})[name] = (...data) => all.forEach(f => f(...data))
      return () => all.delete(f)
    },
    ResolveFilePaths: (x, y, files) => { calls.push(['dropped', x, y, files.length]); window.__events['remote.dropped']?.(files.length) },
    EventsOff: () => {},
    WindowHide: () => { window.__hidden = (window.__hidden ?? 0) + 1 },
    Quit: () => { window.__quit = (window.__quit ?? 0) + 1 },
  })[name] ?? runtime[name] })
})()`

const title = 'Remote management'
const inTopBar = `[...document.querySelectorAll('.drag button')].map(b => b.innerText.trim())`
const screen = `(document.querySelector('.xterm-rows')?.innerText ?? '').replace(/\\u00a0/g, ' ')`

async function terminal(p) {
  await p.clickInTopBar(title)
  await p.clickInTopBar('Terminal: SRV-WEB01')
  await sleep(100)
  await p.type('[role=dialog] input', 'root')
  await p.click('Connect')
  await sleep(500)
}
const until = async (p, expression, problem) => {
  for (let i = 0; i < 80; i++) { if (await p.evaluate(expression)) return; await sleep(50) }
  throw new Error(`${problem}: ${await p.evaluate(screen)}`)
}
const key = async (p, key, { ctrl, cmd, shift, text, commands } = {}) => {
  const e = { key, code: `Key${key.toUpperCase()}`, windowsVirtualKeyCode: key.toUpperCase().charCodeAt(0), modifiers: (ctrl ? 2 : 0) | (cmd ? 4 : 0) | (shift ? 8 : 0), commands }
  await p.send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', text, ...e })
  await p.send('Input.dispatchKeyEvent', { type: 'keyUp', ...e })
}
const mouse = (p, type, x, y, button = 'left') => p.send('Input.dispatchMouseEvent', { type, x, y, button, buttons: button === 'left' ? 1 : 2, clickCount: 1 })

/** From a form to what it changes, and then the touch. */
const signs = async p => { await p.click('Go on'); await p.shows('Is this right?'); await p.click('Confirm') }
const podpise = async p => { await p.click('Pokračovať'); await p.shows('Je to tak správne?'); await p.click('Potvrdiť') }

const web = device('web01', 'SRV-WEB01')
const newKey = (username, computer, more) => ({ person: `id-${username}`, username, name: '', computer, model: 'YubiKey 5 Series with NFC', code: 'JJJJ-1111-2222-3333', before: false, ...more })
const somebody = (username, more) => ({ id: `id-${username}`, username, name: '', me: false, keys: [{ id: `k-${username}`, model: 'YubiKey 5C', code: 'PPPP-1111-2222-3333' }], manages: false, recordings: false, groups: [], ...more })
const right = (group, terminal, watch, more) => ({ group, terminal, watch, screen: false, see: false, direct: false, web: false, desktop: false, copy_to: false, copy_from: false, ...more })

/** What a phone shows for a connection, in its own words. */
const onPhone = { title: 'Remote connection', fields: [['Requested by', 'Anna Malá (anna)'], ['From computer', 'PC-1'], ['Code', 'FFFF-1111-2222-3333'], ['Device', 'SRV-WEB01'], ['Session', 'Terminal'], ['Files', 'from the device'], ['Until', '2026-12-26 17:46 UTC']].map(([label, value]) => ({ label, value })) }
const ownPhone = more => ({ ...newKey('anna', 'PC-1', { model: '', phone: true, code: 'HHHH-1111-2222-3333' }), alone: false, root: false, ...more })
/** Somebody who has just been invited. */
const nothing = { registered: false, manage: false, recordings: false, keys: [], groups: [] }

/** Computers that have come with an installer. The last one asks from outside. */
function many(n) {
  return Array.from({ length: n }, (_, i) => ({ id: `n${i + 1}`, code: `NNNN-0000-0000-00${String(i + 1).padStart(2, '0')}`, name: `PC-${String(i + 1).padStart(2, '0')}`, user: i % 4 === 3 ? '' : `EXAMPLE\\user${i + 1}`, system: 'Windows 11 Pro 25H2',
    address: n > 6 && i === n - 1 ? '198.51.100.7' : `192.168.1.${21 + i}`, asked: 1798200000 + i * 60, outside: n > 6 && i === n - 1 }))
}
const versions = () => ({ state: 'testing', devices: [['PC-01', '0.9.2'], ['PC-02', '0.9.2', { back: '0.9.3', crashed: true }], ['PC-ACCOUNTING', '0.9.1', { late: true }], ['SRV-WEB01', '0.9.3', { old: false, trying: true }], ['SRV-DB01', '0.9.3', { old: false }]].map(([name, version, more]) => ({ id: name, name, version, signed: name !== 'PC-01', old: true, trying: false, back: '', crashed: false, late: false, ...more })) })

const noNews = { changes: [], connections: [], limited: [], new_key: false, alerts: [], problem: '' }
/** Everything that can wait for somebody who may confirm changes. */
function waitsForMe() {
  const now = Math.floor(Date.now() / 1000)
  return { ...noNews, new_key: true,
    connections: [{ id: 'c1', critical: true, direct: false, by: ['key'], device: 'SRV-DB01', username: 'peter', name: 'Peter Novák', computer: 'PC-PETER', kind: 'terminal', until: now + 28800, why: 'The backup has failed since Friday', late: now + 700 }],
    changes: [
      { number: 12, by: ['jana'], since: now - 4000, others: 1, who: ['anna', 'peter'], can: true, mine: false, part: false,
        facts: [{ what: 'person', more: true, who: 'martin', name: 'Martin Kováč' }, { what: 'key', more: true, who: 'martin', code: 'MMMM-1111-2222-3333' }, { what: 'right', more: true, who: 'martin', group: 'Servers', kinds: ['terminal', 'watch'] }] },
      { number: 13, by: ['peter'], since: now - 90000, others: 1, who: ['anna', 'jana'], can: true, mine: false, part: true, facts: [{ what: 'group', more: true, name: 'Databases' }] },
      { number: 11, by: ['anna'], since: now - 9000, others: 1, who: ['jana', 'peter'], can: false, mine: true, part: false, facts: [{ what: 'device', more: true, name: 'SRV-BACKUP', group: 'Servers', code: 'BBBB-1111-2222-3333' }] },
    ],
    limited: [{ id: 'w1', username: 'eva', name: 'Eva Malá', device: 'web01', on: 'SRV-WEB01', kinds: ['terminal', 'copy-from'], hours: 4, why: 'New certificate for the shop', asked: now - 600, mine: false }],
    alerts: [alert('a1', 'access.changed', { at: now - 300, who: ['jana', 'peter'], facts: [{ what: 'right', more: true, who: 'Technicians', role: true, group: 'Servers', kinds: ['terminal'] }] }), alert('a2', 'critical.alone', { at: now - 4000, who: ['peter'], device: 'SRV-DB01' })] }
}
const alert = (id, kind, more) => ({ id, at: 1798200000, kind, seen: false, ...more })
const alerts = () => [ // the newest first
  alert('a1', 'access.changed', { who: ['jana'], facts: [{ what: 'manages', more: true, who: 'peter' }, { what: 'device', more: true, name: 'SWITCH-3', group: 'Servers', address: '192.0.2.7', through: 'SRV-WEB01', opens: ['web 443', 'terminal 22'] }, { what: 'person', more: false, who: 'eva' }] }),
  alert('a2', 'access.refused', { who: ['peter'], of: 'jana', facts: [{ what: 'quiet', more: true }] }),
  alert('a3', 'critical.alone', { who: ['peter'], device: 'SRV-DB01' }),
  alert('a4', 'recording.failed', { device: 'SRV-DB01' }),
  alert('a14', 'rule.nobody', { who: ['peter'], device: 'SRV-DB01' }),
  alert('a5', 'silent-1', { kind: 'device.silent', device: 'SRV-OLD', at: 1798000000 }),
  alert('a6', 'phone.pause', { who: ['jana'] }),
  alert('a7', 'phone.reset', { who: ['peter'] }),
  alert('a10', 'device.apart', { device: 'SRV-DB01' }),
  alert('a11', 'device.behind', { device: 'SRV-DB01' }),
  alert('a12', 'device.ahead', { device: 'SRV-DB01' }),
  alert('a13', 'device.like', { device: 'PRINTER-9', of: 'SWITCH-3' }),
  alert('a8', 'access.older', { seen: true, who: ['peter'], device: 'SRV-DB01' }),
  alert('a9', 'access.changed', { seen: true, facts: everything }),
]
/** Whatever a change can do: the constants in server/remote/access/facts.go, both ways. */
const everything = [true, false].flatMap(more => [
  ...['person', 'manages', 'recordings', 'alone', 'key', 'phone', 'phones', 'quiet', 'one-admin'].map(what => ({ what, more, who: 'peter' })), { what: 'name', more: true, who: 'petra', was: 'peter' },
  { what: 'role', more, role: true, who: 'Technicians' }, { what: 'role', more: true, role: true, who: 'Admins', was: 'Technicians' }, { what: 'member', more, who: 'peter', name: 'Technicians' },
  { what: 'group', more, name: 'Servers' }, { what: 'group', more: true, name: 'PCs', was: 'Servers' }, { what: 'unscanned', more, name: 'Servers' }, { what: 'scanner', more, name: 'SCAN-1' }, { what: 'checked', more },
  { what: 'right', more, who: 'peter', group: 'Servers', kinds: ['terminal', 'watch', 'screen', 'screen-view', 'screen-direct', 'web', 'desktop', 'vnc', 'copy-to', 'copy-from'] }, { what: 'limited', more, who: 'peter', name: 'SRV-DB01', kinds: ['terminal'], until: 1798300000 },
  { what: 'rule', more, who: 'peter', name: 'SRV-DB01', group: 'Servers', kinds: ['terminal', 'copy-to'], ask: true, yes: [{ who: 'jana' }, { who: 'Admins', role: true }] }, { what: 'rule', more, who: 'Technicians', role: true, name: 'SRV-DB01', group: 'Servers', kinds: ['watch'] },
  { what: 'device', more, name: 'SRV-DB01', group: 'Servers' }, { what: 'device', more: true, name: 'SRV-DB02', was: 'SRV-DB01', group: 'Servers', was_group: 'PCs' }, { what: 'critical', more, name: 'SRV-DB01', ...(more && { others: 2 }), was_others: 1 },
  { what: 'recordings-key', more: true }, { what: 'recovery-key', more: true },
])

function connections() {
  const now = Math.floor(Date.now() / 1000), one = (id, more) => ({ id, kind: 'terminal', watchers: [], gap: false, mine: false, ...more })
  return [
    one('s1', { name: 'SRV-WEB01', watch: true, username: 'admin', computer: 'PC-ADMIN', since: now - 4000, mine: true, watchers: ['jana'] }),
    one('s2', { name: 'SRV-DB01', watch: true, username: 'peter.novak', computer: 'PC-PETER', since: now - 700, gap: true }),
    one('s3', { name: 'SRV-WEB01', watch: false, kind: 'watch', username: 'jana', computer: 'PC-JANA', since: now - 60 }),
    one('s4', { name: 'SRV-ODD', watch: false, username: 'eva', computer: 'NB-EVA', since: now - 5 }),
  ]
}

const at = text => new Date(text).getTime() / 1000
function recordings() {
  const one = (id, began, seconds, state, more) => ({ id, kind: 'terminal', began: at(began), until: at(began) + seconds, size: 4000, state, ...more })
  return [
    one('r4', '2026-12-26T09:12', 340, 'runs', { name: 'SRV-DB01', ok: true, username: 'jana', computer: 'PC-JANA' }),
    one('r3', '2026-12-25T18:00', 1200, 'missing', { ok: true, name: 'SRV-BACKUP', username: '', computer: '' }),
    one('r2', '2026-12-25T14:30', 3725, 'complete', { ok: true, name: 'SRV-FILES', username: 'peter.novak', computer: 'PC-PETER' }),
    one('r1', '2026-12-24T14:29', 65, 'incomplete', { name: 'SRV-WEB01', ok: true, username: 'admin', computer: 'PC-ADMIN' }),
    one('r5', '2026-12-20T15:00', -1, 'complete', { ok: true, name: 'SRV-CLOCK', username: 'admin', computer: 'PC-ADMIN' }), // its clock is a second behind
  ]
}

/** A line in each second, with 40 seconds of silence and a gap in the middle. */
const mark = (at, more) => ({ at, note: '', gap: 0, from: 0, to: 0, ...more })
function opened() {
  const began = at('2026-12-24T14:29') * 1000
  return {
    id: 'p1', kind: 'terminal', device: 'SRV-WEB01', username: 'admin', computer: 'PC-ADMIN', differs: false, began, until: began + 70_000, complete: false,
    problem: 'piece 14 is missing or in the wrong place: here is number 15',
    marks: [mark(200, { note: 'login root' }), mark(8_000, { note: 'watching jana' }), mark(51_500, { gap: 12_288, from: began + 11_000, to: began + 51_000 }), mark(60_000, { note: 'watched jana' })],
  }
}
function shown() {
  const list = [{ at: 0, cols: 100, rows: 30 }]
  for (let i = 1; i <= 30; i++) list.push({ at: i * 1000 + (i > 11 ? 40_000 : 0), output: Buffer.from(`\x1b[32mstep ${i} \x1b[0m of the update\r\n`).toString('base64') })
  return [list.slice(0, 7), list.slice(7, 20), list.slice(20)]
}

const fact = (what, path, more) => ({ do: what, path, name: '', size: 0, over: false, came: 0, sum: '', why: '', ...more })
const icons = (from, to, at) => Array.from({ length: to - from }, (_, i) => mark(at ?? 1000 + from + i, { file: fact('from', `/home/anna/icons/${from + i}.svg`, { size: 300, over: true, sum: 'ab'.repeat(32) }) }))
const file = (name, size, more) => ({ name, kind: 'file', size, time: 1798200000 - size, mode: 'rw-r--r--', ok: true, ...more })
const folders = {
  '/root': [file('backup', 0, { kind: 'folder' }), file('logs', 0, { kind: 'folder' }), file('notes.txt', 1200), file('invoice\\u202efdp.exe', 48_000, { ok: false }), file('quarterly-report-for-the-whole-company-2026-final-version.pdf', 8_400_000), file('update.sh', 2300, { mode: 'rwxr-xr-x' }), file('www', 0, { kind: 'link', ok: false })],
  '/root/logs': [file('access.log', 90_000)],
  '/var/www': [file('index.html', 700)],
}
/** Copy in copies.go. */
const copy = (id, more) => ({ id, to: false, names: [], more: 0, folder: '', path: '', files: 0, of: 1, bytes: 0, total: 0, left: 0, state: 'runs', same: null, waits: 0, how: '', why: '', detail: '', again: false, check: '', checked: 0, locked: '', tries: 0, scan: '', found: null, others: 0, makers: null, ...more })
/** The line of a folder, by its whole name: the ending stands in an element of its own. */
const entry = name => `[...document.querySelectorAll('[role=option]')].find(e => e.title.split('\\n')[0] === ${JSON.stringify(name)})`
const lists = (p, name) => until(p, `!!${entry(name)}`, `${name} isn’t listed`)
const dragged = { items: [], files: ['C:\\Windows\\win.ini'], dragOperationsMask: 1 }

function topScreen(rows) {
  const lines = ['top - 14:30:05 up 12 days,  3:11,  2 users,  load average: 0.31, 0.24, 0.18', 'Tasks: 148 total,   1 running, 147 sleeping', '%Cpu(s):  2.1 us,  0.8 sy, 96.9 id', '', '\x1b[7m    PID USER      PR  NI    VIRT    RES  %CPU  %MEM     TIME+ COMMAND\x1b[0m']
  for (let i = lines.length; i < rows - 1; i++) lines.push(`${String(1000 + i * 37).padStart(7)} root      20   0  ${40000 + i * 911}  ${900 + i * 7}   ${(i % 7 / 10).toFixed(1)}   0.${i % 10}   0:0${i % 10}.12 process-${i}`)
  return lines.join('\r\n')
}

const step = (p, x) => p.evaluate(`window.__step(${JSON.stringify(x)})`)
const monitors = [{ width: 400, height: 300, primary: true }, { width: 640, height: 480, primary: false }]
const state = (now, more) => ({ do: 'state', state: { now, monitor: 0, monitors, prompt: false, ...more } })
const seen = p => until(p, `window.__calls.filter(c => c[0] === 'Seen').at(-1)?.[2] === ${samples.pictures.at(-1).number}`, 'the pictures don’t stand in the window')
/** What was done since the last question. Movements only on demand. */
const acts = async (p, moves) => { await sleep(150); return JSON.parse(await p.evaluate(`JSON.stringify((window.__acts ?? []).splice(0)${moves ? '' : `.filter(a => a.do !== 'move')`})`)) }
/** Whether there is such a button without a text. */
const tool = label => `!!document.querySelector('button[aria-label="${label}"]')`
const same = (p, got, want) => p.check(JSON.stringify(got) === JSON.stringify(want), `${JSON.stringify(got)} instead of ${JSON.stringify(want)}`)

/** The screen of the PC, open and with the samples in it. */
async function screenOf(p) {
  await p.clickInTopBar(title)
  await p.clickInTopBar('Screen: PC-RECEPTION')
  await step(p, state('open'))
  await step(p, { do: 'pictures', pictures: samples.pictures })
  await seen(p)
}
/** The picture is the same as in Go: exactly, and photos nearly. */
async function drawnRight(p) {
  const got = await p.evaluate(`(async () => {
    const c = document.querySelector('canvas'), to = c.getContext('2d'), b = to.getImageData(0, 0, ${samples.exact}, c.height).data
    return { size: [c.width, c.height], sum: [...new Uint8Array(await crypto.subtle.digest('SHA-256', b))].map(x => x.toString(16).padStart(2, '0')).join(''),
      photo: ${JSON.stringify(samples.photo)}.map(([x, y]) => [...to.getImageData(x, y, 1, 1).data]) }
  })()`)
  p.check(got.size.join() === '400,300' && got.sum === samples.sum, `another picture: ${got.size} ${got.sum}`)
  samples.photo.forEach(([, , ...want], i) => p.check(want.every((v, k) => Math.abs(v - got.photo[i][k]) < 8), `the photo: ${got.photo[i]} instead of ${want}`))
}

/** What doesn't fit on the page or in the dialog on top of it: cut off, outside, on something else, or never filled in. */
const wrong = `(() => {
  const root = [...document.querySelectorAll('[role=dialog]')].filter(d => d.checkVisibility()).at(-1) ?? document.querySelector('[data-page]'), frame = root.getBoundingClientRect(), found = [], buttons = []
  for (const e of root.querySelectorAll('button, p, h1, h2, h3, label, legend, th, span, select, input[placeholder]')) {
    const r = e.getBoundingClientRect(), text = (e.innerText || e.title || e.placeholder || '').trim().slice(0, 60)
    if (!r.width || !r.height || !text || !e.checkVisibility() || e.closest('.sr-only')) continue
    if (r.right > frame.right + 1 || r.left < frame.left - 1) found.push('outside: ' + text)
    if (e.matches('select, input')) {
      const c = document.createElement('canvas').getContext('2d'), s = getComputedStyle(e), shown = e.selectedOptions?.[0].text ?? e.placeholder
      c.font = s.font
      if (c.measureText(shown).width > r.width - parseFloat(s.paddingLeft) - parseFloat(s.paddingRight) - (e.selectedOptions ? 18 : 2)) found.push('cut off: ' + shown)
    }
    if (e.tagName !== 'BUTTON') continue
    if (e.scrollWidth > e.clientWidth + 1) found.push('cut off: ' + text)
    const place = e.parentElement.getBoundingClientRect()
    if (r.left < place.left - 13 || r.right > place.right + 13) found.push('outside its place: ' + text)
    for (const [other, o] of buttons) if (!other.contains(e) && Math.min(r.right, o.right) - Math.max(r.left, o.left) > 1 && Math.min(r.bottom, o.bottom) - Math.max(r.top, o.top) > 1) found.push('on another button: ' + text)
    buttons.push([e, r])
  }
  for (const e of root.querySelectorAll('*')) if (e.scrollWidth > e.clientWidth + 13 /* a scroll bar may stand in the margin */ && e.clientWidth > 0 && getComputedStyle(e).overflowX !== 'hidden' && !e.closest('svg, input, select, button, .font-mono')) found.push('too wide: ' + e.innerText.trim().slice(0, 60))
  return [...new Set(found), ...root.innerText.match(/\\{\\w+[:}]/g) ?? []].join(' | ')
})()`

async function fits(p, what) {
  await sleep(200)
  await p.picture(what)
  const list = await p.evaluate(wrong)
  p.check(!list, `${what}: ${list}`)
}

export const cases = {
  'remote: every text in all languages': {
    async run(p) {
      const list = problems()
      p.check(!list.length, list.join('\n        '))
      for (const [lang, key, n, want] of [['sk', 'othersTitle', 2, 'Teraz musia súhlasiť 2 kolegovia'], ['sk', 'othersTitle', 5, 'Teraz musí súhlasiť 5 kolegov'], ['pl', 'othersTitle', 22, 'Teraz muszą wyrazić zgodę 22 osoby'], ['de', 'hoursN', 1, '1 Stunde'], ['de', 'hoursN', 5, '5 Stunden']]) p.check(say(lang, key, { n }) === want, say(lang, key, { n }))
    },
  },
  ...Object.fromEntries([[false, 'Strg+Alt+Pos1'], [true, 'Ctrl+Cmd+F']].map(([mac, out]) => [`remote: the keys in German${mac ? ', on a Mac' : ''}`, {
    scenario: { mac, lang: 'de', size: [1180, 720], remote: { devices: [server()] } },
    async run(p) {
      await p.clickInTopBar('Fernverwaltung')
      await p.clickInTopBar('Remotedesktop: SRV-WIN')
      await p.type('[data-page] form input:not([type=password])', 'anna')
      await p.type('[data-page] form input[type=password]', 'secret')
      await p.click('Anmelden')
      await step(p, state('open', { monitors: monitors.slice(0, 1) }))
      await step(p, { do: 'ready' })
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      const label = await p.evaluate(`document.querySelector('[data-page] textarea[aria-label]').getAttribute('aria-label')`)
      p.check(label.includes(out), label)
      await p.clickInTopBar('Weitere Tasten')
      await p.shows('Strg + Alt + Entf')
      await p.picture('')
    },
  }])),
  // The pages that people use most, in every language and in two widths. With --shots there are pictures to look at.
  ...Object.fromEntries(Object.keys(texts).flatMap(lang => [960, 800].map(width => [`remote: the pages in ${lang}, ${width} wide`, {
    scenario: { lang, size: [width, 720], remote: { devices: [web, pc(), device('db01', 'SRV-DB01', { connected: false, critical: 1 }), target()], running: connections(), touch: 60_000, updates: versions(), approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 },
      installers: [{ id: 'i1', group: 'Servers', by: 'jana', until: 1798900000, computers: 30, used: 12, stopped: false, own: true, outside: true, works: true }, { id: 'i2', group: 'Servers', by: 'anna', until: 1798000000, computers: 5, used: 5, stopped: false, own: false, works: false }],
      recordings: { recordings: recordings(), doubtful: ['SRV-OLD'], lists: [{ name: 'SRV-DB01', made: 0 }, { name: 'SRV-WEB01', made: at('2026-12-26T09:12') }] },
      access: { manage: true, two: true, colleague: true, confirm: 2, waiting: [newKey('jana', 'PC-JANA')], news: { ...waitsForMe(), alerts: alerts() }, groups: [{ id: 'g1', name: 'Servers' }, { id: 'g2', name: 'Databases' }],
        people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true)] }), somebody('peter', { name: 'Peter Novák', manages: true, recordings: true, alone: true, groups: [right('g1', true, true, { screen: true, direct: true, copy_to: true, copy_from: true, desktop: true })] })] } } },
    async run(p) {
      const w = (key, params) => say(lang, key, params), look = what => fits(p, what)
      const page = async key => { await p.clickInTopBar(w(key)); await sleep(150) }
      await page('title')
      await p.shows('SRV-WEB01')
      await look('01 devices')
      await p.click(w('addDevice'))
      await p.shows('curl')
      await look('02 add a device')
      await p.click(w('done'))
      await p.clickInTopBar(`${w('change')}: SRV-WEB01`)
      await look('03 change a device')
      await p.click(p.t('common.cancel'))
      await p.evaluate(`[...document.querySelectorAll('[role=tab], [role=tablist] button')].find(b => b.title.startsWith(${JSON.stringify(w('waitingPage'))})).click()`)
      await p.shows('SRV-DB01')
      await look('04 waiting')
      await p.click(w('lookAtIt'))
      await look('05 agree')
      await p.click(w('refuse'))
      await page('runningPage')
      await p.shows('PC-PETER')
      await look('06 running')
      await page('recordings')
      await p.shows('SRV-BACKUP')
      await look('07 recordings')
      await page('keysPage')
      await look('08 keys')
      await page('rightsPage')
      await p.shows('Peter Novák')
      await look('09 rights')
      await p.clickInTopBar(`${w('change')}: peter`)
      await look('10 what peter may')
      await p.click(p.t('common.cancel'))
      await page('installPage')
      await p.shows('PC-ACCOUNTING')
      await look('11 installation')
      await p.click(w('newInstaller'))
      await look('12 new installer')
      await p.click(p.t('common.cancel'))
      await page('devices')
      await p.clickInTopBar(`${w('terminal')}: SRV-WEB01`)
      await look('13 log in')
      await p.type('[role=dialog] input', 'root')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].at(-1).click()`)
      await p.shows(w('approveBoth'))
      await look('14 approve')
    },
  }]))),
  'remote: nobody sees it without the permission': {
    scenario: { remote: { state: { show: '' } } },
    async run(p) {
      await sleep(400)
      p.check(!(await p.evaluate(inTopBar)).includes(title), 'the top bar shows it')
      await p.called('Devices', 0)
    },
  },
  'remote: first the code of the server': {
    scenario: { lang: 'de', remote: { state: { show: 'compare' }, devices: [web] } },
    async run(p) {
      await p.clickInTopBar('Fernverwaltung')
      await p.shows('1111-2222-3333-4444')
      await p.called('Devices', 0)
      await p.picture('code')
      await p.click('Die Codes sind gleich')
      await p.calledWith('ServerCompared', '1111-2222-3333-4444')
      await p.shows('SRV-WEB01')
    },
  },
  'remote: another server at the address': {
    scenario: { remote: { state: { show: 'changed' }, devices: [web] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('This isn’t the server this app knows')
      const buttons = await p.evaluate(`[...document.querySelectorAll('[data-page] button')].map(b => b.innerText.trim() || b.title)`)
      p.check(buttons.join() === 'Light colours,Close remote management', `buttons: ${buttons}`)
      await p.called('Devices', 0)
    },
  },
  'remote: list': {
    scenario: { remote: { devices: [web, device('db01', 'SRV-DB01', { connected: false, group: 'Databases' }), device('only', 'SRV-WATCH', { terminal: false }), device('odd', 'SRV-ODD', { ok: false, group: '', terminal: false, watch: false })] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('SRV-ODD')
      const open = await p.evaluate(`[...document.querySelectorAll('[data-page] li')].filter(l => [...l.querySelectorAll('button')].some(b => b.innerText.trim() === 'Terminal' && !b.disabled)).map(l => l.querySelector('p').innerText)`)
      p.check(open.join() === 'SRV-WEB01 · Servers', `a terminal on: ${open}`)
      await p.shows('Nobody has confirmed this device as the server shows it now')
      await p.picture('all')
      await p.type('input[aria-label="Search devices"]', 'databases')
      await p.gone('SRV-WEB01')
      await p.shows('SRV-DB01')
      await p.type('input[aria-label="Search devices"]', 'nothing')
      await p.shows('No device matches “nothing”.')
    },
  },
  'remote: set up a server': {
    scenario: { remote: { state: { show: 'setup' }, touch: 700 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Set up remote management')
      await p.called('Devices', 0)
      await p.picture('1 begin')
      await p.click('Begin with my security key')
      await p.calledWith('SetUp', 'Servers', true, false)
      await p.shows('Touch the security key two times')
      await p.picture('2 touch')
      await p.shows('Save the recovery file')
      await p.click('Save the file…')
      await p.shows('AAAA-BBBB-CCCC-DDDD-\nEEEE-FFFF-GGGG-HHHH')
      p.check(await p.blocked('Go on'), 'it goes on before the code is written down')
      await p.picture('3 file')
      await p.evaluate(`document.querySelector('input[type=checkbox]').click()`)
      await p.click('Go on')
      await p.shows('proidentity remote confirm CCCC-1111-2222-3333')
      await p.picture('4 confirm')
    },
  },
  'remote: set up a server with the code from the phone': {
    scenario: { remote: { state: { show: 'setup' } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('How do you want to confirm connections?')
      await p.hides('Less secure')
      await p.click('Which keys work?')
      await p.shows('YubiKey Bio Series')
      await p.shows('YubiKey 4 and older')
      await p.picture('1 which keys')
      await p.click('Close')
      await p.evaluate(`document.querySelectorAll('input[name=how-confirm]')[1].click()`)
      await p.shows('A harmful program on this computer could connect to all the others, too, and watch recordings. If you lose this computer, you need the recovery file.')
      await p.hides('needs a PIN')
      await p.picture('2 warning')
      await p.click('Use a security key instead')
      await p.shows('needs a PIN')
      await p.evaluate(`document.querySelectorAll('input[name=how-confirm]')[1].click()`)
      await p.click('Go on')
      await p.calledWith('SetUp', 'Servers', true, true)
      await p.shows('Save the recovery file')
      await p.hides('Touch')
    },
  },
  // The long dialogs, the files and the player in every language.
  ...Object.fromEntries(Object.keys(texts).map(lang => [`remote: the dialogs in ${lang}`, {
    scenario: { lang, size: [960, 760], remote: { devices: [web, pc({ outside: true })], needsPermit: true, state: { domain: 'example.com', permit: { state: 'none', until: 0, company: '', domain: '' } }, recordings: { recordings: recordings() }, opened: opened(), shown: shown(), folders, touch: 50, onPhone,
      approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 },
      access: { manage: true, two: true, confirm: 2, codes: true, code: true, phone: true, phones: [{ id: 'p1', model: '', code: 'HHHH-1111-2222-3333' }], computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true)] }), somebody('peter', { manages: true })] } } },
    async run(p) {
      const w = (key, params) => say(lang, key, params), at = (key, more = '') => p.clickInTopBar(w(key) + more)
      await at('title')
      await p.shows(w('permitTitle'))
      await fits(p, '1 no permit')
      await p.click(w('permitAsk'))
      await fits(p, '2 ask for a permit')
      await p.click(w('done'))
      await at('change', ': SRV-WEB01')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === ${JSON.stringify(w('change'))}).click()`)
      await fits(p, '3 critical')
      await p.click(p.t('common.cancel'))
      await at('keysPage')
      await fits(p, '4 keys and computers')
      await p.click(w('addComputer'))
      await fits(p, '5 another computer')
      await p.click(p.t('common.cancel'))
      await p.click(w('recoverOpen'))
      await fits(p, '6 recovery')
      await p.click(p.t('common.cancel'))
      await at('recordings')
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith(${JSON.stringify(w('play') + ': SRV-WEB01')})).click()`)
      await fits(p, '7 why')
      await p.type('[role=dialog] input', 'Ticket 4711')
      await p.click(w('openIt'))
      await p.shows(w('marks'))
      await fits(p, '8 player')
      await at('devices')
      await at('terminal', ': SRV-WEB01')
      await p.type('[role=dialog] input', 'root')
      await p.evaluate(`[...document.querySelectorAll('[role=radio]')].find(b => b.innerText.trim() === ${JSON.stringify(w('phone'))}).click()`)
      await fits(p, '9 log in')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].at(-1).click()`)
      await p.shows(w('approvePhone'))
      await fits(p, '10 on the phone')
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click(w('files'))
      await lists(p, 'update.sh')
      await fits(p, '11 files')
    },
  }])),
  // Whoever decides has to read what the code from the phone costs: other computers, recordings, and the recovery file.
  ...Object.fromEntries(Object.entries({
    en: ['Remote management', 'Less secure than a security key (YubiKey)', 'connect to all the others', 'watch recordings', 'you need the recovery file'],
    sk: ['Vzdialená správa', 'Menej bezpečné ako bezpečnostný kľúč (YubiKey)', 'pripojiť aj ku všetkým ostatným', 'pozerať nahrávky', 'budete potrebovať súbor na obnovu'],
    cs: ['Vzdálená správa', 'Méně bezpečné než bezpečnostní klíč (YubiKey)', 'připojit i ke všem ostatním', 'sledovat nahrávky', 'budete potřebovat soubor pro obnovení'],
    pl: ['Zdalne zarządzanie', 'Mniej bezpieczne niż klucz bezpieczeństwa (YubiKey)', 'połączyć się także ze wszystkimi pozostałymi', 'oglądać nagrania', 'będziesz potrzebować pliku odzyskiwania'],
    hu: ['Távoli felügyelet', 'Kevésbé biztonságos, mint egy biztonsági kulcs (YubiKey)', 'az összes többihez is csatlakozhatna', 'megnézhetné a felvételeket', 'szüksége lesz a helyreállítási fájlra'],
    de: ['Fernverwaltung', 'Weniger sicher als ein Sicherheitsschlüssel (YubiKey)', 'auch mit allen anderen verbinden', 'Aufzeichnungen ansehen', 'brauchen Sie die Wiederherstellungsdatei'],
    it: ['Gestione remota', 'Meno sicuro di una chiave di sicurezza (YubiKey)', 'connettersi anche a tutti gli altri', 'guardare le registrazioni', 'Le serve il file di ripristino'],
    es: ['Administración remota', 'Menos seguro que una llave de seguridad (YubiKey)', 'conectarse también a todos los demás', 'ver las grabaciones', 'necesitará el archivo de recuperación'],
  }).map(([lang, [page, ...says]]) => [`remote: the choice and its warning in ${lang}`, {
    scenario: { lang, remote: { state: { show: 'setup' } } },
    async run(p) {
      await p.clickInTopBar(page)
      await p.evaluate(`document.querySelectorAll('input[name=how-confirm]')[1].click()`)
      for (const words of says) await p.shows(words)
      p.check(!(await p.evaluate('document.body.innerText')).includes('USB'), 'it speaks of a USB key')
      await fits(p, 'choice')
      await p.evaluate(`document.querySelector('fieldset button').click()`)
      await p.shows('YubiKey 5 FIPS Series')
      await fits(p, 'list')
    },
  }])),
  'remote: one code opens a connection': {
    scenario: { remote: { devices: [device('web01', 'SRV-WEB01')], access: { keys: [], code: true, codes: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true },
      approve: { device: 'SRV-WEB01', username: 'root', computer: 'PC-ANNA', kind: 'terminal', until: 1798300000, code: true } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Terminal: SRV-WEB01')
      await sleep(100)
      await p.type('[role=dialog] input', 'root')
      await p.click('Connect')
      await p.shows('The code opens exactly this:')
      const field = 'input[aria-label="Code from your phone"]', asks = more => p.evaluate(`window.__events['remote.key'](${JSON.stringify({ do: 'code', ...more })})`)
      await asks({})
      await sleep(150)
      p.check(await p.evaluate(`document.activeElement?.getAttribute('aria-label') === 'Code from your phone'`), 'somebody has to click into the field first')
      await p.picture('field')
      await p.type(field, '12345')
      await p.called('PIN', 0)
      await p.type(field, '123456')
      await p.calledWith('PIN', '123456')
      await asks({ sent: true })
      await asks({ why: 'wrong-code' })
      await p.shows('Wrong code. Is the clock on your phone right?')
      await p.picture('wrong')
      await p.type(field, '900001')
      await p.calledWith('PIN', '900001')
      await asks({ why: 'used-code' })
      await p.shows('This code was used already. The next one comes in')
      await p.picture('used')
      await p.click('Cancel')
      await p.called('Close', 1)
    },
  },
  'remote: a change with a code, and none for a computer of an own installer': {
    scenario: { remote: { access: { keys: [], code: true, codes: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false, people: [somebody('anna', { me: true, manages: true, recordings: true, keys: [], computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }] })] }, others: 0, facts: [{ what: 'quiet', more: true }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('confirms with the code from the phone')
      await p.picture('rights')
      await p.clickInTopBar('Switch off: Live view')
      await p.shows('Is this right?')
      await p.click('Confirm')
      await sleep(200)
      await p.picture('field')
      await p.type('[role=dialog] input[aria-label="Code from your phone"]', '900007')
      await p.shows('It counts now.')
    },
  },
  'remote: the first computer comes in without a code': {
    scenario: { remote: { access: { keys: [], code: true, codes: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false }, withoutCode: true, others: 0, state: { file_here: true }, facts: [{ what: 'device', more: true, name: 'PC-07', group: 'Servers', proven: true }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Your first computer')
      await p.shows('The recovery file lies on this computer. If it breaks, you can’t get back in.')
      await p.picture('1 empty')
      await p.click('For Windows…')
      await p.calledWith('NewInstaller', 'g1', 30, 7, false, false)
      await p.shows('Double-click it on that computer')
      await p.click('For Linux or a Mac')
      await p.called('NewInstaller', 1)
      await p.shows('Run this line there:')
      await p.shows('The computer then appears here…')
      await p.picture('2 line')
      await p.click('Save it somewhere else…')
      await p.shows('The file lies somewhere else now.')
      await p.gone('The recovery file lies on this computer.')
      await p.evaluate(`window.__scenario.remote.arrived = [{ group_id: 'g1', group: 'Servers', list: [{ id: 'n1', code: '', name: 'PC-07', user: 'peter', system: 'Windows 11', address: '192.168.1.7', asked: 1798200000, outside: false, proven: true }] }]`)
      await sleep(3_000) // the page asks every five seconds
      await p.shows('PC-07')
      await p.gone('Your first computer')
      await p.click('Let in 1')
      await p.shows('PC-07')
      await p.picture('3 let in')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].at(-1).click()`)
      await p.shows('It counts now.')
      await p.hides('Code from your phone')
    },
  },
  'remote: a second computer types 16 characters': {
    scenario: { remote: { access: { keys: [], code: true, codes: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false, people: [somebody('anna', { me: true, manages: true })] }, joins: { name: 'LAPTOP-ANNA', address: '192.168.1.23' }, others: 1, who: ['anna'], again: 8, facts: [{ what: 'computer', more: true, who: 'anna', name: 'LAPTOP-ANNA', code: 'LLLL-1111-2222-3333' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('You confirm with the code from your phone')
      await p.picture('1 keys')
      await p.click('Add a computer')
      await p.shows('JJJJ-1111-2222-3333')
      await p.picture('2 characters')
      await p.shows('LAPTOP-ANNA at 192.168.1.23 wants to connect as you. Go on only if you are sitting in front of it yourself.')
      await p.picture('3 asks')
      await p.click('Go on')
      await p.shows('anna confirms with the code from the phone, on LAPTOP-ANNA. Less secure than a security key')
      await p.click('Confirm')
      await sleep(200)
      await p.type('[role=dialog] input[aria-label="Code from your phone"]', '900001')
      await p.shows('You have signed this. Did you really want it?')
      await p.hides('LLLL-1111-2222-3333', 'it shows a code that nobody can compare')
      await p.click('Confirm')
      await sleep(200)
      await p.type('[role=dialog] input[aria-label="Code from your phone"]', '900002')
      await p.shows('It counts now.')
    },
  },
  'remote: this is the second computer': {
    scenario: { remote: { state: { show: 'compare' }, access: { registered: false, keys: [], codes: true, own: '' } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('I use it on another computer already')
      await p.type('input[aria-label="16 characters"]', 'jjjj 1111 2222 9999')
      await p.click('Go on')
      await p.shows('These aren’t the characters that the other computer shows now.')
      await p.picture('other')
      await p.type('input[aria-label="16 characters"]', 'jjjj 1111 2222 3333')
      await p.click('Go on')
      await p.shows('Your first computer')
      await p.evaluate(`Object.assign(window.__scenario.remote.access, { registered: false, code: false, joining: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '' }] })`)
      await p.click('Security keys')
      await sleep(3_000) // the page asks every five seconds
      await p.shows('Now go on at the other computer. Then it opens here by itself.')
      await p.picture('waits')
    },
  },
  'remote: a new phone for the codes': {
    scenario: { remote: { access: { keys: [], code: true, codes: true, colleague: false, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false, new_phones: [{ person: 'id-anna', username: 'anna', code: 'NNNN-1111-2222-3333', me: true }] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('Your codes come from a new phone')
      await p.shows('proidentity remote confirm NNNN-1111-2222-3333')
      await p.picture('mine')
      await p.evaluate(`Object.assign(window.__scenario.remote.access, { colleague: true, new_phones: [{ person: 'id-jana', username: 'jana', code: 'NNNN-4444-5555-6666', me: false }], keys: [{ id: 'k1', model: 'YubiKey 5C', code: 'KKKK-1111-2222-3333' }] })`)
      await sleep(3_000)
      await p.click('Waiting for you\n1')
      await p.shows('jana has a new phone')
      await p.picture('of a colleague')
      await p.click('Confirm the new phone')
      await p.shows('The new phone counts now.')
      await p.gone('jana has a new phone')
    },
  },
  'remote: the first security key is confirmed with the code from the phone': {
    scenario: { remote: { access: { keys: [], codes: true, code: true, next: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false, people: [somebody('anna', { me: true, manages: true })] }, others: 0, facts: [{ what: 'key', more: true, who: 'anna', code: 'KKKK-4444-5555-6666' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('It is registered. Confirm it with the code from your phone.')
      await p.hides('present key')
      await p.picture('next')
      await p.click('Confirm')
      await p.shows('New security key of anna')
      await p.click('Confirm')
      await sleep(200)
      await p.type('[role=dialog] input[aria-label="Code from your phone"]', '900003')
      await p.shows('It counts now.')
    },
  },
  'remote: later a security key, and the code goes': {
    scenario: { remote: { access: { keys: [{ id: 'k1', model: 'YubiKey 5C', code: 'KKKK-1111-2222-3333' }], codes: true, code: true, computers: [{ id: 'c1', model: 'PC-ANNA', code: '', here: true }], one_admin: true, two: false, people: [somebody('anna', { me: true, manages: true })] }, others: 0, facts: [{ what: 'computer', more: false, who: 'anna', name: 'PC-ANNA' }, { what: 'own-key', more: true, who: 'anna' }, { what: 'codes', more: false }, { what: 'recordings-key', more: true }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('You have a security key now. Switch the code off? That is safer.')
      await p.picture('1 offer')
      await p.click('Switch the code off')
      await p.shows('Codes from the phone don’t count any more')
      await p.shows('anna no longer confirms on PC-ANNA')
      await p.picture('2 change')
      await p.evaluate(`window.__scenario.remote.access.code = false`)
      await p.click('Confirm')
      await p.shows('It counts now.')
      await p.gone('Switch the code off?')
    },
  },
  'remote: codes are allowed later, and the page says what that costs': {
    scenario: { remote: { access: { one_admin: true, two: false, people: [somebody('anna', { me: true, manages: true })] }, others: 0, facts: [{ what: 'codes', more: true }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Nobody confirms with the code from the phone')
      await p.clickInTopBar('Allow: Code from the phone')
      await p.shows('watch recordings')
      await p.shows('People may confirm with the code from the phone, without a security key')
      await p.picture('allow')
      await p.click('Confirm')
      await p.shows('It counts now.')
      await p.calledWith('SetCodes', 7, true)
      await p.shows('People may also confirm with the code from the phone')
      await p.clickInTopBar('Switch off: Code from the phone')
      await p.hides('Less secure')
    },
  },
  'remote: a colleague who confirms with a code is let in': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true })], codes: true, waiting: [newKey('peter', 'PC-PETER', { by_code: true, model: 'PC-PETER' })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n1')
      await p.shows('New computer: peter')
      await p.click('Compare the code')
      await p.shows('peter has no security key and confirms with the code from the phone. That is less secure.')
      await p.picture('compare')
    },
  },
  'remote: the only computer is lost': {
    scenario: { remote: { access: { registered: false, manage: false, recordings: false, keys: [], codes: true, computers: [{ id: 'c0', model: 'PC-OLD', code: '' }], own: '', groups: [] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Use this computer, too')
      await p.shows('Is the other computer gone?')
      await p.picture('1 other')
      await p.click('Open with the recovery file')
      await p.click('Choose a file…')
      await p.type('[role=dialog] input[maxlength="60"]', 'aaaa bbbb cccc dddd eeee ffff gggg hhhh')
      await p.picture('2 file')
      await p.click('Confirm')
      await p.calledWith('Recover', 'aaaa bbbb cccc dddd eeee ffff gggg hhhh', [], true, true, false, false)
      await p.shows('You confirm with the code from your phone')
    },
  },
  'remote: the first look needs a security key': {
    scenario: { remote: { access: { registered: false, manage: false, recordings: false, keys: [], own: '', groups: [] }, touch: 500 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Register your security key')
      await p.hides('Who may what')
      await p.picture('register')
      await p.click('Register')
      await p.shows('Touch the security key two times')
      await p.click('Cancel')
      await p.shows('nobody touched the security key or typed the code in time, or it was cancelled')
      await p.picture('cancelled')
      await p.click('Register')
      await p.shows('Read this code to a colleague')
      await p.shows('OOOO-1111-2222-3333')
      await p.picture('code')
    },
  },
  'remote: somebody else has registered a key in my name': {
    scenario: { remote: { access: { registered: false, manage: false, recordings: false, keys: [], own: '', foreign: true, groups: [] } } },
    async run(p) {
      const told = 'Somebody has registered a security key in your name, but not in this app.'
      await p.clickInTopBar(title)
      await p.shows(told)
      await p.shows('Don’t read out a code.')
      await p.hides('Read this code to a colleague')
      await p.picture('theirs')
      await p.click('Register')
      await p.shows('OOOO-1111-2222-3333')
      await p.shows(told)
      await p.hides('Don’t read out a code.') // this one is mine
      await p.picture('both')
    },
  },
  'remote: two keys wait for one person': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true })], waiting: [newKey('peter', 'PC-PETER', { several: true }), newKey('peter', 'PC-9', { several: true, code: 'EEEE-1111-2222-3333' })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n2')
      await p.click('Compare the code')
      await p.shows('More than one key waits for peter, so one of them may be a stranger’s.')
      await p.picture('')
    },
  },
  'remote: recordings always stay open for somebody, and a key can’t remove itself': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true, recordings: true })], keys: [{ id: 'k1', model: 'YubiKey 5C', code: 'KKKK-1111-2222-3333' }, { id: 'k2', model: 'YubiKey 5C', code: 'KKKK-4444-5555-6666' }] }, draftFails: 'last-viewer: access: nobody', touch: 50 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.clickInTopBar('Change: anna')
      await p.click('Go on')
      await p.shows('First let somebody else see them.')
      await p.picture('recordings')
      await p.click('Cancel')
      await p.evaluate(`Object.assign(window.__scenario.remote, { draftFails: '', touchFails: 'key-goes: securitykey: unknown' })`)
      await p.click('Security keys')
      await p.click('Remove')
      await p.shows('Remove this security key?')
      await p.click('Remove')
      await p.shows('Plug in the one that stays.')
      await p.picture('key')
    },
  },
  'remote: all keys are lost': {
    scenario: { lang: 'sk', remote: { access: { registered: false, manage: false, recordings: false, keys: [], own: '', groups: [] } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.click('Otvoriť súborom na obnovu')
      await p.click('Vybrať súbor…')
      await p.shows('proidentity-recovery.json')
      p.check(await p.blocked('Zaregistrovať nový kľúč'), 'it goes on without the code')
      await p.type('[role=dialog] input[maxlength="60"]', 'aaaa bbbb cccc dddd eeee ffff gggg hhhh')
      await p.picture('file')
      await p.click('Zaregistrovať nový kľúč')
      await p.calledWith('Recover', 'aaaa bbbb cccc dddd eeee ffff gggg hhhh', [], true, false, false, false)
      await p.shows('Vaše bezpečnostné kľúče')
    },
  },
  'remote: the only key is lost, but there is a colleague': {
    scenario: { lang: 'sk', remote: { access: { registered: true, manage: false, next: false } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.click('Bezpečnostné kľúče')
      await p.shows('Otvoriť súborom na obnovu') // for whoever has no colleague
      await p.click('Pridať bezpečnostný kľúč')
      await p.shows('Teraz kľúč, ktorý už máte')
      await p.picture('lost')
      await p.click('Stratil sa: potvrdí kolega')
      await p.shows('Prečítajte tento kód kolegovi')
      await p.shows('OOOO-1111-2222-3333')
    },
  },
  'remote: a second key of one’s own': {
    scenario: { remote: { access: { registered: true, keys: [{ id: 'k1', model: 'YubiKey 5 Series with NFC', code: 'KKKK-1111-2222-3333' }], next: false, people: [somebody('anna', { me: true })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('Add a second key and keep it in another place.')
      await p.picture('one')
      await p.click('Add a security key')
      await p.shows('Now a key that you already have')
      await p.called('ConfirmOwn', 0)
      await p.picture('present key')
      await p.click('Confirm with my present key')
      await p.shows('It counts only when jana has confirmed it, too.')
      await p.click('Confirm')
      await p.shows('YubiKey 5C')
      await p.hides('Add a second key')
      await p.picture('two')
      await p.click('Remove') // the last one in the list
      await p.shows('Remove this security key?')
      await p.click('Remove')
      await p.calledWith('RemoveKey', 7, 'id-anna', 'k2')
    },
  },
  'remote: a key that doesn’t fit': {
    scenario: { remote: { access: { registered: false, manage: false, recordings: false, keys: [], own: '', groups: [] }, touchFails: 'key-firmware: YubiKey 5 Series with NFC|5.4.3|5.7', touch: 50 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Register')
      await p.shows('This key (YubiKey 5 Series with NFC) has firmware 5.4.3. It needs 5.7 or newer, and that can’t be updated.')
      await p.shows('Which keys work?')
      await p.picture('')
    },
  },
  'remote: who may what': {
    scenario: { remote: {
      access: { waiting: [newKey('jana', 'PC-JANA', { name: 'Jana Nováková' })],
        people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true), right('g2', true, true)] }), somebody('peter', { name: 'Peter Novák', groups: [right('g1', true, false)] })],
        roles: [{ id: 'r1', name: 'Technicians', people: ['peter'], manages: false, recordings: false, groups: [right('g2', true, false)] }], groups: [{ id: 'g2', name: 'Databases' }, { id: 'g1', name: 'Servers' }] },
      changed: newKey('jana', 'PC-OTHER'), // the server says something else when it is confirmed
      known: { people: [{ id: 'id-eva', username: 'eva', name: 'Eva Malá' }], roles: [{ id: 'r1', name: 'Technicians', people: ['anna', 'peter'], without: ['eva'], manages: false, recordings: false, groups: [right('g2', true, false)] }, { id: 'r2', name: 'Helpdesk', people: [], without: ['eva'], manages: false, recordings: false, groups: [] }] },
    } },
    async run(p) {
      const box = label => p.evaluate(`document.querySelector('[role=dialog] input[aria-label="${label}"]').click()`)
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n1')
      await p.shows('PC-JANA')
      await p.click('Compare the code')
      await p.shows('JJJJ-1111-2222-3333')
      await p.hides('Confirm changes')
      await p.picture('code')
      await p.click('The codes are the same')
      await box('Servers: Terminal')
      await p.picture('rights')
      await p.click('Go on')
      await p.shows('This has changed meanwhile, so nothing was confirmed.')
      const [[, asked, give]] = await p.calls('ConfirmKey')
      p.check(asked.computer === 'PC-JANA' && asked.code === 'JJJJ-1111-2222-3333' && !give.manages && !give.recordings && give.groups.length === 1 && give.groups[0].terminal && !['watch', 'screen', 'see', 'direct', 'copy_to', 'copy_from'].some(k => give.groups[0][k]), JSON.stringify([asked, give]))
      await p.click('Cancel')
      await p.shows('PC-OTHER')

      await p.click('Who may what')
      await p.shows('Databases: Terminal, Live view')
      await p.picture('all')
      await p.clickInTopBar('Change: peter')
      await box('Servers: Live view')
      await p.picture('person')
      await signs(p)
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', true, true)] })
      await p.toast('Now jana has to confirm it.')
      await p.gone('Is this right?')
      await p.clickInTopBar('Change: Technicians')
      await p.shows('Members: anna, peter')
      await p.shows('No security key or phone yet: eva. Confirm the role again once they have one.')
      await p.shows('Confirmed until now: peter')
      await p.picture('role')
      await p.click('Cancel')
      await p.click('Give a role rights')
      await p.shows('Helpdesk · nobody')
      await p.shows('No security key or phone yet: eva.')
      await p.click('Close')
      await p.click('Let somebody in')
      await p.shows('Eva Malá')
      await p.click('Invite')
      await p.calledWith('Invite', 'id-eva')
      await p.shows('Invited')
      await p.picture('invite')
    },
  },
  'remote: a colleague is faster while a dialog is open': {
    scenario: { remote: { devices: [web], access: { people: [somebody('anna', { me: true, manages: true, recordings: true }), somebody('peter', { groups: [right('g1', true, false)] })] } } },
    async run(p) {
      const faster = people => p.evaluate(`Object.assign(window.__scenario.remote, { list: window.__scenario.remote.list ? window.__scenario.remote.list + 1 : 8 }) && ${people} && (window.__scenario.remote.access.people[1].groups = [])`)
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Servers: Terminal')
      await p.clickInTopBar('Change: peter')
      await faster(true)
      await sleep(5500) // the page behind it knows the new list now
      await p.click('Go on')
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', true, false)] })
      await p.shows('Somebody else has changed something at the same moment.')
      await p.picture('faster')
      await p.click('Cancel')
      await p.hides('Servers: Terminal')
      await p.click('Devices')
      await p.clickInTopBar('Change: SRV-WEB01')
      await faster(false)
      await sleep(5500)
      await p.click('Go on')
      await p.calledWith('SetDevice', 8, 'web01', 'SRV-WEB01', 'g1', '')
      await p.shows('Somebody else has changed something at the same moment.')
    },
  },
  'remote: add a device': {
    scenario: { remote: { devices: [web], waiting: [{ code: 'DDDD-1111-2222-3333', computer: 'db01.example.com', system: 'Ubuntu 24.04.1 LTS', address: '192.0.2.7', asked: 0 }], touch: 500 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Add a device')
      await p.shows('curl -fsS https://vpn.example.com/')
      await p.picture('line')
      await p.evaluate(`[...document.querySelectorAll('[role=radio]')].find(b => b.innerText.trim() === 'Windows').click()`)
      await p.shows('in a PowerShell that you have started as administrator')
      await p.hides('curl')
      await p.picture('line for Windows')
      await p.evaluate(`[...document.querySelectorAll('[role=radio]')].find(b => b.innerText.trim() === 'Linux or Mac').click()`)
      await p.click('Copy')
      await p.shows('Copied')
      p.check((await p.evaluate('window.__clipboard')).startsWith('curl -fsS https://vpn.example.com/'), 'nothing is copied')
      await p.click('Close')
      await p.shows('New devices')
      await p.picture('waiting')
      await p.evaluate(`window.__scenario.remote.waiting.push({ code: 'EEEE-1111-2222-3333', computer: 'mail', system: 'Debian', address: '192.0.2.8', asked: 0 })`)
      await p.click('Add a device')
      await sleep(2500) // the list is asked every 5 seconds
      await p.shows('EEEE-1111-2222-3333') // by itself, as soon as it has asked
      await p.evaluate(`window.__scenario.remote.waiting.pop()`)
      await p.click('They differ')
      await sleep(2500)
      await p.gone('192.0.2.8')
      await p.click('Compare the code')
      await p.shows('DDDD-1111-2222-3333')
      await p.picture('code')
      await p.called('AddDevice', 0)
      await p.click('The codes are the same')
      await p.type('[role=dialog] input', 'SRV-DB01')
      await p.picture('name')
      await signs(p)
      await p.shows('Touch your security key')
      await p.picture('touch')
      await p.calledWith('AddDevice', 7, 'DDDD-1111-2222-3333', 'SRV-DB01', 'g1', '')
      await p.shows('SRV-DB01')
      await p.gone('New devices')
      await p.clickInTopBar('Change: SRV-DB01')
      await p.click('Remove')
      await p.shows('Remove SRV-DB01?')
      await p.click('Remove')
      await p.calledWith('RemoveDevice', 7, 'new')
    },
  },
  'remote: what a connection asks the security key': {
    scenario: { remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', until: 1798300000 } } },
    async run(p) {
      await terminal(p)
      await p.shows('Touch your security key')
      await p.shows('With that you approve exactly this:')
      await p.shows('PC-1, as anna')
      await p.picture('touch')
      await p.evaluate(`window.__step({ do: 'approved' }); window.__step({ do: 'password' })`)
      await p.shows('Password of root on SRV-WEB01')
      await p.evaluate(`window.__step({ do: 'end', why: 'key-unknown' })`)
      await p.shows('This isn’t one of your confirmed security keys.')
      await p.has('Connect again')
    },
  },
  'remote: a hacked PC can’t fill the memory with pictures': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      // A photo of the samples, alone in a part of its own.
      const photo = samples.pictures.map(x => { const b = Buffer.from(x.data, 'base64'), photos = b.subarray(4 + b.readUInt32LE(0)); return photos.subarray(0, photos.indexOf(Buffer.from([0xff, 0xd9])) + 2) }).find(b => b.length > 2)
      const frame = photo.indexOf(Buffer.from([0xff, 0xc0])), high = photo.readUInt16BE(frame + 5), wide = photo.readUInt16BE(frame + 7)
      const part = (jpeg, more) => {
        const raw = Buffer.alloc(17)
        raw.writeUInt32LE(13)
        raw[4] = 3
        ;[0, 0, wide, high].forEach((n, i) => raw.writeInt16LE(n, 5 + 2 * i))
        raw.writeUInt32LE(jpeg.length, 13)
        const packed = zlib.deflateRawSync(raw), size = Buffer.alloc(4)
        size.writeUInt32LE(packed.length)
        return { number: 1, monitor: 0, width: 400, height: 300, first: false, last: false, data: Buffer.concat([size, packed, jpeg]).toString('base64'), ...more }
      }
      const huge = Buffer.from(photo.subarray(frame, frame + 19)) // a second size, after the one that is checked
      huge.writeUInt16BE(65000, 5)
      huge.writeUInt16BE(65000, 7)
      const twice = Buffer.concat([photo.subarray(0, frame + 19), huge, photo.subarray(frame + 19)])
      const refused = 'The device sends pictures that this app can’t show.'
      const nothing = zlib.deflateRawSync(Buffer.alloc(4)), empty = Buffer.concat([Buffer.from([nothing.length, 0, 0, 0]), nothing]).toString('base64')
      const send = async pictures => {
        await step(p, state('open'))
        await step(p, { do: 'pictures', pictures })
        await sleep(400)
        const no = await p.evaluate(`document.body.innerText.includes(${JSON.stringify(refused)})`)
        if (no) await p.click('Connect again')
        await sleep(200)
        return no
      }
      await p.clickInTopBar(title)
      await p.clickInTopBar('Screen: PC-RECEPTION')
      p.check(!await send([part(photo, { first: true, last: true })]), 'the photo by itself is refused')
      p.check(await send([part(twice, { first: true, last: true })]), 'a photo with two sizes is taken')
      const often = Math.floor(400 * 300 / (wide * high)) + 1
      p.check(await send(Array.from({ length: often }, (_, i) => part(photo, { first: i === 0 }))), 'more points than the screen has are taken')
      p.check(await send(Array.from({ length: 1100 }, (_, i) => ({ ...part(photo), data: empty, first: i === 0 }))), 'a change without an end is taken')
    },
  },
  'remote: the reason below is Slovak, too': {
    scenario: { lang: 'sk', remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await sleep(200)
      const ends = async (why, detail) => {
        await p.evaluate(`window.__step(${JSON.stringify({ do: 'end', why, detail })})`)
        await sleep(100)
      }
      await p.clickInTopBar('Terminál: SRV-WEB01')
      await p.type('[role=dialog] input', 'root')
      await p.click('Pripojiť')
      await sleep(200)
      await ends('withdrawn', 'the right to use this device was taken away')
      await p.shows('Právo používať toto zariadenie bolo odobraté.')
      p.check(!await p.evaluate(`document.body.innerText.includes('taken away')`), 'the English reason is still there')
      await p.picture('reason')
      await p.click('Pripojiť znova')
      await sleep(200)
      await ends('error', 'dial tcp: something odd')
      await p.shows('Pre podporu, po anglicky: dial tcp: something odd')
    },
  },
  'remote: the X of the window asks before it takes a connection away': {
    scenario: { remote: { devices: [web] } },
    async run(p) {
      const hidden = () => p.evaluate(`window.__hidden ?? 0`)
      await terminal(p)
      // Also from another page of the app.
      const x = () => p.evaluate(`window.__events['remote.leaving'](1)`)
      await x()
      await p.shows('End the connection, too?')
      await p.picture('leave')
      await p.click('Cancel')
      p.check(await hidden() === 0 && (await p.calls('CloseAll')).length === 0, 'Cancel does something')
      await x()
      await p.click('Keep it running')
      await sleep(100)
      p.check(await hidden() === 1 && (await p.calls('CloseAll')).length === 0, 'the window isn’t hidden, or the connection has ended')
      await x()
      await p.click('End it')
      await sleep(100)
      p.check(await hidden() === 2 && (await p.calls('CloseAll')).length === 1, 'the connection goes on')
    },
  },
  'remote: the phone instead of the key': {
    scenario: { lang: 'sk', remote: { devices: [web], access: { phone: true }, onPhone, approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_from: true, until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await sleep(200)
      await p.clickInTopBar('Terminál: SRV-WEB01')
      await p.type('[role=dialog] input', 'root')
      await p.evaluate(`[...document.querySelectorAll('[role=radio]')].find(b => b.innerText.trim() === 'Telefón').click()`)
      await p.picture('choice')
      await p.click('Pripojiť')
      await p.shows('Potvrďte to v telefóne')
      await p.shows('FFFF-1111-2222-3333')
      const [[, login]] = await p.calls('Connect')
      p.check(login.phone === true, JSON.stringify(login))
      const rows = JSON.parse(await p.evaluate(`JSON.stringify([...document.querySelectorAll('dl > div')].map(r => [...r.children].map(c => c.innerText)))`))
      same(p, rows, onPhone.fields.filter(f => f.label !== 'Code').map(f => [f.label, f.value])) // the words of the phone
      await p.picture('waits')
      await p.click('Zrušiť')
      await p.called('Close', 1)
      await p.shows('Spojenie ste ukončili.')
      await p.click('Pripojiť znova')
      await p.shows('Potvrďte to v telefóne')
      await p.evaluate(`window.__step({ do: 'end', why: 'denied', other: 'key', detail: 'it was denied on the phone' })`)
      await p.shows('V telefóne to bolo odmietnuté.')
      p.check(await p.evaluate(`document.body.innerText.split('V telefóne to bolo odmietnuté.').length`) === 2, 'it says so twice')
      await p.picture('denied')
      await p.click('Potvrdiť bezpečnostným kľúčom')
      await p.shows('Dotknite sa bezpečnostného kľúča')
      await p.click('Potvrdiť v telefóne') // while the key waits
      await p.shows('Potvrďte to v telefóne')
      same(p, (await p.calls('Connect')).map(([, l]) => l.phone), [true, true, false, true])
      await p.evaluate(`window.__step({ do: 'end', why: 'phone-busy', detail: '1798299965' })`)
      await p.shows('Ak ste ju práve teraz nevyvolali tu, odmietnite ju.')
    },
  },
  'remote: the phone at every kind of connection': {
    scenario: { remote: { devices: [pc(), target()], access: { phone: true }, running: connections(), onPhone, approve: { device: 'PC-RECEPTION', username: 'anna', computer: 'PC-1', kind: 'screen', until: 1798300000 } } },
    async run(p) {
      const wishes = async name => (await p.calls(name)).map(a => a.at({ Screen: 2, Page: 3 }[name] ?? 1))
      await p.clickInTopBar(title)
      await p.clickInTopBar('Screen: PC-RECEPTION')
      await p.shows('Touch your security key')
      await p.picture('key')
      await p.evaluate(`window.__step({ do: 'end', why: 'key-cancelled', other: 'phone' })`) // in Windows' own window
      await p.shows('nobody touched the security key or typed the code in time, or it was cancelled')
      await p.picture('cancelled')
      await p.click('Approve on the phone')
      await p.shows('Approve it on your phone')
      await p.picture('phone')
      same(p, await wishes('Screen'), [false, true])
      await p.clickInTopBar('Close PC-RECEPTION')
      await p.clickInTopBar('Devices')
      await p.clickInTopBar('Web page: SWITCH-3') // the app remembers the choice
      await p.shows('Approve it on your phone')
      await p.click('Approve with the security key')
      await p.shows('Touch your security key')
      same(p, await wishes('Page'), [true, false])
      await p.clickInTopBar('Close SWITCH-3')
      await p.clickInTopBar('Running')
      await p.clickInTopBar('Watch: SRV-DB01, peter.novak')
      await p.shows('Touch your security key')
      await p.click('Approve on the phone')
      await p.shows('Approve it on your phone')
      await p.evaluate(`window.__step({ do: 'end', why: 'no-answer', other: 'key' })`)
      await p.shows('Nobody has answered on the phone in time.')
      await p.click('Connect again')
      await p.shows('Approve it on your phone')
      same(p, await wishes('Watch'), [false, true, true])
    },
  },
  'remote: why the phone isn’t asked': {
    scenario: { remote: { devices: [web], access: { keys: [], phone: true, phones: [{ id: 'p1', model: '', code: 'HHHH-1111-2222-3333' }] }, onPhone, approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', until: 1798300000 } } },
    async run(p) {
      await terminal(p)
      const time = await p.evaluate(`new Date(1798300020000).toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })`) // never too early
      // Somebody with a stolen password may have asked, so the app never tells the person just to answer.
      for (const [why, words] of [['phone-busy', `If you didn’t just ask for it here, deny it. Otherwise answer it, or wait until ${time}.`], ['phone-pause', `denied or not answered, so your phone isn’t asked before ${time}.`], ['phone-limit', `It works again from ${time}.`],
        ['phone-away', 'ProIdentity doesn’t answer right now'], ['phone-off', 'Approving on the phone isn’t set up on the server.'], ['no-phone', 'This can’t be approved on your phone.']]) {
        await p.shows('Approve it on your phone')
        p.check(!await p.has('Approve with the security key'), 'there is no security key')
        await p.evaluate(`window.__step({ do: 'end', why: '${why}', detail: '${words.includes(time) ? 1798299965 : ''}' })`)
        await p.shows(words)
        await p.hides('1798299965')
        if (why === 'phone-pause') await p.picture('pause')
        await p.click('Connect again')
      }
    },
  },
  'remote: a phone instead of a security key': {
    scenario: { remote: { access: { ...nothing, add_phone: true }, registers: ownPhone(), phoneTakes: 600 } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Register your security key')
      await p.shows('without a security key')
      await p.picture('1 choice')
      await p.click('Add phone')
      await p.shows('Approve it on your phone')
      await p.shows('Register phone')
      await p.picture('2 asked')
      await p.clickInTopBar('Devices') // it goes on meanwhile
      await p.clickInTopBar('Security keys')
      await p.shows('Your phone waits to be confirmed') // nobody has to compare anything first
      await p.hides('HHHH-1111-2222-3333')
      await p.picture('3 waits')
      await p.click('Compare the code')
      await p.shows('Does this code stand there?')
      await p.shows('HHHH-1111-2222-3333')
      await p.picture('4 compared later')
      await p.click('Yes')
      await p.hides('HHHH-1111-2222-3333')
      await p.evaluate(`Object.assign(window.__scenario.remote.access, { own_phone: null, phone: true, registered: true, phones: [{ id: 'p1', model: '', code: 'HHHH-1111-2222-3333', not_compared: true }] })`)
      await until(p, `document.body.innerText.includes('Your phones')`, 'the phone doesn’t count')
      await p.shows('Code not compared. It works all the same.')
      await p.shows('For your connections the phone is enough.')
      p.check(!await p.has('Remove'), 'the only phone takes itself away')
      await p.picture('5 counts')
      await p.clickInTopBar('Light colours')
      await p.picture('6 light')
    },
  },
  'remote: a phone that isn’t mine': {
    scenario: { lang: 'sk', remote: { access: { ...nothing, add_phone: true, own_phone: ownPhone() } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.click('Porovnať kód')
      await p.shows('Je tam tento kód?')
      await p.picture('question')
      await p.click('Nie, iný')
      await p.shows('nikto ho nesmie potvrdiť')
      await p.hides('HHHH-1111-2222-3333')
      await p.picture('no')
      await p.evaluate(`window.__scenario.remote.phoneFails = 'no-new-phone: '`)
      await p.click('Pridať telefón')
      await p.shows('ProIdentity nepozná žiadny váš telefón')
    },
  },
  'remote: nobody has set up phones': {
    scenario: { remote: { access: nothing } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Nobody has set this up yet.')
      await p.click('Add phone')
      await p.shows('Nobody has set this up yet.')
      same(p, await p.calls('AddPhone'), [])
      await p.picture('')
    },
  },
  'remote: somebody confirms phones of others': {
    scenario: { remote: { access: { phone: true, phones: [{ id: 'p1', model: '', code: 'AAAA-1111-2222-3333' }], people: [somebody('anna', { me: true, manages: true, recordings: true }), somebody('jana')],
      waiting: [newKey('jana', 'PC-JANA', { model: '', phone: true, code: 'JJJJ-1111-2222-3333' }), newKey('peter', 'PC-PETER', { model: '', phone: true, name: 'Peter Novák', reset: true })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n2')
      await p.shows('PC-JANA')
      await p.picture('1 list')
      // jana is in the list already, so one click is all, without comparing. A phone lets in no other one, so there is no choice.
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.innerText.trim() === 'Look at it').click()`)
      await p.shows('jana wants to approve connections with this phone')
      await p.hides('added after a reset')
      await p.picture('2 one click')
      await p.click('Go on')
      await p.shows('Is this right?')
      p.check(!await p.evaluate(`!!document.querySelector('[role=dialog] [role=radiogroup]')`), 'a phone shall let in another one')
      p.check((await p.calls('ConfirmPhone')).at(-1)[2] === false, 'said to be compared, but nobody has')
      await p.click('Cancel')
      await p.click('Cancel')
      await p.evaluate(`[...document.querySelectorAll('button')].filter(b => b.innerText.trim() === 'Look at it').at(-1).click()`)
      await p.shows('Ask peter for the code on their phone')
      await p.shows('This phone was added after a reset of the ProIdentity account. Ask in person.')
      await p.picture('5 after a reset')
      p.check(await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === 'Go on').disabled`), 'after a reset nobody goes on without comparing')
      await p.evaluate(`document.querySelector('[role=dialog] input[type=checkbox]').click()`)
      await p.click('Go on')
      await p.shows('What may peter do?')
      await p.shows('A phone can’t open recordings.')
      await p.evaluate(`document.querySelector('[aria-label="Servers: Terminal"]').click()`)
      await sleep(100)
      await p.picture('6 rights')
      await signs(p)
      await p.gone('Is this right?')
      const [, , compared, give] = (await p.calls('ConfirmPhone')).at(-1)
      p.check(compared === true && give.groups.length === 1 && give.groups[0].terminal && !give.recordings, JSON.stringify(give))
    },
  },
  'remote: a phone is compared later': {
    scenario: { lang: 'sk', remote: { access: { people: [somebody('anna', { me: true, manages: true, recordings: true }), somebody('peter', { phones: [{ id: 'p9', model: '', code: 'PPPP-9999-2222-3333', not_compared: true }] })] },
      facts: [{ what: 'compared', more: true, who: 'peter', code: 'PPPP-9999-2222-3333' }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.click('Kto čo smie')
      await p.clickInTopBar('Zmeniť: peter')
      await p.shows('Kód neporovnaný')
      await p.picture('1 mark')
      await p.click('Porovnať teraz')
      await p.shows('PPPP-9999-2222-3333')
      await p.picture('2 code')
      await p.click('Kódy sú rovnaké')
      await p.calledWith('ComparePhone', 7, 'id-peter', 'p9', 'PPPP-9999-2222-3333')
    },
  },
  'remote: phones are removed': {
    scenario: { lang: 'sk', remote: { access: { phone: true, phones: [{ id: 'p1', model: '', code: 'AAAA-1111-2222-3333' }], people: [somebody('anna', { me: true, manages: true, recordings: true }), somebody('peter', { keys: [], phones: [{ id: 'p9', model: '', code: 'HHHH-1111-2222-3333' }] })] }, phoneTakes: 5000 } },
    async run(p) {
      const wants = on => p.evaluate(`localStorage.setItem('proidentity:remotePhone', '${on ? 1 : 0}')`)
      await p.clickInTopBar('Vzdialená správa')
      await wants(true)
      await p.click('Kto čo smie')
      await p.clickInTopBar('Zmeniť: peter')
      await p.shows('Telefón nahrávky neotvorí.')
      await p.picture('1 person')
      await p.clickInTopBar('Odstrániť: HHHH-1111-2222-3333')
      await p.shows('Odstrániť tento telefón?')
      await p.click('Odstrániť')
      await p.shows('Remove approval key')
      await p.picture('2 on the phone')
      await p.click('Zrušiť')
      await p.shows('Zrušené. Čo je ešte v telefóne, už nič neotvorí.')
      await p.calledWith('RemovePhone', 7, 'id-peter', 'p9')
      await p.calledWith('Sign', 'd1', true)
      await p.click('Zrušiť')
      // The only own one needs the key.
      await p.click('Bezpečnostné kľúče')
      await p.shows('Vaše telefóny')
      await p.picture('3 own')
      await p.clickInTopBar('Odstrániť: AAAA-1111-2222-3333')
      await p.shows('Odstrániť tento telefón?')
      p.check(await p.evaluate(`!document.querySelector('[role=dialog] [role=radiogroup]')`), 'it takes itself away')
      await p.click('Odstrániť')
      await p.calledWith('RemovePhone', 7, 'id-anna', 'p1')
      await p.calledWith('Sign', 'd1', false)
      await p.shows('Potvrdzovanie v telefóne')
    },
  },
  'remote: on a Mac the app asks for the PIN': {
    scenario: { remote: { devices: [web] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('SRV-WEB01')
      await p.evaluate(`window.__events['remote.key']({ do: 'pin', tries: 8 })`)
      await p.shows('The PIN goes only to the key. 8 tries left.')
      await p.type('[role=dialog] input[type=password]', '271828')
      await p.picture('pin')
      await p.click('Go on')
      await p.calledWith('PIN', '271828')
      await p.shows('The key blinks now.')
      p.check(!(await p.evaluate('document.documentElement.outerHTML')).includes('271828'), 'the PIN stands in the page')
      await p.evaluate(`window.__events['remote.key']({ do: '' })`)
      await p.gone('The key blinks now.')
    },
  },
  'remote, on a Mac: a terminal and its files': {
    scenario: { mac: true, size: [1180, 720], remote: { devices: [device('mac01', 'SRV-WEB01', { system: 'macOS 27.2', mac: true })], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'MAC-ANNA', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 }, folders } },
    async run(p) {
      await terminal(p)
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.evaluate(`window.__output('first line\\r\\n')`)
      await until(p, `(${screen}).includes('first line')`, 'no output')
      const cmd = (letter, more) => key(p, letter, { cmd: true, ...more })
      const [x, y] = await p.evaluate(`(() => { const r = document.querySelector('.xterm-rows > div').getBoundingClientRect(); return [r.x, r.y + r.height / 2] })()`)
      const select = async () => { await mouse(p, 'mousePressed', x + 1, y); await mouse(p, 'mouseMoved', x + 200, y); await mouse(p, 'mouseReleased', x + 200, y) }
      // Ctrl+C is always for the device, also when something is selected. Cmd+C never.
      await select()
      await key(p, 'c', { ctrl: true })
      await until(p, `window.__typed === '\\x03'`, 'Ctrl+C didn’t interrupt')
      await select()
      await cmd('c')
      await cmd('c')
      p.check(await p.evaluate('window.__clipboard') === 'first line' && await p.evaluate('window.__typed') === '\x03', 'Cmd+C')
      // The right button shows a menu, and pastes nothing by itself.
      await p.evaluate(`window.__typed = ''; window.__clipboard = 'rm -rf'`)
      await mouse(p, 'mousePressed', x + 50, y + 100, 'right'); await mouse(p, 'mouseReleased', x + 50, y + 100, 'right')
      await p.shows('Paste')
      await p.picture('2 menu')
      p.check(await p.evaluate('window.__typed') === '', 'the right button pastes')
      await p.click('Paste')
      await until(p, `window.__typed === 'rm -rf'`, 'the menu doesn’t paste')

      await p.click('Files')
      await lists(p, 'update.sh')
      const row = async (name, modifiers = 0) => {
        const [x, y] = await p.evaluate(`(() => { const r = ${entry(name)}.getBoundingClientRect(); return [r.x + 40, r.y + r.height / 2] })()`)
        for (const type of ['mousePressed', 'mouseReleased']) await p.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', buttons: 1, clickCount: 1, modifiers })
        await sleep(60)
      }
      await row('notes.txt')
      await row('update.sh', 4)
      await p.shows('2 selected, 3.4 KB')
      await cmd('c')
      await p.calledWith('Get', 's1', 1, [2, 5], true)
      await cmd('v')
      await p.toast('There are no files in the clipboard.')
      await row('notes.txt')
      await key(p, 'Enter')
      await p.shows('Rename notes.txt')
      await p.click('Cancel')
      await row('logs')
      await cmd('ArrowDown')
      await lists(p, 'access.log')
      await cmd('ArrowUp')
      await lists(p, 'update.sh')
      await row('notes.txt')
      await cmd('Backspace')
      await p.shows('Delete notes.txt?')
      await p.evaluate(`window.__scenario.remote.changeFails = 'file-denied: /Users/anna/Desktop'`)
      await p.click('Delete')
      await p.toast('Allow full disk access for remote users')
      await p.picture('3 denied')
      await p.click('Cancel')
      await p.evaluate(`window.__events['remote.copies']({ session: 's1', copies: [{ id: 'c1', to: false, names: ['a.txt'], more: 0, folder: '', path: '', files: 1, of: 1, bytes: 1, total: 1, left: 0, state: 'done', same: null, waits: 0, how: '', why: '', detail: '', again: false, stays: false }] })`)
      await p.shows('Ready. Paste with Cmd+V')
    },
  },
  'remote, on a Mac: Remote Login is switched off there': {
    scenario: { mac: true, lang: 'sk', remote: { devices: [device('mac01', 'MAC-01', { system: 'macOS 27.2', mac: true })], noPassword: true } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await sleep(200)
      await p.picture('1 devices')
      await p.clickInTopBar('Terminál: MAC-01')
      await p.type('[role=dialog] input', 'anna')
      await p.click('Pripojiť')
      await sleep(200) // first it looks into the clipboard
      await step(p, { do: 'end', why: 'no-ssh' })
      await p.shows('Na počítači MAC-01 je vypnuté vzdialené prihlásenie. Zapnite ho tam: Systémové nastavenia > Všeobecné > Zdieľanie > Vzdialené prihlásenie.')
      await p.picture('2 switched off')
    },
  },
  'remote, on a Mac: Cmd is Ctrl in a remote desktop': {
    scenario: { mac: true, size: [1180, 720], remote: { devices: [server()] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Remote desktop: SRV-WIN')
      await p.type('[data-page] form input:not([type=password])', 'anna')
      await p.type('[data-page] form input[type=password]', 'secret')
      await p.click('Log in')
      await step(p, state('open', { monitors: monitors.slice(0, 1) }))
      await step(p, { do: 'ready' })
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await p.picture('open')
      await acts(p)
      const keys = async () => (await acts(p)).filter(a => a.do !== 'size').map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.code : a.do + ':' + (a.text ?? a.key ?? a.code ?? ''))
      const down = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers }), up = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers })
      await down('a', 'KeyA'); await up('a', 'KeyA')
      same(p, await keys(), ['locks:2', '+30', '-30']) // digits are digits
      await p.evaluate(`window.__clipboard = 'from here'`)
      await down('Meta', 'MetaLeft', 4)
      await down('a', 'KeyA', 4) // the Mac never says that it was let go
      await down('v', 'KeyV', 4)
      await sleep(100)
      await down('c', 'KeyC', 4)
      await up('Meta', 'MetaLeft')
      same(p, await keys(), ['+29', '+30', '-30', 'paste:from here', '+47', '-47', 'copy:c', '+46', '-46', 'let-go:'])
      await step(p, { do: 'copied', text: '' }) // a file there
      await sleep(50)
      await acts(p)
      await down('Meta', 'MetaLeft', 4)
      await down('v', 'KeyV', 4)
      await up('Meta', 'MetaLeft')
      same(p, (await keys()).filter(k => !k.startsWith('locks')), ['+29', '+47', '-47', 'let-go:']) // and not our older text
      // Ctrl is Ctrl, too. Quitting and hiding the app stay with the Mac.
      await down('Control', 'ControlLeft', 2); await down('c', 'KeyC', 2); await up('c', 'KeyC', 2); await up('Control', 'ControlLeft')
      same(p, (await keys()).filter(k => !k.startsWith('locks')), ['+29', '+46', '-46', '-29'])
      const quits = () => p.evaluate(`document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'q', code: 'KeyQ', metaKey: true, bubbles: true, cancelable: true }))`)
      p.check(await quits(), 'Cmd+Q never gets to the menu')
      same(p, await keys(), [])
      await p.clickInTopBar('More keys')
      await p.shows('Cmd + Q, Cmd + H and Cmd + M go to SRV-WIN:')
      await p.picture('more keys')
      await p.click('Always')
      await sleep(100)
      p.check(!await quits(), 'Cmd+Q quits this app')
      same(p, (await keys()).filter(k => !k.startsWith('locks')), ['+29', '+16', '-16', '-29'])
      await p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'f', code: 'KeyF', modifiers: 6 })
      await p.shows('Ctrl+Cmd+F leads out.')
    },
  },
  'remote, on a Mac: quitting asks, and one of several security keys': {
    scenario: { mac: true, remote: { devices: [web] } },
    async run(p) {
      await terminal(p)
      const quit = () => p.evaluate(`window.__events['remote.leaving'](2)`), ended = () => p.evaluate(`window.__quit ?? 0`)
      await quit()
      await p.shows('Quit, and end the 2 connections?')
      await p.shows('close only the window with the red button')
      p.check(!await p.has('Keep it running'), 'that is what the red button does')
      await p.picture('1 quit')
      await p.click('Cancel')
      p.check(await ended() === 0 && (await p.calls('CloseAll')).length === 0, 'Cancel does something')
      await quit()
      await p.click('Quit')
      await sleep(100)
      p.check(await ended() === 1 && (await p.calls('CloseAll')).length === 1 && !await p.evaluate('window.__hidden'), 'the app doesn’t quit')

      await p.evaluate(`window.__events['remote.key']({ do: 'which' })`)
      await p.shows('Touch the key that you want to use')
      await p.shows('Several security keys are blinking.')
      await p.picture('2 keys')
      await p.click('Cancel')
      await p.called('CancelKey', 1)
    },
  },
  'remote, on a Mac: too old for web pages': {
    scenario: { mac: true, remote: { devices: [web, target()], pageFails: 'old-mac: ' } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Web page: SWITCH-3')
      await p.shows('Web pages and VNC need macOS 14 or newer on this Mac.')
      await p.picture('')
    },
  },
  'remote: list can’t be read': {
    scenario: { remote: { fails: 'relay: dial tcp: timed out' } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('port 7443')
      await p.shows('dial tcp: timed out')
    },
  },
  'remote: the password goes nowhere else': {
    scenario: { remote: { devices: [web] } },
    async run(p) {
      await terminal(p)
      await p.shows('Password of root on SRV-WEB01')
      const [[, login]] = await p.calls('Connect')
      p.check(login.user === 'root' && login.key_file === '' && login.passphrase === '' && login.cols > 80 && login.rows > 15, JSON.stringify(login))
      await p.type('input[type=password]', 'secret word')
      await p.click('Log in')
      await p.calledWith('Password', 's1', 'secret word')
      await until(p, `!document.querySelector('input[type=password]')`, 'the field stays')
      const stored = await p.evaluate(`JSON.stringify({ ...localStorage, ...sessionStorage })`)
      p.check(!stored.includes('secret word') && !stored.includes('root'), `the login is stored: ${stored}`)
      p.check(!(await p.evaluate('document.documentElement.outerHTML')).includes('secret word'), 'the password stands in the page')
    },
  },
  'remote: keys arrive in order, one call at a time': {
    scenario: { remote: { devices: [web], noPassword: true } },
    async run(p) {
      await terminal(p)
      const text = 'the quick brown fox čšž 0123456789'
      for (const c of text) await key(p, c, { text: c })
      await until(p, `window.__typed.length >= ${text.length}`, 'keys are missing')
      p.check(await p.evaluate('window.__typed') === text, await p.evaluate('window.__typed'))
      p.check(await p.evaluate('window.__atOnce') === 1, 'several calls at once')
    },
  },
  'remote: copy and paste': {
    scenario: { remote: { devices: [web], noPassword: true } },
    async run(p) {
      await terminal(p)
      await p.evaluate(`window.__output('first line\\r\\n')`)
      await until(p, `(${screen}).includes('first line')`, 'no output')
      const [x, y] = await p.evaluate(`(() => { const r = document.querySelector('.xterm-rows > div').getBoundingClientRect(); return [r.x, r.y + r.height / 2] })()`)
      const select = async () => { await mouse(p, 'mousePressed', x + 1, y); await mouse(p, 'mouseMoved', x + 200, y); await mouse(p, 'mouseReleased', x + 200, y) }

      await select()
      await key(p, 'c', { ctrl: true })
      p.check(await p.evaluate('window.__clipboard') === 'first line', `copied: ${await p.evaluate('window.__clipboard')}`)
      p.check(await p.evaluate('window.__typed') === '', 'Ctrl+C went to the device too')
      await key(p, 'c', { ctrl: true }) // nothing is selected any more
      await until(p, `window.__typed === '\\x03'`, 'Ctrl+C didn’t go to the device')

      await p.evaluate(`window.__typed = ''; window.__clipboard = 'from the clipboard'`)
      await mouse(p, 'mousePressed', x + 50, y + 100, 'right'); await mouse(p, 'mouseReleased', x + 50, y + 100, 'right')
      await until(p, `window.__typed === 'from the clipboard'`, 'the right button doesn’t paste')

      // Ctrl+V is the browser's own paste, so the text has to be in its clipboard.
      await p.evaluate(`window.__typed = ''; (() => { const a = document.createElement('textarea'); a.value = 'two\\nlines'; document.body.append(a); a.select(); document.execCommand('copy'); a.remove(); document.querySelector('.xterm-helper-textarea').focus() })()`)
      await key(p, 'v', { ctrl: true, commands: ['paste'] })
      await until(p, `window.__typed === 'two\\rlines'`, 'Ctrl+V doesn’t paste')
      // A shell that knows pasting gets the marks around it, and doesn't run the lines.
      await p.evaluate(`window.__typed = ''; window.__output('\\x1b[?2004h')`)
      await sleep(100)
      await key(p, 'v', { ctrl: true, shift: true, commands: ['paste'] })
      await until(p, `window.__typed === '\\x1b[200~two\\rlines\\x1b[201~'`, 'pasted without the marks')
    },
  },
  'remote: what the device writes is only text': {
    scenario: { remote: { devices: [web], noPassword: true } },
    async run(p) {
      await terminal(p)
      await p.evaluate(`window.__clipboard = 'mine'; window.__opened = 0; window.open = () => { window.__opened++ }; window.confirm = () => { window.__opened++; return true }`)
      await p.evaluate(`window.__output('<img src=x onerror="window.__opened++">\\r\\n\\x1b]8;;https://bad.example.com\\x07click here\\x1b]8;;\\x07\\r\\n\\x1b]52;c;c3RvbGVu\\x07\\x1b]0;other title\\x07')`)
      await until(p, `(${screen}).includes('click here')`, 'no output')
      const [x, y] = await p.evaluate(`(() => { const r = document.querySelectorAll('.xterm-rows > div')[1].getBoundingClientRect(); return [r.x + 20, r.y + r.height / 2] })()`)
      await mouse(p, 'mouseMoved', x, y); await sleep(200)
      await mouse(p, 'mousePressed', x, y); await mouse(p, 'mouseReleased', x, y)
      await sleep(200)
      p.check(await p.evaluate(`window.__opened === 0 && !document.querySelector('.xterm img') && document.title === 'ProIdentity Access'`), 'the output did something')
      p.check(await p.evaluate('window.__clipboard') === 'mine', 'the device has written to the clipboard')
    },
  },
  'remote: ends and starts again': {
    scenario: { size: [800, 580], remote: { devices: [web], noPassword: true } },
    async run(p) {
      await terminal(p)
      await p.evaluate(`window.__output('# reboot\\r\\n'); window.__step({ do: 'end', why: 'lost-device' })`)
      await p.shows('it was switched off, starts again or has no network')
      p.check((await p.evaluate(screen)).includes('# reboot'), 'the output is gone')
      await p.picture('ended')
      await p.click('Connect again')
      await p.called('Connect', 2)
      await p.shows('Connected')
      await p.clickInTopBar('Close SRV-WEB01')
      await p.shows('End the terminal on SRV-WEB01?')
      await p.click('End it')
      await p.called('Close', 1)
      await p.shows('Debian GNU/Linux 12')
    },
  },
  'remote: the person who works sees who watches': {
    scenario: { remote: { devices: [web, device('db01', 'SRV-DB01')], noPassword: true } },
    async run(p) {
      await terminal(p)
      await p.shows('Recorded')
      await p.evaluate(`window.__output('# apt upgrade\\r\\n'); window.__step({ do: 'watched', watchers: ['jana'] })`)
      await p.shows('jana is watching')
      await p.picture('one')
      await p.evaluate(`window.__step({ do: 'watched', watchers: ['jana', 'peter.novak', 'a name that is much longer than there is room for in this place'] })`)
      await p.shows('3 people are watching: jana, peter.novak')
      await p.picture('three')
      await p.evaluate(`window.__step({ do: 'watched', watchers: ['jana'] })`)
      await p.gone('are watching')
      await p.shows('jana is watching')
      const until = await p.evaluate(`[...document.querySelectorAll('[role=status]')].map(s => s.innerText.trim()).find(s => s.includes('watched until'))`)
      p.check(/^peter\.novak watched until \d\d:\d\d:\d\d, a name that .* watched until \d\d:\d\d:\d\d$/.test(until), `who has watched: ${until}`)
      // A look that is over at once stays in sight, too.
      await p.evaluate(`window.__step({ do: 'watched' }); window.__step({ do: 'watched', watchers: ['eva'] }); window.__step({ do: 'watched' })`)
      await p.gone('is watching')
      await p.shows('eva watched until')
      await p.picture('watched before')
      await p.evaluate(`window.__step({ do: 'end', why: 'ended', detail: 'jana' })`)
      await p.shows('jana has ended the connection.')
      await p.picture('ended by')
    },
  },
  'remote: running connections': {
    scenario: { remote: { running: connections() } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Running')
      await p.shows('SRV-DB01')
      await p.picture('all')
      const lines = await p.evaluate(`[...document.querySelectorAll('[data-page] li')].filter(l => l.offsetParent).map(l => [...l.querySelectorAll('button')].map(b => b.innerText.trim() + (b.disabled ? ' (off)' : '')).join('+'))`)
      p.check(lines.join() === 'End,Watch+End,End,End', `buttons: ${lines}`) // the own one, another, a live view, one without the right to watch
      await p.type('input[aria-label="Search connections"]', 'pc-PETER')
      await p.gone('SRV-WEB01')
      await p.shows('SRV-DB01')
      await p.clickInTopBar('End: SRV-DB01, peter.novak')
      await p.shows('End peter.novak’s connection to SRV-DB01?')
      await p.called('End', 0)
      await p.picture('question')
      await p.click('End it')
      await p.calledWith('End', 's2')
      await p.gone('SRV-DB01')
    },
  },
  'remote: live view only shows': {
    scenario: { remote: { running: connections() } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Running')
      await p.shows('SRV-DB01')
      await sleep(100)
      await p.clickInTopBar('Watch: SRV-DB01, peter.novak')
      await p.shows('peter.novak is working on SRV-DB01')
      await p.shows('You only watch. peter.novak sees that you do.')
      await p.shows('peter.novak is told first that you watch.')
      await p.evaluate(`window.__step({ do: 'size', cols: 160, rows: 48 }); window.__output(${JSON.stringify(topScreen(48))})`)
      await until(p, `(${screen}).includes('load average')`, 'no output')
      await p.gone('is told first')
      await p.picture('running')
      const small = await p.evaluate(`(() => { const s = document.querySelector('.remote-screen .xterm-screen').getBoundingClientRect(), r = document.querySelector('.remote-screen').parentElement.parentElement.getBoundingClientRect(); return s.right <= r.right && s.bottom <= r.bottom })()`)
      p.check(small, 'a large terminal doesn’t fit')
      await p.evaluate(`document.querySelector('.remote-screen .xterm-helper-textarea')?.focus()`)
      for (const c of 'exit') await key(p, c, { text: c })
      await key(p, 'c', { ctrl: true })
      await sleep(200)
      await p.called('Input', 0)
      await p.called('Resize', 0)
      await p.evaluate(`window.__step({ do: 'end', why: 'left' })`)
      await p.shows('The person who worked here has ended the connection.')
      await p.picture('ended')
      await p.clickInTopBar('Close SRV-DB01') // without a question
      await p.shows('PC-PETER')
    },
  },
  'remote: a wrong list of who may what stops everything': {
    scenario: { remote: { badAccess: true, fails: 'access: an older list' } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('The app has stopped here')
      await p.hides('Recordings')
    },
  },
  'remote: recordings': {
    scenario: { remote: {
      recordings: { recordings: [...recordings(), { ...recordings().find(r => r.state === 'missing'), id: 'r9', state: 'cleared', name: 'SRV-FILES', began: at('2026-10-24T18:00'), until: at('2026-10-24T18:20') }], doubtful: ['SRV-OLD'], lists: [{ name: 'SRV-DB01', made: 0 }, { name: 'SRV-WEB01', made: at('2026-12-26T09:12') }, ...[1, 2, 3, 4, 5, 6, 7].map(n => ({ name: `SRV-OLD${n}`, made: at(`2026-12-1${n}T10:00`), old: true }))]},
    } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Recordings')
      await p.shows('Missing')
      await p.shows('are missing on the server: SRV-BACKUP')
      await p.shows('Deleted for space')
      await p.shows('· 0:00')
      await p.shows('Recordings may be missing there')
      await p.shows('There is no list from these devices yet: SRV-DB01.')
      await p.shows('SRV-WEB01: 26 Dec 2026')
      await p.shows('Devices whose last list is from more than a day ago: 7.')
      await p.evaluate(`document.querySelector('summary').click()`)
      await until(p, `document.querySelector('details[open]')?.innerText.includes('SRV-OLD1: 11 Dec 2026') && document.querySelector('details').innerText.includes('SRV-OLD7: 17 Dec 2026')`, 'all of the seven')
      await p.picture('all')
      const names = `[...document.querySelectorAll('[data-page] li')].filter(l => l.offsetParent && l.querySelector('p')).map(l => l.querySelector('p').innerText).join()`
      await p.type('input[aria-label="Search by device or person"]', 'jana')
      await until(p, `${names} === 'SRV-DB01'`, 'searching for a person')
      await p.type('input[aria-label="Search by device or person"]', '')
      await p.type('input[type=date]', '2026-12-24')
      await until(p, `${names} === 'SRV-WEB01'`, 'searching for a day')
      await p.click('All days')
    },
  },
  'remote: play, jump, and a gap': {
    scenario: { remote: { recordings: { recordings: recordings() }, opened: opened(), shown: shown() } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Recordings')
      await p.shows('SRV-WEB01')
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith('Play: SRV-WEB01')).click()`)
      await p.shows('The reason is logged.')
      p.check(await p.blocked('Load and play'), 'it opens without a reason')
      await p.type('[role=dialog] input', 'Ticket 4711')
      await p.picture('reason')
      await p.click('Load and play')
      await p.shows('Touch your security key')
      await p.picture('touch')
      await p.calledWith('Open', 'r1', 'Ticket 4711')
      await until(p, `(${screen}).includes('step 1 ')`, 'nothing plays')
      p.check(!(await p.evaluate(screen)).includes('step 9 '), 'everything comes at once')
      await p.clickInTopBar('Pause')
      await sleep(100)
      const before = await p.evaluate(screen)
      await sleep(1300)
      p.check(await p.evaluate(screen) === before, 'it goes on while it stands')

      const jump = to => p.evaluate(`(() => { const r = document.querySelector('input[type=range]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(r, ${to}); r.dispatchEvent(new Event('input', { bubbles: true })) })()`)
      await jump(52_000)
      await until(p, `(${screen}).includes('step 12 ') && !(${screen}).includes('step 13 ')`, 'jumping forward')
      await p.shows('Something is missing here: 12.0 KB between')
      await p.picture('gap')
      await jump(3_000)
      await until(p, `(${screen}).includes('step 3 ') && !(${screen}).includes('step 4 ')`, 'jumping back')
      await p.gone('Something is missing here')
      // 40 seconds without anything are over in two.
      await jump(10_500)
      await p.evaluate(`[...document.querySelectorAll('button[aria-label="Play"]')].find(b => b.offsetParent).click()`)
      await until(p, `(${screen}).includes('step 12 ')`, 'a pause isn’t skipped')
      await p.clickInTopBar('Pause')
      const plays = (await p.calls('Play')).length
      const held = await p.evaluate(`(() => { const r = document.querySelector('input[type=range]').getBoundingClientRect(); return { x: r.x, y: r.y + r.height / 2, w: r.width } })()`)
      await mouse(p, 'mousePressed', held.x + held.w * 0.5, held.y)
      for (const part of [0.4, 0.3, 0.2, 0.1]) { await p.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: held.x + held.w * part, y: held.y, button: 'left', buttons: 1 }); await sleep(60) }
      p.check((await p.calls('Play')).length === plays, 'every place on the way is loaded')
      await mouse(p, 'mouseReleased', held.x + held.w * 0.1, held.y)
      await until(p, `(${screen}).includes('step 6 ') && !(${screen}).includes('step 9 ')`, 'dragging the slider')
      await p.called('Play', plays + 1)
      await jump(69_500)
      await p.click('8×')
      await p.evaluate(`[...document.querySelectorAll('button[aria-label="Play"]')].find(b => b.offsetParent).click()`)
      await until(p, `(${screen}).includes('step 30 ')`, 'the last thing')
      await p.shows('Incomplete: ends at')
      await p.shows('What comes after it is missing or was changed')
      await p.picture('end')
      await jump(5_000)
      await until(p, `!(${screen}).includes('step 6 ')`, 'back from the end')
      await jump('r.max') // its last step lies before the end
      await until(p, `(${screen}).includes('step 30 ')`, 'jumping to the end')
      await p.clickInTopBar('Light colours')
      await p.picture('light')
      await p.called('Input', 0)
      await p.clickInTopBar('Close SRV-WEB01')
      await p.called('ClosePlayer', 1)
    },
  },
  'remote: one admin does everything alone, and looks at a new key twice': {
    scenario: { lang: 'sk', remote: { touch: 400, others: 0, who: [], devices: [web], access: { one_admin: true, two: false, colleague: false, confirm: 1, people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true)] })],
      waiting: [newKey('jana', 'PC-JANA', { name: 'Jana Nováková' })] },
      facts: [{ what: 'person', more: true, who: 'jana', name: 'Jana Nováková' }, { what: 'key', more: true, who: 'jana', code: 'JJJJ-1111-2222-3333' }, { what: 'manages', more: true, who: 'jana' }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('Pridať zariadenie')
      await p.shows('Inštalácia')
      await p.clickInTopBar('Zmeniť: SRV-WEB01')
      await p.shows('Dá sa, len keď zmeny potvrdzujú dvaja ľudia.')
      await p.picture('1 a device')
      await p.click('Zrušiť')
      await p.click('Kto čo smie')
      await p.shows('Jeden správca: všetko potvrdzujete sami.')
      p.check(!await p.has('Zvoliť dvoch ľudí') && await p.has('Nová skupina'), 'two people without a second one')
      await p.picture('2 who may what')
      await p.click('Čaká na vás\n1')
      await p.click('Porovnať kód')
      await p.click('Kódy sú rovnaké')
      await p.shows('Čo smie jana?') // nobody types a code on the server
      await p.pick('Potvrdzovať zmeny')
      p.check(!await p.has('Otvoriť kritické zariadenia bez ostatných'), 'somebody could open critical devices alone')
      await p.picture('3 rights')
      await p.evaluate(`window.__scenario.remote.again = 8`)
      await p.click('Pokračovať')
      await p.shows('Potom vám to aplikácia ukáže ešte raz')
      await p.picture('4 what changes')
      await p.click('Potvrdiť')
      await p.shows('Pozrite sa ešte raz')
      await p.shows('Toto ste podpísali.')
      await p.shows('JJJJ-1111-2222-3333')
      await p.calledWith('AnswerChange', 8, 8, true)
      await p.picture('5 once more')
      await p.click('Vziať späť')
      await p.shows('Vziať to späť?')
      await p.click('Zrušiť')
      await p.shows('Pozrite sa ešte raz') // it waits on the page
      await p.picture('6 it waits')
      await p.click('Pozrieť sa')
      await p.shows('Toto ste podpísali.')
      await p.click('Potvrdiť')
      await p.toast('Hotovo. Už to platí.')

      // Now there are two. The app says once that two people are better.
      await p.evaluate(`(() => { const a = window.__scenario.remote.access; Object.assign(a, { colleague: true, confirm: 2, people: [...a.people, ${JSON.stringify(somebody('jana', { manages: true }))}], news: { ...${JSON.stringify(noNews)}, advice: true } }); window.__scenario.remote.facts = [{ what: 'one-admin', more: false }] })()`)
      await until(p, `document.body.innerText.includes('Už nie ste jediný správca')`, 'no advice')
      await p.picture('7 advice')
      await p.click('Zvoliť dvoch ľudí')
      await p.shows('Odteraz dvaja ľudia potvrdzujú')
      await p.picture('8 two people')
      await p.click('Potvrdiť')
      await p.calledWith('SetOneAdmin', 8, false)
      await p.toast('Hotovo. Už to platí.')
      await p.click('Kto čo smie')
      await until(p, `document.body.innerText.includes('potvrdzujú dvaja ľudia.')`, 'the page still speaks of one admin')
      await p.picture('9 who may what')
      await p.evaluate(`Object.assign(window.__scenario.remote, { facts: [{ what: 'critical', more: false, name: 'SRV-DB01', was_others: 1 }, { what: 'one-admin', more: true }], others: 1, who: ['jana'] })`)
      await p.click('Zvoliť jedného správcu')
      await p.shows('Potom každý z nich môže všetko sám, aj odobrať ostatných: anna, jana.')
      await p.picture('10 back')
      await p.click('Potvrdiť')
      await p.calledWith('SetOneAdmin', 8, true)
    },
  },
  'remote: a colleague who agrees to one admin reads what that means': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true }), somebody('jana', { manages: true }), somebody('peter')],
      news: { ...noNews, changes: [{ number: 7, by: ['jana'], since: 1798200000, facts: [{ what: 'one-admin', more: true }], others: 1, who: ['anna'], can: true, mine: false, part: false }] } }, facts: [{ what: 'one-admin', more: true }], others: 0, who: [] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n1')
      await p.click('Look at it')
      await p.shows('Then each of these can do everything alone, and also take out the others: anna, jana.')
      await p.picture('what it means')
    },
  },
  'remote: one admin stays, and the recovery file knows both choices': {
    scenario: { remote: { access: { one_admin: true, two: false, critical: 0, confirm: 2, people: [somebody('anna', { me: true, manages: true }), somebody('jana', { manages: true })], news: { ...noNews, advice: true } } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n1')
      await p.shows('You are no longer the only admin')
      await p.shows('isn’t enough to give anybody a right or let anything in.')
      await p.picture('1 advice')
      await p.click('Stay with one admin')
      await p.called('KeepOneAdmin', 1)
      await p.shows('Nothing waits for you.')
      await p.evaluate(`Object.assign(window.__scenario.remote.access, { one_admin: false, two: true, colleague: false, confirm: 1, critical: 2 })`)
      await p.click('Security keys')
      await sleep(5200)
      await p.click('Open with the recovery file')
      await p.click('Choose a file…')
      await p.type('[role=dialog] input[maxlength="60"]', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH')
      await p.pick('One admin')
      await p.shows('With one admin no device is critical any more. Now there are 2.')
      await p.gone('Then let in a second person again.')
      await p.picture('2 the file')
      await p.click('Confirm')
      await p.calledWith('Recover', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', [], false, false, false, true)
    },
  },
  'remote: nobody gives rights alone: the second person comes first': {
    scenario: { lang: 'sk', remote: { touch: 400, others: 0, who: [], access: { two: false, colleague: false, confirm: 1, people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true)] })] },
      facts: [{ what: 'person', more: true, who: 'jana', name: 'Jana Nováková' }, { what: 'key', more: true, who: 'jana', code: 'JJJJ-1111-2222-3333' }, { what: 'manages', more: true, who: 'jana' }, { what: 'recordings', more: true, who: 'jana' }, { what: 'right', more: true, who: 'jana', group: 'Servers', kinds: ['terminal', 'watch'] }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('Zariadenia nikto nepridáva sám.')
      p.check(!await p.has('Pridať zariadenie'), 'a device can be added alone')
      await p.picture('1 no devices')
      await p.click('Ako na to')
      await p.shows('Najprv pridajte druhého človeka')
      p.check(!await p.has('Nová skupina') && !await p.has('Dať práva role'), 'something can be given alone')
      await p.picture('2 what to do')
      await p.evaluate(`window.__scenario.remote.access.waiting = [${JSON.stringify(newKey('jana', 'PC-JANA', { name: 'Jana Nováková' }))}]`)
      await sleep(5200) // the page asks every 5 seconds
      await p.click('Čaká na vás\n1')
      await p.picture('3 waits')
      await p.click('Porovnať kód')
      await p.click('Kódy sú rovnaké')
      await p.shows('sudo proidentity remote confirm JJJJ-1111-2222-3333')
      await p.picture('4 line')
      await p.evaluate(`window.__scenario.remote.access.docker = true`)
      await sleep(5200) // it asks every 5 seconds
      await until(p, `document.body.innerText.includes('sudo docker exec proidentity-server /app/proidentity remote confirm JJJJ-1111-2222-3333')`, 'the line for a server in Docker')
      await p.evaluate(`window.__scenario.remote.access.waiting[0].root = true`)
      await sleep(2000)
      await until(p, `document.body.innerText.includes('Čo smie jana?')`, 'the server knows the code')
      p.check(await p.evaluate(`(() => { const [manages] = [...document.querySelectorAll('[role=dialog] label input[type=checkbox]')]; return manages.checked && manages.disabled })()`), 'the second person has to confirm changes')
      await p.picture('5 rights')
      await p.click('Pokračovať')
      await p.shows('jana smie potvrdzovať zmeny')
      await p.shows('Začne to platiť hneď, ako to potvrdíte.')
      await p.picture('6 what changes')
      await p.click('Potvrdiť')
      await p.shows('Dotknite sa bezpečnostného kľúča')
      await p.toast('Hotovo. Už to platí.')
      const [[list, shown, give]] = await p.calls('ConfirmKey')
      p.check(list === 7 && shown.code === 'JJJJ-1111-2222-3333' && give.manages && give.recordings && give.groups[0].terminal, JSON.stringify(give))
    },
  },
  'remote: what waits for me': {
    scenario: { remote: { touch: 400, others: 0, access: { people: [somebody('anna', { me: true, manages: true, recordings: true })], news: waitsForMe() } } },
    async run(p) {
      await until(p, `[...document.querySelectorAll('.drag button')].some(b => b.innerText.replace(/\\s+/g, ' ').trim() === '7 Remote management')`, 'the top bar has no number while the page is closed')
      await p.clickInTopBar(title)
      await p.click('Waiting for you\n7')
      await p.shows('peter wants to connect to SRV-DB01')
      await p.shows('The backup has failed since Friday')
      await p.shows('eva asks for access to SRV-WEB01')
      await p.shows('jana wants to change something')
      await p.picture('1 page')
      await p.clickInTopBar('Light colours')
      await p.picture('2 light')
      await p.clickInTopBar('Dark colours')

      // A new person: the code once more, by the second one.
      p.check(await p.evaluate(`(() => { const all = [...document.querySelectorAll('[data-page] li button')].filter(b => b.innerText.trim() === 'Look at it'); all[1].click(); return all.length })()`) === 4, 'not everything can be looked at')
      // A scanner has a command of its own that shows the code.
      await p.evaluate(`window.__scenario.remote.facts = [{ what: 'device', more: true, name: 'scan02', group: 'Servers', code: 'SSSS-1111-2222-3333' }, { what: 'scanner', more: true, name: 'scan02' }]`)
      await p.click('Cancel')
      await p.evaluate(`[...document.querySelectorAll('[data-page] li button')].filter(b => b.innerText.trim() === 'Look at it')[1].click()`)
      await p.shows('The scanner scan02 shows it with “proidentity-scanner status”')
      await p.evaluate(`window.__scenario.remote.facts = window.__scenario.remote.access.news.changes[0].facts`)
      await p.click('Cancel')
      await p.evaluate(`[...document.querySelectorAll('[data-page] li button')].filter(b => b.innerText.trim() === 'Look at it')[1].click()`)
      await p.shows('Do you agree?')
      await p.shows('New security key of martin')
      await p.shows('Compare the code yourself, too. Ask martin for it, by phone or in person:')
      await p.shows('MMMM-1111-2222-3333')
      p.check(await p.blocked('Confirm'), 'agreed without comparing the code')
      await p.picture('3 a new person')
      await p.pick('I have compared the code')
      await sleep(100)
      await p.click('Confirm')
      await p.calledWith('AnswerChange', 7, 12, true)
      await p.toast('Done. It counts now.')
      await p.gone('martin')

      // This app doesn't know everything that the next one does: only a no is possible.
      await p.evaluate(`[...document.querySelectorAll('[data-page] li button')].filter(b => b.innerText.trim() === 'Look at it')[1].click()`)
      await p.shows('This app can’t show everything that this changes')
      await p.picture('4 only a no')
      await p.click('Refuse')
      await p.calledWith('AnswerChange', 7, 13, false)
      await p.gone('Refuse this?')

      // Somebody wants to connect, right now.
      await p.evaluate(`[...document.querySelectorAll('[data-page] li button')].find(b => b.innerText.trim() === 'Look at it').click()`)
      await p.shows('May peter connect to SRV-DB01?')
      await p.shows('PC-PETER, as peter')
      await p.picture('5 a connection')
      await p.click('Agree')
      await p.shows('Touch your security key')
      await p.calledWith('Agree', 'c1')
      await p.toast('You have agreed.')
      await p.gone('May peter connect to SRV-DB01?')

      // Access for some hours.
      await p.evaluate(`window.__scenario.remote.facts = [{ what: 'limited', more: true, who: 'eva', name: 'SRV-WEB01', kinds: ['terminal', 'copy-from'], until: 1798300000 }]; window.__scenario.remote.warnings = [{ what: 'together', name: 'SRV-WEB01', others: 0, left: 0 }]`)
      await p.click('Look at it')
      await p.shows('This person has access to SRV-WEB01 for a limited time already.')
      await p.shows('Give eva access to SRV-WEB01?')
      await p.shows('eva (Eva Malá) asks for 4 hours, because:')
      await p.shows('Terminal, Copy from the device')
      await p.picture('6 access')
      await p.click('Give access')
      await p.calledWith('GiveAccess', 7, 'w1')
      await p.gone('eva asks for access')
      await p.evaluate(`window.__scenario.remote.warnings = []`)

      await p.evaluate(`window.__scenario.remote.facts = [{ what: 'recordings-key', more: true, code: 'RRRR-1111-2222-3333' }]`)
      await p.click('Make a new key')
      await p.shows('Recordings get a new key. Older ones can still be opened')
      await p.click('Confirm')
      await p.calledWith('NewRecordingsKey', 7)

      // What this person waits for.
      await p.shows('Waits for jana or peter')
      await p.click('Take back')
      await p.shows('Take this back?')
      await p.picture('7 take back')
    },
  },
  'remote: alerts': {
    scenario: { lang: 'sk', remote: { access: { people: [somebody('anna', { me: true, manages: true })], news: { ...noNews, problem: 'server', alerts: alerts() } } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.click('Čaká na vás\n12')
      await p.shows('Server teraz neukazuje všetko')
      await p.shows('peter smie potvrdzovať zmeny')
      await p.shows('peter: kritické zariadenie SRV-DB01 otvorené bez ostatných')
      await p.shows('SRV-DB01 pozná zmeny, ktoré táto aplikácia nepozná.')
      await p.shows('SRV-DB01 už viac než deň nepozná najnovšie zmeny.')
      await p.shows('Hodiny zariadenia SRV-DB01 idú o viac než deň dopredu')
      await p.shows('PRINTER-9 ukazuje rovnaký certifikát alebo kľúč SSH ako kritické zariadenie SWITCH-3.')
      await p.hides('Server bol vrátený do staršieho stavu') // was seen
      await p.picture('1 new ones')
      await p.click('Označiť ako prečítané')
      await p.calledWith('SeenAlerts', ['a1', 'a2', 'a3', 'a4', 'a14', 'a5', 'a6', 'a7', 'a10', 'a11', 'a12', 'a13'])
      await p.click('Ukázať staršie')
      await p.shows('Server bol vrátený do staršieho stavu')
      await p.shows('Podľa servera je to SRV-DB01 a novšie zmeny tam potvrdili: peter.')
      await p.picture('2 all seen')
      const lines = await p.evaluate(`[...document.querySelectorAll('section[aria-label="Upozornenia"] > div:last-child > ul > li:last-child li')].map(l => l.innerText)`)
      p.check(lines.length === everything.length && !lines.some(l => /undefined|\{|^(person|name|manages|recordings|alone|key|phone|role|member|group|unscanned|right|limited|device|critical|phones|quiet|one-admin|scanner|checked)/.test(l)) && new Set(lines).size > 30, `not everything has words: ${lines.join(' | ')}`)
      p.check(!(await p.evaluate(inTopBar)).some(b => /^\d/.test(b)), 'the number is still there')
    },
  },
  'remote: a device waits for the second person, and the server starts again': {
    scenario: { remote: { devices: [web], access: { confirm: 2, news: waitsForMe() } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Waiting for a second person: SRV-BACKUP')
      // For some seconds it says that there is no remote management. That closes nothing.
      await p.evaluate(`window.__scenario.remote.state = { show: '' }; window.__scenario.remote.fails = 'off: '`)
      const there = async () => (await p.evaluate(inTopBar)).some(b => b.endsWith(title))
      await sleep(7000)
      p.check(await there(), 'the page is gone')
      await p.shows('SRV-WEB01')
      await sleep(28000)
      p.check(!await there(), 'it is off for good, and the page is still there')
    },
  },
  'remote: a device becomes critical': {
    scenario: { remote: { devices: [web, target({ page: true, terminal: true })], access: { confirm: 2 }, facts: [{ what: 'critical', more: true, name: 'SWITCH-3', others: 1 }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Change: SWITCH-3')
      await p.shows('Whoever has the right connects without asking anybody.')
      await p.picture('1 the device')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === 'Change').click()`)
      await p.shows('Nobody connects to a critical device alone.')
      await p.shows('Mark SRV-WEB01, too.')
      const radios = await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].map(b => b.innerText + (b.disabled ? '-' : b.getAttribute('aria-checked') === 'true' ? '+' : '')).join()`)
      p.check(radios === 'Nobody,1+,2-,3-', radios)
      await p.picture('2 how many')
      await signs(p)
      await p.calledWith('SetCritical', 7, 't1', 1)
      await p.shows('SWITCH-3 is a critical device: one other person has to agree to each connection')
    },
  },
  'remote: connecting to a critical device': {
    scenario: { remote: { devices: [device('db01', 'SRV-DB01', { critical: 2 }), pc({ critical: 1, alone: true })], access: { phone: true, confirm: 2 },
      approve: { device: 'SRV-DB01', username: 'anna', computer: 'PC-1', kind: 'terminal', until: 1798300000, why: 'The backup has failed since Friday', others: 2 } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('It needs 3 people who may confirm changes, and there are only 2.')
      await p.hides('It needs 2 people')
      await p.picture('1 list')
      await p.clickInTopBar('Terminal: SRV-DB01')
      await p.shows('A critical device: 2 others read this line and have to agree.')
      p.check(!await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].some(b => b.innerText.trim() === 'Phone')`), 'the phone is offered')
      await p.type('[role=dialog] input[maxlength="255"]', 'root')
      await sleep(80)
      p.check(await p.blocked('Connect'), 'it goes on without a reason')
      await p.type('[role=dialog] input[maxlength="200"]', 'The backup has failed since Friday')
      await p.picture('2 why')
      await p.click('Connect')
      await p.shows('2 others have to agree')
      const [[, login]] = await p.calls('Connect')
      p.check(login.user === 'root' && login.why === 'The backup has failed since Friday' && !login.phone, JSON.stringify(login))
      await p.picture('3 approve')
      const approve = agreed => ({ do: 'approve', approve: { device: 'SRV-DB01', username: 'anna', computer: 'PC-1', kind: 'terminal', until: 1798300000, why: 'The backup has failed since Friday', others: 2, waits: { agreed, who: ['jana', 'peter', 'eva'].filter(n => !agreed.includes(n)), until: 1798300800 } } })
      await step(p, approve([]))
      await p.shows('Now 2 colleagues have to agree')
      await p.shows('These can do it: jana, peter, eva.')
      await p.picture('4 waits')
      await step(p, approve(['jana']))
      await p.shows('Now a colleague has to agree')
      await p.shows('Agreed: jana')
      await p.picture('5 one has agreed')
      await step(p, { do: 'end', why: 'others-no', detail: 'peter' })
      await p.shows('peter has refused. Speak with them before you ask again.')
      await p.clickInTopBar('Devices')
      await p.clickInTopBar('Screen: PC-RECEPTION')
      await p.shows('you open it alone, and everybody who may confirm changes hears of it')
      await p.type('[role=dialog] input', 'Emergency at the front desk')
      await p.picture('6 alone')
      await p.click('Connect')
      await p.calledWith('Screen', 'pc01', true, false, '', 'Emergency at the front desk', false)
    },
  },
  'remote: rules for one device': {
    scenario: { size: [1100, 800], remote: { devices: [device('db01', 'SRV-DB01', { rule_kinds: ['terminal', 'copy-to', 'copy-from', 'watch'] }), device('web02', 'SRV-WEB02')], others: 0, who: [],
      access: { groups: [{ id: 'g1', name: 'Servers' }], people: [somebody('anna', { me: true, manages: true, groups: [right('g1', true, true)] }), somebody('peter', { name: 'Peter Novák', limited: [{ device: 'db01', name: 'SRV-DB01', kinds: ['copy-to'], until: 1798300000 }] }), somebody('jana'), somebody('eva', { keys: [] }), somebody('martin', { keys: [], computers: [{ id: 'c1', model: 'PC-MARTIN', code: '' }] })],
        roles: [{ id: 'r1', name: 'Technicians', people: ['jana', 'martin'], manages: false, recordings: false, groups: [right('g1', false, true)] }] },
      known: { people: [], roles: [{ id: 'r2', name: 'On call', people: ['jana'], groups: [] }] },
      facts: [{ what: 'rule', more: true, who: 'peter', name: 'SRV-DB01', group: 'Servers', kinds: ['terminal'], ask: true, yes: [{ who: 'jana' }] }], warnings: [{ what: 'already', name: 'SRV-DB01', who: 'jana', group: 'Servers', kinds: ['terminal'], others: 0, left: 0 },
        { what: 'without-yes', name: 'SRV-DB01', who: 'peter', kinds: ['terminal'], yes: [{ name: 'jana' }, { name: 'Technicians', role: true }], until: 1798300000, others: 0, left: 0 }, { what: 'agrees', name: 'SRV-DB01, SRV-WEB02', who: 'eva', others: 0, left: 0 }, { what: 'unseen', name: 'BT95-QDZQ-3QWN-35VM', others: 0, left: 0 }] } },
    async run(p) {
      await p.evaluate(`window.__scenario.remote.made = n => ({ id: 'rule1', who: { id: n.who, name: 'peter', role: false, by_code: false }, kinds: n.kinds, ask: n.ask, yes: n.yes.map(id => ({ id, name: id.split('-')[1] ?? 'Technicians', role: id.startsWith('role:'), by_code: false })), nobody: false, already: [] })`)
      const chip = (group, text) => p.evaluate(`[...document.querySelectorAll('[role=dialog] [aria-label="${group}"] button')].find(b => b.innerText.trim() === ${JSON.stringify(text)}).click()`)
      await p.clickInTopBar(title)
      await p.clickInTopBar('Change: SRV-DB01')
      await p.shows('You can also let somebody use only this device.')
      await p.picture('1 pencil')
      await p.clickInTopBar('Change: Who may use it')
      await p.shows('anna: Terminal, Live view')
      await p.shows('The role Technicians (jana, martin): Live view')
      await p.shows('peter: Copy to the device (access until')
      await p.shows('None yet. With a rule somebody may use only this device')
      await p.picture('2 who may')
      // Four clicks for a terminal that needs a yes: new, who, whose yes, go on.
      await p.click('New rule')
      p.check(await p.blocked('Go on'), 'it goes on without a person')
      await chip('Who?', 'peter')
      p.check(!await p.evaluate(`[...document.querySelectorAll('[role=dialog] [aria-label="Yes, one of these:"] button')].some(b => b.innerText.trim() === 'peter')`), 'peter could say yes to himself')
      p.check(await p.evaluate(`[...document.querySelectorAll('[role=dialog] [aria-label="Yes, one of these:"] button')].find(b => b.innerText.trim() === 'eva').disabled`), 'eva has nothing to say yes with')
      await chip('Yes, one of these:', 'jana')
      await p.hides('less secure than a security key')
      await p.picture('3 new rule')
      await p.click('Go on')
      await p.calledWith('SetRule', 7, 'db01', '', { who: 'person:id-peter', kinds: ['terminal'], ask: true, yes: ['person:id-jana'] })
      await p.shows('peter gets rights only on the device SRV-DB01: Terminal, each connection with the yes of jana')
      await p.shows('SRV-DB01: jana has the right for the group Servers and so connects without approval: Terminal')
      await p.shows('peter connects to SRV-DB01 without the yes of jana or the role Technicians: Terminal')
      await p.shows('eva can then say yes when others connect to SRV-DB01, SRV-WEB02')
      await p.shows('whether a connection to BT95-QDZQ-3QWN-35VM still needs a yes after this')
      await p.picture('4 what is signed')
      await p.click('Confirm')
      // Back in the window, with the rule. Another one in its place: also files, and the yes of a role in which somebody has only the code.
      await p.shows('peter: Terminal, each connection with the yes of jana')
      await p.picture('5 there it stands')
      await p.clickInTopBar('Change the rule: peter')
      await p.pick('Copy to the device')
      await chip('Yes, one of these:', 'the role Technicians')
      await p.shows('Code from your phone: less secure than a security key (YubiKey)')
      await p.shows('A harmful program on the computer of whoever agrees could say yes, too.')
      await chip('Yes, one of these:', 'jana')
      await p.picture('6 a role with a code')
      await p.click('Go on')
      await p.calledWith('SetRule', 7, 'db01', 'rule1', { who: 'person:id-peter', kinds: ['terminal', 'copy-to'], ask: true, yes: ['role:r1'] })
      await p.click('Confirm')
      await p.shows('peter: Terminal, Copy to the device, each connection with the yes of the role Technicians')
      await p.click('Close')

      // The same at the person, and whoever gives the yes.
      await p.click('Who may what')
      await p.shows('SRV-DB01: Terminal, Copy to the device, each connection with the yes of the role Technicians')
      await p.shows('says yes to connections of others: SRV-DB01')
      await p.picture('7 who may what')
      await p.clickInTopBar('Change: peter')
      await p.shows('Rules for single devices')
      await p.picture('8 at the person')
      await p.clickInTopBar('Remove: peter, SRV-DB01')
      await p.shows('Remove this rule?')
      await p.calledWith('RemoveRule', 7, 'rule1')
      await p.click('Cancel')
      await p.clickInTopBar('Change: peter')
      await p.clickInTopBar('Change the rule: peter, SRV-DB01')
      await p.shows('Change the rule: SRV-DB01')
      await p.pick('No, without approval')
      await p.click('Go on')
      await p.calledWith('SetRule', 7, 'db01', 'rule1', { who: 'person:id-peter', kinds: ['terminal', 'copy-to'], ask: false, yes: [] })
      await p.click('Confirm')
      await p.shows('SRV-DB01: Terminal, Copy to the device, without approval')
    },
  },
  'remote: without asking only with a screen in the same rule': {
    scenario: { remote: { devices: [pc({ rule_kinds: ['screen', 'screen-view', 'copy-to', 'watch', 'screen-direct'] })], access: { people: [somebody('anna', { me: true, manages: true }), somebody('peter')] }, known: { people: [], roles: [] } } },
    async run(p) {
      const box = text => `[...document.querySelectorAll('[role=dialog] label')].find(l => l.innerText.trim() === ${JSON.stringify(text)}).querySelector('input')`
      await p.clickInTopBar(title)
      await p.clickInTopBar('Change: PC-RECEPTION')
      await p.clickInTopBar('Change: Who may use it')
      await p.click('New rule')
      await p.pick('Screen without asking')
      p.check(await p.evaluate(`${box('Screen without asking')}.checked`), 'the screen is chosen, so it can be')
      await p.evaluate(`document.querySelector('[role=dialog] label input[type=checkbox]:checked').click()`)
      await sleep(50)
      p.check(await p.evaluate(`${box('Screen without asking')}.disabled && !${box('Screen without asking')}.checked`), 'without a screen it says nothing')
    },
  },
  'remote: a rule with somebody who can say yes no longer, and an old agent': {
    scenario: { lang: 'sk', size: [1100, 800], remote: { access: { people: [somebody('anna', { me: true, manages: true }), somebody('peter'), somebody('jana')], news: { ...noNews, changes: [{ number: 12, by: ['anna'], since: 1798200000, others: 1, who: ['jana'], can: false, mine: true, part: false, facts: [{ what: 'rule', more: true, who: 'jana', name: 'SWITCH-3', kinds: ['web'] }] }] } },
      devices: [web, target({ rule_kinds: ['terminal', 'web', 'watch'], rules_wait: true, critical: 1, rules: [{ id: 'rule1', who: { id: 'person:id-peter', name: 'peter', role: false, by_code: false }, kinds: ['web'], ask: true, yes: [{ id: 'person:id-eva', name: 'eva', role: false, by_code: false }], nobody: true, already: [{ who: 'peter', kinds: ['web'], group: 'Servers' }] }] })],
      known: { people: [], roles: [] } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('Najprv sa musí aktualizovať SRV-WEB01.')
      await p.clickInTopBar('Zmeniť: SWITCH-3')
      await p.shows('a 1 pravidlo len pre toto zariadenie')
      await p.clickInTopBar('Zmeniť: Kto ho smie používať')
      await p.shows('peter: Webová stránka, každé pripojenie so súhlasom: eva')
      await p.shows('Teraz nemá kto súhlasiť')
      await p.shows('peter má právo na skupinu Servers, preto sa pripája bez súhlasu ďalších: Webová stránka')
      await p.shows('Čaká na druhého človeka: jana dostáva práva len na zariadenie SWITCH-3: Webová stránka, bez súhlasu ďalších')
      await p.shows('S každým pripojením musí súhlasiť ešte jeden človek.')
      await p.shows('Na túto skupinu nemá právo nikto.')
      await p.picture('')
    },
  },
  'remote: a connection that needs a yes by a rule': {
    scenario: { remote: { devices: [device('db01', 'SRV-DB01', { approval: { terminal: ['jana', 'martin'], 'copy-to': ['jana', 'martin'] } }), pc({ approval: { 'copy-to': ['jana'], 'copy-from': ['jana'] } }), server({ approval: { desktop: [] } })], byRule: true, onPhone, access: { phone: true, manage: false, recordings: false },
      running: [{ id: 's2', kind: 'terminal', name: 'SRV-DB01', watch: true, asks: ['jana'], username: 'eva', computer: 'PC-EVA', since: 1798200000, watchers: [], gap: false, mine: false }],
      approve: { device: 'SRV-DB01', username: 'peter', computer: 'PC-1', kind: 'terminal', copy_to: true, until: 1798300000, why: 'The backup has failed since Friday', others: 1 } } },
    async run(p) {
      const reason = 'The backup has failed since Friday', field = '[role=dialog] input[maxlength="200"]'
      await p.clickInTopBar(title)
      await p.clickInTopBar('Terminal: SRV-DB01')
      await p.shows('jana or martin reads this line and has to agree, within 15 minutes.')
      await p.hides('Also copy files.')
      await p.type('[role=dialog] input[maxlength="255"]', 'root')
      await sleep(80)
      p.check(await p.blocked('Connect'), 'it goes on without a reason')
      await p.type(field, `${reason}${'!'.repeat(80)}`)
      p.check(await p.evaluate(`document.querySelector('[role=dialog] input[maxlength="200"]').value.length`) === 80, 'a phone could not show all of it')
      await p.type(field, reason)
      await p.pick('Phone').catch(() => {})
      await p.picture('1 why')
      await p.click('Connect')
      await p.shows('another person has to agree')
      const [[, login]] = await p.calls('Connect')
      p.check(login.why === reason && login.files === false, JSON.stringify(login))
      await step(p, { do: 'approve', approve: { device: 'SRV-DB01', username: 'peter', computer: 'PC-1', kind: 'terminal', until: 1798300000, why: reason, others: 1, waits: { agreed: [], who: ['jana', 'martin'], until: 1798300800 } } })
      await p.shows('Now a colleague has to agree')
      await p.shows('jana or martin can do it, in the app on the page Waiting for you. Best call them. There is time until')
      await p.picture('2 waits')
      await step(p, { do: 'end', why: 'nobody-left' })
      await p.shows('Nobody is left who may agree to this connection. Whoever manages access has just been told.')

      // The screen needs nobody, but the files do.
      await p.clickInTopBar('Devices')
      await p.clickInTopBar('Screen: PC-RECEPTION')
      p.check(await p.has('Connect'), 'the screen alone waits for a reason')
      await p.pick('Also copy files. jana has to agree to that.')
      await p.shows('jana reads this line and has to agree')
      p.check(await p.blocked('Connect'), 'files without a reason')
      await p.type(field, 'New price list')
      await p.picture('3 files')
      await p.click('Connect')
      await p.calledWith('Screen', 'pc01', true, false, '', 'New price list', true)
      await p.clickInTopBar('Devices')
      await p.clickInTopBar('Remote desktop: SRV-WIN')
      await p.shows('Nobody is left who may agree to this. Whoever manages access hears of it as soon as you try.')
      await p.type(field, 'New certificate')
      await p.click('Connect')
      await p.calledWith('Desktop', 'win01', false, '', 'New certificate', false)

      await p.clickInTopBar('Running')
      await p.clickInTopBar('Watch: SRV-DB01, eva')
      await p.type(field, 'Training')
      await p.click('Connect')
      await p.calledWith('Watch', 's2', false, 'Training')
    },
  },
  'remote: somebody without any device says yes': {
    scenario: { remote: { devices: [], access: { manage: false, agrees: true, recordings: false, phone: true, keys: [], news: { ...noNews, connections: [
      { id: 'c1', critical: false, direct: true, by: ['phone'], device: 'PC-RECEPTION', username: 'peter', name: 'Peter Novák', computer: 'PC-PETER', kind: 'screen', until: 1798300000, why: 'The backup has failed since Friday', late: 1798300800 },
      { id: 'c2', critical: false, direct: false, by: [], device: 'SRV-DB01', username: 'eva', name: '', computer: 'PC-EVA', kind: 'terminal', until: 1798300000, why: 'A new version', late: 1798300800 }] } } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('peter wants to connect to PC-RECEPTION') // the page opens there, because it doesn't wait for long
      await p.picture('1 waits')
      await p.evaluate(`[...document.querySelectorAll('button')].filter(b => b.innerText.trim() === 'Look at it')[0].click()`)
      await p.shows('Peter Novák) needs your yes for this connection.')
      await p.shows('Nobody at the computer has to allow it then.')
      await p.hides('only with a security key')
      await p.picture('2 look at it')
      await p.click('Agree')
      await p.shows('Let somebody else connect')
      await p.picture('3 on the phone')
      await p.toast('You have agreed.')
      await p.calledWith('AgreeOnPhone', 'c1')
      await p.gone('peter wants to connect')
      await p.click('Look at it')
      await p.shows('You can’t say yes on this computer, only refuse.')
      p.check(await p.blocked('Agree'), 'it could be agreed')
      await p.click('Refuse')
      await p.calledWith('RefuseConnection', 'c2')
      await p.shows('Nothing waits for you.')
      await p.clickInTopBar('Devices')
      await p.shows('When a connection needs your yes, it stands on the page Waiting for you.')
      await p.picture('4 no device')
    },
  },
  'remote: somebody asks for access': {
    scenario: { lang: 'sk', remote: { devices: [device('web01', 'SRV-WEB01', { until: 1798300000, watch: false }), pc({ screen: false, see: false, ask: ['screen', 'screen-view', 'desktop', 'copy-to', 'copy-from'] })],
      access: { manage: false, recordings: false } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('prístup do')
      await p.picture('1 list')
      await p.clickInTopBar('Požiadať o prístup: PC-RECEPTION')
      await p.shows('Prístup k PC-RECEPTION')
      await p.pick('Kopírovať do zariadenia aj z neho')
      await p.evaluate(`(() => { const s = document.querySelector('[role=dialog] select'); s.value = '24'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      p.check(await p.blocked('Požiadať'), 'it goes on without a reason')
      await p.type('[role=dialog] input[maxlength="200"]', 'Nová tlačiareň')
      await p.picture('2 form')
      await p.click('Požiadať')
      await p.calledWith('AskAccess', 'pc01', ['screen', 'copy-to', 'copy-from'], 24, 'Nová tlačiareň')
      await p.toast('Žiadosť je odoslaná.')
      await p.shows('Požiadali ste, zatiaľ nikto neodpovedal')
      await p.picture('3 asked')
      await p.click('Čaká na vás')
      await p.click('Vziať späť')
      await p.calledWith('RefuseAccess', 'w9')
      await p.gone('Vaše žiadosti')
    },
  },
  'remote: whoever may confirm gives access without a question': {
    scenario: { remote: { devices: [device('web01', 'SRV-WEB01', { kinds: ['terminal', 'copy-to', 'copy-from'] }), device('db01', 'SRV-DB01', { terminal: false, watch: false, ask: ['terminal'], kinds: ['terminal'] }), device('scan', 'SCAN-1', { scanner: true, terminal: false })],
      access: { two: true, one_admin: false, people: [somebody('anna', { me: true, manages: true }), somebody('peter', { name: 'Peter Novák' })] },
      others: 0, who: [], facts: [{ what: 'limited', more: true, who: 'peter', name: 'SRV-WEB01', kinds: ['terminal', 'copy-to', 'copy-from'], until: 1798300000 }] } },
    async run(p) {
      const who = () => p.evaluate(`[...document.querySelectorAll('[role=dialog] select')[0].options].map(o => o.text).join('|')`)
      const choose = id => p.evaluate(`(() => { const s = document.querySelector('[role=dialog] select'); s.value = '${id}'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await p.clickInTopBar(title)
      await p.hides('Ask for access')
      await p.hides('Give access for a limited time: SCAN-1')
      await p.clickInTopBar('Give access for a limited time: SRV-WEB01')
      await p.shows('What may this person do there?')
      p.check(await who() === '|peter (Peter Novák)', `whoever has the right already gets it: ${await who()}`)
      p.check(await p.blocked('Go on'), 'it goes on without a person')
      await choose('id-peter')
      await p.pick('Copy to the device and from it')
      await p.picture('1 for whom')
      await p.click('Go on')
      await p.shows('Give peter access to SRV-WEB01?')
      await p.shows('It counts as soon as you confirm.')
      await p.calledWith('GiveFor', 7, 'id-peter', 'web01', ['terminal', 'copy-to', 'copy-from'], 4)
      await p.picture('2 what is signed')
      await p.click('Give access')
      await p.shows('Touch your security key')
      await p.calledWith('Sign', 'd1', false)
      await p.gone('Give peter access to SRV-WEB01?')

      // For herself it is a question, because two people confirm changes here.
      await p.clickInTopBar('Give access for a limited time: SRV-DB01')
      p.check(await who() === '|anna (you)|peter (Peter Novák)', await who())
      await p.shows('What do you need?')
      await p.type('[role=dialog] input[maxlength="200"]', 'New certificate')
      await p.picture('3 for oneself')
      await p.click('Ask')
      await p.calledWith('AskAccess', 'db01', ['terminal'], 4, 'New certificate')
    },
  },
  'remote: the last right ends while the window is open, and comes back': {
    scenario: { remote: { devices: [web], access: { manage: false, recordings: false } } },
    async run(p) {
      const there = async () => (await p.evaluate(inTopBar)).some(b => b.endsWith(title))
      await p.clickInTopBar(title)
      await p.shows('SRV-WEB01')
      await p.evaluate(`window.__scenario.remote.state = { show: '', none: true }; window.__scenario.remote.fails = 'not-allowed: '`)
      await sleep(4000) // the list is asked for every five seconds
      await p.toast('You have no right in remote management any more, so it was closed.')
      await p.gone('SRV-WEB01')
      p.check(!await there(), 'the button is still there')
      await p.neverShowed('You aren’t allowed to do this.')
      await p.evaluate(`window.__scenario.remote.state = {}; window.__scenario.remote.fails = ''; window.dispatchEvent(new Event('focus'))`)
      await sleep(500)
      p.check(await there(), 'the button doesn’t come back')
      await p.hides('SRV-WEB01') // and nothing opens by itself
      await p.clickInTopBar(title)
      await p.shows('SRV-WEB01')
    },
  },
  'remote: the last right ends while a terminal is open': {
    scenario: { remote: { devices: [web], noPassword: true, access: { manage: false, recordings: false } } },
    async run(p) {
      const there = async () => (await p.evaluate(inTopBar)).some(b => b.endsWith(title))
      await terminal(p)
      await p.evaluate(`window.__output('the last line\\r\\n')`)
      await p.evaluate(`window.__scenario.remote.state = { show: '', none: true }; window.__scenario.remote.fails = window.__scenario.remote.accessFails = 'not-allowed: '`)
      await p.evaluate(`window.__step({ do: 'end', why: 'withdrawn', detail: 'the access for a limited time is over' })`)
      await sleep(6000) // the server is asked every five seconds
      await p.shows('the access for a limited time is over')
      p.check(await there(), 'the button is gone while something is open')
      p.check(!await p.evaluate(`[...document.querySelectorAll('[role=tab]')].some(b => ['Devices', 'Security keys', 'Running'].includes(b.title))`), 'the lists are still there')
      p.check((await p.evaluate(`document.querySelector('.fixed.bottom-4')?.innerText ?? ''`)) === '', 'it says that it was closed')
      await p.picture('1 what is left')
      await p.clickInTopBar('Close SRV-WEB01')
      await p.toast('You have no right in remote management any more, so it was closed.')
      await sleep(300)
      p.check(!await there(), 'the button is still there')
    },
  },
  'remote: a key counts, and there is no right yet': {
    scenario: { remote: { access: nothing } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Security keys')
      await p.evaluate(`window.__scenario.remote.state = { show: '', none: true }; window.__scenario.remote.accessFails = 'not-allowed: '`)
      await sleep(5500)
      await p.toast('You have no right in remote management yet. It comes back as soon as somebody gives you one.')
    },
  },
  'remote: the server was put back to an older state': {
    scenario: { remote: { access: { older: true, older_on: 'SRV-DB01', older_by: ['peter'], one_admin: true } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.shows('it is SRV-DB01, and the newer changes there are signed by peter.')
      await p.picture('1 the names')
      await p.click('Open with the recovery file')
      p.check(await p.evaluate(`[...document.querySelectorAll('input[name=how-many]')].map(x => x.checked).join()`) === 'false,false', 'something is chosen beforehand, although the older list may be wrong')
      await p.click('Choose a file…')
      await p.type('[role=dialog] input[maxlength="60"]', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH')
      p.check(await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText === 'Confirm').disabled`), 'it goes on without that choice')
      await p.pick('One admin')
      await p.click('Confirm')
      await p.calledWith('Recover', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', [], false, false, false, true)
    },
  },
  'remote: an older state, and this app lacks the newer changes, too': {
    scenario: { remote: { access: { older: true, older_here: true, older_on: 'SRV-DB01', older_by: ['peter'], people: [somebody('anna', { me: true, manages: true }), somebody('jana', { manages: true })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Security keys')
      await p.click('Open with the recovery file')
      await p.shows('Better open it in the app of peter, which has them')
      await p.shows('only you keep your rights')
      p.check(!await p.evaluate(`document.querySelector('[role=dialog]').innerText.includes('All other rights stay')`), 'it says that the other rights stay')
      p.check(!await p.evaluate(`document.querySelector('[role=dialog]').innerText.includes('As before')`), 'it goes on with a key that may have been taken out meanwhile')
      p.check(!await p.evaluate(`document.querySelector('[role=dialog]').innerText.includes('Who else can still confirm?')`), 'it asks who else may confirm, although nobody else keeps a right')
      await p.picture('1 behind')
    },
  },
  'remote: only one is left, and the recovery file helps': {
    scenario: { remote: { access: { two: true, colleague: true, confirm: 2, people: [somebody('anna', { me: true, manages: true, recordings: true }), somebody('peter', { name: 'Peter Novák', manages: true, limited: [{ device: 'web01', name: 'SRV-WEB01', kinds: ['terminal'], until: 1798300000 }] })] },
      others: 0, who: [], facts: [{ what: 'person', more: false, who: 'peter' }, { what: 'recordings-key', more: true }], warnings: [{ what: 'one-left', name: '', others: 0, left: 1 }, { what: 'few-left', name: 'SRV-DB01', others: 1, left: 1 }, { what: 'no-viewer-left', name: '', others: 0, left: 0 }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('adds something. While one of them is away, nobody gets anything new')
      await p.picture('1 two')
      await p.clickInTopBar('Change: peter')
      await p.shows('SRV-WEB01 access until')
      await p.shows('Open critical devices alone')
      await p.picture('2 peter')
      await p.click('Remove')
      await p.shows('After this only one person may confirm changes.')
      await p.shows('Too few people are left for SRV-DB01')
      await p.shows('After this nobody who may confirm changes sees recordings.')
      await p.shows('Changes in this list: 2')
      await p.shows('It counts as soon as you confirm.')
      await p.picture('3 the warning')
      await p.click('Cancel')
      await p.evaluate(`window.__scenario.remote.warnings = [{ what: 'something-new', name: '', others: 0, left: 0 }]`)
      await p.click('Remove')
      await p.shows('This change has a consequence that this app can’t explain.')
      p.check(await p.blocked('Remove'), 'it can be confirmed all the same')
      await p.click('Cancel')
      await p.click('Cancel')
      await p.evaluate(`Object.assign(window.__scenario.remote.access, { colleague: false, confirm: 1 })`)
      await sleep(2000)
      await until(p, `document.body.innerText.includes('You are the only one left who may confirm changes.')`, 'nobody says that only one is left')
      await p.picture('4 one')
      await p.click('Open with the recovery file')
      await p.click('Choose a file…')
      await p.type('[role=dialog] input[maxlength="60"]', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH')
      await p.shows('After that only you may confirm changes.')
      await p.picture('5 the file')
      await p.pick('peter')
      await p.gone('After that only you may confirm changes.')
      await p.evaluate(`window.__scenario.remote.recoverClosed = true`)
      await p.click('Confirm')
      await p.calledWith('Recover', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', ['id-peter'], false, false, false, false)
      await p.shows('Nothing has changed yet.')
      await p.picture('6 without the recordings')
      await p.click('Go on without these recordings')
      await p.calledWith('Recover', 'AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH', ['id-peter'], false, false, true, false)
      await p.toast('Some older recordings can’t be opened any more')
    },
  },
  'remote: nobody is told any more who watches': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true })] }, facts: [{ what: 'quiet', more: true }], others: 1, who: ['jana', 'peter'] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Whoever works on a device sees who watches.')
      await p.click('Switch off')
      await p.shows('Nobody is told any more who watches live. Your company answers for that')
      await p.shows('It counts only when jana or peter has confirmed it, too.')
      await p.picture('off')
      await p.click('Confirm')
      await p.calledWith('SetQuiet', 7, true)
      await p.toast('Now jana or peter has to confirm it.')
    },
  },
  'remote: light': {
    scenario: { size: [800, 580], lang: 'sk', remote: { running: connections(), recordings: { recordings: recordings() }, devices: [web], waiting: [{ code: 'DDDD-1111-2222-3333', computer: 'db01.example.com', system: 'Ubuntu 24.04.1 LTS', address: '192.0.2.7', asked: 0 }],
      access: { waiting: [newKey('jana', 'PC-JANA')], people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true)] }), somebody('peter')] } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Svetlé farby')
      await p.shows('Nové zariadenia')
      await p.picture('devices')
      await p.clickInTopBar('Prebiehajúce') // in so small a window the others have only a title
      await p.shows('SRV-DB01')
      await p.picture('running')
      await p.clickInTopBar('Nahrávky')
      await p.shows('Nemá koniec')
      await p.picture('recordings')
      await p.clickInTopBar('Bezpečnostné kľúče')
      await p.shows('YubiKey 5 Series with NFC')
      await p.picture('keys')
      await p.clickInTopBar('Kto čo smie')
      await p.shows('zatiaľ nesmie nič')
      await p.picture('rights')
      await p.clickInTopBar('Čaká na vás')
      await p.click('Porovnať kód')
      await p.click('Kódy sú rovnaké')
      await p.picture('what')
    },
  },
  'remote: the screen of a PC': {
    scenario: { remote: { devices: [web, pc()], approve: { device: 'PC-RECEPTION', username: 'anna', computer: 'PC-1', kind: 'screen', until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('PC-RECEPTION')
      await p.picture('1 devices')
      await p.clickInTopBar('Screen: PC-RECEPTION')
      await p.calledWith('Screen', 'pc01', true, false, '', '', false)
      await p.shows('See and control the screen')
      await p.picture('2 touch')
      await step(p, { do: 'approved' })
      await step(p, { do: 'state', state: { now: 'asking', monitor: 0, monitors: null, prompt: false } })
      await p.shows('Waiting for the person at the computer')
      await p.picture('3 asking')
      await step(p, state('open'))
      await step(p, { do: 'pictures', pictures: samples.pictures.slice(0, 1) })
      await sleep(200)
      p.check(await p.evaluate(`document.querySelector('canvas').offsetParent === null`) || samples.pictures[0].last, 'half a picture is shown')
      await step(p, { do: 'pictures', pictures: samples.pictures.slice(1) })
      await seen(p)
      await drawnRight(p)
      await p.picture('4 open')
      await step(p, { do: 'watched', watchers: ['jana'] })
      await p.shows('jana is watching')
      await p.clickInTopBar('Monitor 2, 640 × 480')
      same(p, (await acts(p)).filter(a => !a.hidden).at(-1), { do: 'show', monitor: 1, hidden: false })
      await step(p, state('paused'))
      await p.shows('Paused by the person at the computer')
      await p.picture('5 paused')
      await acts(p)
      await p.evaluate(`document.querySelector('canvas').dispatchEvent(new MouseEvent('mousedown', { bubbles: true, clientX: 300, clientY: 300 }))`)
      same(p, await acts(p), [])
      await step(p, state('locked'))
      await p.shows('It goes on when the person is back.')
      await step(p, state('open', { prompt: true }))
      await p.shows('A password typed here can be stolen on this computer.')
      await p.picture('6 prompt')
      await p.clickInTopBar('Close PC-RECEPTION')
      await p.shows('End the connection to PC-RECEPTION?')
      await p.click('Cancel')
      await step(p, { do: 'end', why: 'there' })
      await p.shows('The person at the computer has ended the connection.')
      await p.picture('7 ended')
      await p.click('Connect again')
      await p.called('Screen', 2)
      await p.shows('See and control the screen')
      await step(p, { do: 'end', why: 'refused' })
      await p.shows('The person at the computer has refused.')
    },
  },
  'remote: mouse and keys on the other side': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      await acts(p)
      const place = () => p.evaluate(`(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height } })()`)
      // At every size the same point.
      for (const zoom of ['fit', 'exact']) {
        const r = await place()
        p.check(zoom === 'fit' ? r.w > 600 && Math.abs(r.w / r.h - 4 / 3) < 0.01 : r.w === 400 && r.x % 1 === 0 && r.y % 1 === 0, `${zoom}: ${JSON.stringify(r)}`)
        for (const [x, y] of [[0, 0], [123, 77], [399, 299]]) {
          const at = [r.x + (x + 0.5) * r.w / 400, r.y + (y + 0.5) * r.h / 300]
          await mouse(p, 'mousePressed', ...at)
          await mouse(p, 'mouseReleased', ...at)
          same(p, await acts(p), [{ do: 'button', monitor: 0, x, y, code: 1, down: true }, { do: 'button', monitor: 0, x, y, code: 1, down: false }])
        }
        await p.clickInTopBar(zoom === 'fit' ? 'Real size (100 %)' : 'Fit the window')
        await sleep(150)
      }
      const r = await place(), middle = [r.x + r.w / 2, r.y + r.h / 2]
      await mouse(p, 'mousePressed', ...middle, 'right')
      await p.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: 5, y: r.y + 10, button: 'right', buttons: 2 }) // dragged out of the picture
      await mouse(p, 'mouseReleased', 5, r.y + 10, 'right')
      const drag = await acts(p, true)
      same(p, [drag[0], drag.at(-1)].map(a => [a.do, a.code, a.x]), [['button', 2, 200], ['button', 2, 0]])
      p.check(drag.some(a => a.do === 'move' && a.x === 0), JSON.stringify(drag))
      await p.send('Input.dispatchMouseEvent', { type: 'mouseWheel', x: middle[0], y: middle[1], deltaX: 0, deltaY: 100 })
      same(p, await acts(p), [{ do: 'wheel', monitor: 0, x: 200, y: 150, code: -120 }])

      const press = async (key, code, modifiers = 0, text) => { // Alt 1, Ctrl 2, Shift 8
        await p.send('Input.dispatchKeyEvent', { type: text ? 'keyDown' : 'rawKeyDown', key, code, modifiers, text })
        await p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers })
      }
      const keys = async () => (await acts(p)).map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.key : a.do + ':' + (a.text ?? a.key ?? ''))
      for (const c of 'Žlťučký kôň @€') await press(c, 'KeyA', 0, c)
      p.check((await keys()).join('') === [...'Žlťučký kôň @€'].map(c => 'char:' + c).join(''), 'characters')
      await p.send('Input.imeSetComposition', { text: 'ˇ', selectionStart: 1, selectionEnd: 1 }) // a dead key, or how Chinese is written
      same(p, await keys(), [])
      await p.send('Input.insertText', { text: 'ď' })
      same(p, await keys(), ['char:ď'])
      for (const [key, code] of [['Enter', 'Enter'], ['Backspace', 'Backspace'], ['Tab', 'Tab'], ['Escape', 'Escape'], ['F5', 'F5'], ['ArrowLeft', 'ArrowLeft'], ['Delete', 'Delete']]) await press(key, code)
      same(p, await keys(), ['Enter', 'Backspace', 'Tab', 'Escape', 'F5', 'ArrowLeft', 'Delete'].flatMap(k => ['+' + k, '-' + k]))
      const down = (key, code, modifiers) => p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers }), up = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers })
      await down('Control', 'ControlLeft', 2)
      await press('z', 'KeyY', 2) // a Slovak keyboard, where these two are swapped
      await press('+', 'Digit1', 2) // and 1 writes +
      await press('с', 'KeyC', 2) // a Russian one: this isn't our c
      await up('Control', 'ControlLeft')
      same(p, await keys(), ['+Control', '+z', '-z', '+1', '-1', 'copy:c', '-Control'])
      // AltGr, as Windows says it: Ctrl first.
      await down('Control', 'ControlLeft', 2)
      await down('AltGraph', 'AltRight', 3)
      await press('€', 'KeyE', 0, '€')
      await up('Control', 'ControlLeft', 0)
      await up('AltGraph', 'AltRight')
      same(p, await keys(), ['+Control', '-Control', 'char:€'])
      // Ctrl was let go while another window had the keys.
      await down('Control', 'ControlLeft', 2)
      await press('ArrowUp', 'ArrowUp')
      same(p, await keys(), ['+Control', '-Control', '+ArrowUp', '-ArrowUp'])
      await p.evaluate('document.activeElement.blur()')
      same(p, await keys(), ['let-go:'])
      await p.shows('Click the picture to type there')

      for (const [label, ...want] of [['Ctrl + Alt + Del', 'attention:'], ['Lock (Windows + L)', '+Meta', '+l', '-l', '-Meta'], ['Ctrl + Shift + Esc', '+Control', '+Shift', '+Escape', '-Escape', '-Shift', '-Control']]) {
        await p.clickInTopBar('More keys')
        await p.click(label)
        same(p, await keys(), want)
      }
      await p.clickInTopBar('More keys')
      await p.picture('more keys')
      p.check(await p.evaluate('window.__atOnce') === 1, 'several calls at once')
    },
  },
  'remote: text in both directions': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      const ctrl = async (letter, clipboard) => {
        if (clipboard !== undefined) await p.evaluate(`window.__clipboard = ${JSON.stringify(clipboard)}`)
        await key(p, letter, { ctrl: true })
        return (await acts(p)).filter(a => a.do !== 'show').map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.key : `${a.do} ${a.text ?? a.key}`)
      }
      const v = ['+Control', '+v', '-v', '-Control']
      await acts(p)
      same(p, await ctrl('v', 'mine'), ['paste mine'])
      same(p, await ctrl('v'), v) // it lies there now
      same(p, await ctrl('v', ''), v)
      same(p, await ctrl('c', 'mine too'), ['copy c'])
      await step(p, { do: 'copied', text: 'theirs' })
      await until(p, `window.__clipboard === 'theirs'`, 'nothing has arrived')
      same(p, await ctrl('v'), v) // with its fonts
      same(p, await ctrl('x'), ['copy x'])
      await step(p, { do: 'copied' }) // a file, for example
      await sleep(100)
      p.check(await p.evaluate(`window.__clipboard === 'theirs'`), 'our clipboard was emptied')
      same(p, await ctrl('v'), v) // the file, and not our old text
      same(p, await ctrl('v', 'mine again'), ['paste mine again'])
      await p.clickInTopBar('Take what was copied there')
      same(p, (await acts(p)).map(a => [a.do, a.key]), [['copy', '']])
      await step(p, { do: 'copied' })
      await p.shows('No text was copied there.')
      p.check(!(await p.evaluate('document.documentElement.outerHTML')).includes('mine'), 'the text stands in the page')
    },
  },
  'remote: a picture that isn’t one': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      const [first] = samples.pictures
      for (const [name, data] of Object.entries(samples.bad)) {
        await step(p, { do: 'pictures', pictures: [{ ...first, number: 99, first: false, last: true, data }] })
        await until(p, `document.body.innerText.includes('The device sends pictures that this app can’t show.')`, name)
        p.check(await p.evaluate(`window.__calls.at(-1)[0] === 'Close' && !window.__calls.some(c => c[0] === 'Seen' && c[2] === 99)`), name)
        await p.click('Connect again')
        await step(p, state('open'))
        await step(p, { do: 'pictures', pictures: samples.pictures })
        await sleep(300)
        await drawnRight(p)
      }
    },
  },
  'remote: only seeing a screen': {
    scenario: { remote: { devices: [pc({ screen: false })] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('See the screen: PC-RECEPTION')
      await p.calledWith('Screen', 'pc01', false, false, '', '', false)
      await step(p, state('open'))
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await p.shows('You only see')
      const r = await p.evaluate(`(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return [r.x + 50, r.y + 50] })()`)
      await mouse(p, 'mousePressed', ...r)
      await mouse(p, 'mouseReleased', ...r)
      await key(p, 'a', { text: 'a' })
      same(p, (await acts(p, true)).filter(a => a.do !== 'show'), [])
      p.check(!await p.evaluate(tool('More keys')), 'there are keys to press')
      await p.picture('')
    },
  },
  'remote: a hidden window gets no pictures': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      await acts(p)
      await p.clickInTopBar('Devices')
      same(p, (await acts(p)).filter(a => a.do === 'show'), [{ do: 'show', monitor: 0, hidden: true }])
      await p.clickInTopBar('PC-RECEPTION')
      same(p, (await acts(p)).filter(a => a.do === 'show'), [{ do: 'show', monitor: 0, hidden: false }])
      // The clock there makes a picture every second. When none comes, the line is broken.
      await sleep(5700)
      await p.shows('Nothing comes from there.')
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await until(p, `!document.body.innerText.includes('Nothing comes from there.')`, 'the hint goes')
    },
  },
  'remote: the screen in full size': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      await p.evaluate(`window.__full = []; const r = window.runtime; window.runtime = new Proxy({}, { get: (_, n) => ['WindowFullscreen', 'WindowUnfullscreen'].includes(n) ? () => window.__full.push(n) : r[n] }); 0`)
      await p.clickInTopBar('Full screen')
      await sleep(300)
      const covered = `(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return r.height === innerHeight && document.elementFromPoint(innerWidth / 2, innerHeight / 2) === document.querySelector('canvas') })()`
      p.check(await p.evaluate(covered), 'it doesn’t fill the window')
      await p.picture('bar')
      await step(p, { do: 'watched', watchers: ['jana'] })
      await sleep(2600)
      await mouse(p, 'mouseMoved', 500, 400)
      await sleep(300)
      await p.shows('jana is watching') // also without the bar
      await p.picture('no bar')
      await mouse(p, 'mouseMoved', 500, 1)
      await sleep(300)
      await p.clickInTopBar('Leave full screen (Ctrl+Alt+Home)')
      await sleep(200)
      p.check(!await p.evaluate(covered), 'it stays')
      same(p, await p.evaluate('window.__full'), ['WindowFullscreen', 'WindowUnfullscreen'])
    },
  },
  'remote: combinations go there': {
    scenario: { remote: { devices: [pc()] } },
    async run(p) {
      await screenOf(p)
      const takes = async () => { await sleep(100); return p.evaluate(`window.__calls.splice(0).filter(c => c[0] === 'TakeCombos').map(c => c.slice(1).join(' '))`) }
      const says = (Do, key = 0, place = 0, more) => p.evaluate(`window.__events['remote.combo'](${JSON.stringify({ session: 's1', do: Do, key, place, held: [], ...more })})`)
      const keys = async () => (await acts(p)).filter(a => a.do !== 'show').map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.key : a.do)
      const inFocus = () => p.evaluate(`document.activeElement.tagName === 'TEXTAREA'`)
      await keys()
      same(p, await takes(), []) // only in full screen
      await p.clickInTopBar('Full screen')
      await p.shows('Ctrl+Alt+Home leads out.')
      await p.shows('Windows + E and Alt + Tab go to PC-RECEPTION.')
      await p.picture('1 the way out')
      same(p, await takes(), ['s1 true'])
      await says('down', 91, 347)
      await says('down', 69, 18)
      await says('up', 69, 18)
      await says('up', 91, 347)
      same(p, await keys(), ['+Meta', '+e', '-e', '-Meta'])
      // Alt has come through the browser, or not yet. It is let go on both ways, in any order.
      await p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Alt', code: 'AltLeft', modifiers: 1 })
      await says('down', 9, 15, { held: [56] })
      await says('up', 9, 15)
      await says('up', 164, 56)
      await p.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Alt', code: 'AltLeft' })
      await says('down', 9, 15, { held: [54, 56] })
      await says('up', 161, 54)
      await says('over')
      same(p, await keys(), ['+Alt', '+Tab', '-Tab', '-Alt', '+Shift', '+Alt', '+Tab', '-Shift', 'let-go'])
      await says('down', 91, 347, { session: 's2' })
      same(p, await keys(), []) // of another screen
      await sleep(1000)
      p.check((await takes()).length >= 1, 'it doesn’t ask again')
      await says('out')
      await p.gone('leads out')
      same(p, (await takes()).slice(-1), ['s1 false'])
      p.check(!await inFocus(), 'the picture keeps the keys')
      await p.shows('Click the picture to type there')

      await p.clickInTopBar('More keys')
      await p.click('Always')
      const r = await p.evaluate(`(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return [r.x + 50, r.y + 50] })()`)
      await mouse(p, 'mousePressed', ...r)
      await mouse(p, 'mouseReleased', ...r)
      await p.shows('Ctrl+Alt+Home leads out.')
      same(p, await takes(), ['s1 true'])
      await p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Home', code: 'Home', modifiers: 3 })
      same(p, [await inFocus(), (await takes()).slice(-1)], [false, ['s1 false']])
      p.check(!(await keys()).includes('+Home'), 'it went there')

      await p.clickInTopBar('More keys')
      await p.click('Never')
      await mouse(p, 'mousePressed', ...r)
      await mouse(p, 'mouseReleased', ...r)
      await p.clickInTopBar('Full screen')
      await p.shows('Ctrl+Alt+Home leads out.')
      await p.hides('Windows + E and')
      same(p, await takes(), [])
      await p.evaluate('document.activeElement.blur()')
      await p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key: 'Cancel', code: 'Pause', modifiers: 3 })
      await sleep(200)
      p.check(await p.evaluate(tool('Full screen')), 'it stays full')
      p.check(await p.evaluate(`localStorage.getItem('proidentity:remoteCombos')`) === 'never', 'it isn’t remembered')
    },
  },
  'remote: live view and recording of a screen': {
    scenario: { remote: { running: [{ id: 's2', kind: 'screen', name: 'PC-RECEPTION', watch: true, username: 'peter.novak', computer: 'PC-PETER', since: 1798200000, watchers: [], gap: false, mine: false }], recordings: { recordings: [{ ...recordings()[2], kind: 'screen', name: 'PC-RECEPTION' }] },
      opened: { ...opened(), kind: 'screen', device: 'PC-RECEPTION', complete: true, problem: '', until: opened().began + 6_000, marks: [{ at: 0, note: 'allowed' }, { at: 100, note: 'open, monitor 1' }, { at: 3_000, note: 'pasted 28 bytes' }, { at: 4_000, note: 'paused, monitor 1' }, { at: 4_500, note: 'open, monitor 1' }].map(m => mark(m.at, m)) },
      shown: [[...samples.pictures.map((picture, i) => ({ at: i * 100, picture })), { at: 3_500, gap: true }, { at: 3_600, picture: { ...samples.pictures.at(-1), number: 50 } }]] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Running')
      await p.shows('See and control the screen')
      await p.clickInTopBar('Watch: PC-RECEPTION, peter.novak')
      await step(p, { do: 'ready' })
      await p.shows('is told first')
      await step(p, state('open'))
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await drawnRight(p)
      await p.picture('live')
      await key(p, 'a', { text: 'a' })
      await p.called('Act', 0)
      await p.clickInTopBar('Close PC-RECEPTION')
      await p.click('Recordings')
      await p.shows('peter.novak · PC-PETER')
      await p.clickInTopBar([...(await p.evaluate(`[...document.querySelectorAll('button')].map(b => b.getAttribute('aria-label') ?? '')`))].find(l => l.startsWith('Play: PC-RECEPTION')))
      await p.type('[role=dialog] input', 'Ticket 4711')
      await p.click('Load and play')
      await p.shows('The person at the computer has allowed it')
      await p.shows('Text pasted there (28 B)')
      await p.shows('It goes on')
      await sleep(1500)
      await drawnRight(p)
      await p.picture('recording')
      const there = `document.querySelector('canvas').offsetParent !== null`
      await p.evaluate(`(() => { const r = document.querySelector('input[type=range]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(r, 5000); r.dispatchEvent(new Event('input', { bubbles: true })) })()`)
      await sleep(400)
      p.check(!await p.evaluate(there), 'after a gap an old picture stays')
      await p.evaluate(`(() => { const r = document.querySelector('input[type=range]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(r, 2000); r.dispatchEvent(new Event('input', { bubbles: true })) })()`)
      await until(p, there, 'jumping back')
      await drawnRight(p)
    },
  },
  'remote: the right to a screen': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true, { screen: true })] }), somebody('peter', { groups: [right('g1', false, false, { see: true, direct: true })] })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Servers: Terminal, Screen (Control), Live view')
      await p.shows('Servers: Screen (Only see, without asking)')
      await p.clickInTopBar('Change: peter')
      await p.shows('nobody at the computer has to allow it')
      await p.picture('')
      await p.evaluate(`(() => { const s = document.querySelector('[role=dialog] select'); s.value = '2'; s.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await signs(p)
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', false, false, { screen: true })] })
    },
  },
  'remote: files beside the terminal': {
    scenario: { size: [1180, 720], remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 }, folders } },
    async run(p) {
      await terminal(p)
      await p.shows('Copy to the device and from it')
      await p.picture('1 approve')
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.evaluate(`window.__output(${JSON.stringify(topScreen(20))})`)
      await p.click('Files')
      await lists(p, 'update.sh')
      await p.shows('Downloads go to Downloads')
      p.check(await p.blocked('Download'), 'it copies although nothing is chosen')
      await p.picture('2 folder')
      const row = async (name, more = {}) => {
        const [x, y] = await p.evaluate(`(() => { const r = ${entry(name)}.getBoundingClientRect(); return [r.x + 40, r.y + r.height / 2] })()`)
        for (const type of ['mousePressed', 'mouseReleased']) await p.send('Input.dispatchMouseEvent', { type, x, y, button: more.button ?? 'left', buttons: more.button ? 2 : 1, clickCount: more.count ?? 1, modifiers: more.modifiers ?? 0 })
        await sleep(60)
        return [x, y]
      }
      await row('notes.txt')
      await row('update.sh', { modifiers: 2 })
      await p.shows('2 selected, 3.4 KB')
      await p.click('Download')
      await p.calledWith('Get', 's1', 1, [2, 5], false)
      // By the keyboard: into the clipboard, and from it.
      await key(p, 'c', { ctrl: true })
      await p.calledWith('Get', 's1', 1, [2, 5], true)
      await key(p, 'v', { ctrl: true })
      await p.toast('There are no files in the clipboard.')
      await p.calledWith('Put', 's1', 'clipboard', { list: 1, entry: -1, up: 0 })
      // A name that could deceive somebody can't be copied, and can be deleted.
      await row('invoice\\u202efdp.exe')
      p.check(await p.blocked('Download'), 'a dangerous name can be copied')
      await p.picture('3 name')
      await key(p, 'Delete')
      await p.shows('Delete invoice\\u202efdp.exe?')
      await p.shows('It is gone for good.')
      await p.picture('4 delete')
      await p.click('Cancel')
      await p.called('Delete', 0)
      await row('notes.txt', { button: 'right' })
      await p.shows('Rename')
      await p.picture('5 menu')
      await p.click('Rename')
      await p.type('[role=dialog] input', 'new.txt')
      await p.click('Rename')
      await p.calledWith('Rename', 's1', 1, 2, 'new.txt')
      await p.clickInTopBar('New folder')
      await p.type('[role=dialog] input', 'reports')
      await p.click('New folder')
      await sleep(200)
      same(p, (await p.calls('NewFolder')).at(-1).slice(2), ['reports'])
      await row('logs', { count: 2 })
      await row('logs', { count: 2 }).catch(() => {})
      await lists(p, 'access.log')
      p.check(!await p.evaluate(entry('update.sh')), 'the folder before is still there')
      await key(p, 'Backspace')
      await lists(p, 'update.sh')
      await p.clickInTopBar('Type a folder')
      await p.type('input[aria-label="Type a folder"]', '/var/www')
      await p.evaluate(`document.querySelector('input[aria-label="Type a folder"]').form.requestSubmit()`)
      await lists(p, 'index.html')
      await p.clickInTopBar('Type a folder')
      await p.type('input[aria-label="Type a folder"]', '/nowhere')
      await p.evaluate(`document.querySelector('input[aria-label="Type a folder"]').form.requestSubmit()`)
      await p.toast('This folder or file isn’t there.')
      await lists(p, 'index.html')
      await p.click('Upload…')
      same(p, (await p.calls('Put')).at(-1).slice(1, 2), ['files'])
      await p.click('Change')
      await p.shows('Downloads go to Work')
    },
  },
  'remote: a file arrives while a question is open': {
    scenario: { size: [1180, 720], remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 },
      folders: { '/root': [file('b-keep.txt', 1), file('c-old.txt', 2)] } } },
    async run(p) {
      await terminal(p)
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click('Files')
      await lists(p, 'c-old.txt')
      const row = async name => {
        const [x, y] = await p.evaluate(`(() => { const r = ${entry(name)}.getBoundingClientRect(); return [r.x + 40, r.y + r.height / 2] })()`)
        for (const type of ['mousePressed', 'mouseReleased']) await p.send('Input.dispatchMouseEvent', { type, x, y, button: 'left', buttons: 1, clickCount: 1 })
        await sleep(60)
      }
      let copies = []
      const arrives = async name => { // and stands first in the folder, so all others have another number
        copies = [...copies, copy(name, { to: true, names: [name], folder: '/root', state: 'done', total: 5 })]
        await p.evaluate(`(() => { const f = window.__scenario.remote.folders; f['/root'] = [${JSON.stringify(file(name, 5))}, ...f['/root']]; window.__events['remote.copies'](${JSON.stringify({ session: 's1', copies })}) })()`)
        await lists(p, name)
      }
      const press = label => p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === '${label}').click()`)

      await row('c-old.txt')
      await key(p, 'Delete')
      await p.shows('Delete c-old.txt?')
      await arrives('a-1.txt')
      await p.shows('Delete c-old.txt?')
      await p.hides('Delete b-keep.txt?')
      await press('Delete')
      await p.calledWith('Delete', 's1', 1, [1], false)
      await p.gone('Delete c-old.txt?')

      await row('c-old.txt')
      const list = await p.evaluate('window.__list')
      await key(p, 'F2')
      await p.shows('Rename c-old.txt')
      await p.type('[role=dialog] input', 'c-older.txt')
      await arrives('a-0.txt')
      await p.shows('Rename c-old.txt')
      await press('Rename')
      await p.calledWith('Rename', 's1', list, 2, 'c-older.txt')
    },
  },
  'remote: a folder with ten thousand entries': {
    scenario: { size: [1180, 720], remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_from: true, until: 1798300000 },
      folders: { '/root': Array.from({ length: 10_000 }, (_, i) => file(`${String(i).padStart(5, '0')}.log`, i)) } } },
    async run(p) {
      await terminal(p)
      await p.shows('Copy from the device')
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click('Files')
      await lists(p, '00000.log')
      p.check(await p.evaluate(`document.querySelectorAll('[role=option]').length`) < 100, 'all of them are drawn')
      await key(p, 'End')
      await lists(p, '09999.log')
      for (const button of ['Upload…', 'New folder', 'Delete']) p.check(!await p.evaluate(`[...document.querySelectorAll('button')].some(b => [b.innerText.trim(), b.title].includes('${button}'))`), `${button} without the right`)
      await key(p, 'Delete')
      await key(p, 'v', { ctrl: true })
      await sleep(200)
      await p.called('Delete', 0)
      await p.called('Put', 0)
    },
  },
  'remote: what is copied': {
    scenario: { size: [1180, 720], lang: 'sk', remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 }, folders } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Terminál: SRV-WEB01')
      await sleep(100)
      await p.type('[role=dialog] input', 'root')
      await p.click('Pripojiť')
      await p.shows('Kopírovať do zariadenia aj z neho')
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click('Súbory')
      await lists(p, 'update.sh')
      const looks = async () => (await p.calls('Folder')).length
      const before = await looks()
      const tell = (...copies) => p.evaluate(`window.__events['remote.copies'](${JSON.stringify({ session: 's1', copies })})`)
      await p.evaluate(`window.__events['remote.copies']({ session: 'another', copies: [${JSON.stringify(copy('x', { names: ['stranger.txt'] }))}] })`)
      const large = copy('c1', { names: ['backup-2026-12-26-full.tar.gz'], state: 'runs', bytes: 1.3e9, total: 4.4e9, files: 0, of: 1 })
      await tell(large, copy('c2', { to: true, names: ['report.pdf'], folder: '/root', state: 'waits' }))
      await p.shows('29 %')
      await p.hides('stranger')
      await p.picture('1 runs')
      await tell(large, copy('c2', { to: true, names: ['report.pdf', 'photo.jpg'], folder: '/root', state: 'asks', same: ['report.pdf'] }))
      await p.shows('Na serveri už je:')
      await p.picture('2 replace')
      await p.click('Nahradiť')
      await p.calledWith('CopyDo', 'c2', 'yes')
      await tell(copy('c1', { ...large, state: 'done', folder: 'C:\\Users\\anna\\Downloads' }), copy('c2', { to: true, names: ['report.pdf', 'photo.jpg'], folder: '/root', state: 'done', total: 5e6 }),
        copy('c3', { names: ['logs'], state: 'stopped', why: 'broken', again: true }), copy('c4', { names: ['old.iso'], state: 'asks', total: 4.5e9 }), copy('c7', { names: ['small.txt'], state: 'asks', total: 512, waits: 1.5 * 2 ** 30 }), copy('c5', { to: true, names: ['con.txt'], state: 'stopped', why: 'name', detail: 'con.txt', left: 0 }))
      await p.shows('Neskontrolované na vírusy')
      await p.shows('4.19 GB. Skopírovať?'.replace('.', ','))
      await p.shows('512 B. Vo vlastnom priečinku aplikácie ešte čaká 1,50 GB z predošlých kopírovaní. Skopírovať?')
      p.check(await looks() > before, 'what has arrived isn’t shown')
      await p.picture('3 done')
      await p.clickInTopBar('Svetlé farby')
      await p.picture('4 light')
      await p.click('Ukázať')
      await p.calledWith('CopyDo', 'c1', 'show')
      await p.click('Pokračovať')
      await p.calledWith('CopyDo', 'c3', 'again')
      await tell(copy('c3', { names: ['logs'], state: 'stopped', why: 'broken', again: true }))
      // After the end the list stays, and nothing can go on before there is a new session.
      await step(p, { do: 'end', why: 'lost' })
      await p.shows('Spojenie medzi vami a zariadením sa prerušilo.')
      await p.shows('Spojenie sa prerušilo. Po novom pripojení')
      p.check(!await p.has('Pokračovať'), 'it goes on without a session')
      await p.picture('5 ended')
      await p.click('Pripojiť znova')
      await sleep(100)
      p.check((await p.calls('Connect')).at(-1)[1].before === 's1', 'the new session doesn’t know the one before')
    },
  },
  'remote: files are checked': {
    scenario: { size: [1180, 760], lang: 'sk', remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 }, folders } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Terminál: SRV-WEB01')
      await sleep(100)
      await p.type('[role=dialog] input', 'root')
      await p.click('Pripojiť')
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click('Súbory')
      await lists(p, 'update.sh')
      const tell = (...copies) => p.evaluate(`window.__events['remote.copies'](${JSON.stringify({ session: 's1', copies })})`)
      const large = { to: true, names: ['image.iso'], folder: '/root', state: 'runs', bytes: 1.5e9, total: 1.5e9, of: 1, check: 'checks' }
      await tell(copy('c1', { ...large, checked: 0.6e9 }), copy('c2', { names: ['notes.txt'], check: 'waits', state: 'waits' }), copy('c3', { ...large, names: ['small.pdf'], bytes: 100, total: 100, checked: 100 }))
      await p.shows('Kontroluje sa, 40 %')
      await p.shows('Čaká sa na skener')
      await p.shows('Kontroluje sa…')
      await p.picture('1 checks')
      await tell(copy('c1', { ...large, bytes: 0.3e9, checked: 0.1e9 }))
      await p.shows('20 %')
      await p.hides('Kontroluje sa')
      const asks = copy('c4', { names: ['zaloha.7z', 'druha.zip'], of: 2, bytes: 100, total: 100, check: 'password', locked: 'zaloha.7z', tries: 3 })
      await tell(asks)
      await p.shows('Tento archív má heslo. Skener ho potrebuje, aby sa pozrel dovnútra.')
      await p.type('[role=alert] input[type=password]', 'wrong')
      await p.picture('2 password')
      await p.click('Skontrolovať')
      await p.calledWith('CopyPassword', 'c4', 'wrong')
      await tell({ ...asks, tries: 1 })
      await p.shows('To nie je správne heslo. Zostáva 1 pokus')
      p.check(!await p.evaluate(`document.querySelector('[role=alert] input[type=password]').value`), 'the wrong one still stands there')
      await p.picture('3 once more')
      await p.click('Nemám ho')
      await p.calledWith('CopyPassword', 'c4', '')
      const done = { state: 'done', folder: 'C:\\Users\\anna\\Downloads', bytes: 5e6, total: 5e6 }
      await tell(copy('c5', { ...done, names: ['setup.exe'], scan: 'clean', makers: [{ name: 'setup.exe', by: 'Example Software s.r.o.' }] }), copy('c6', { ...done, names: ['a.zip', 'b.zip'], of: 2, scan: 'unchecked', found: [{ name: 'a.zip', result: 'unchecked', word: 'password' }], others: 3 }),
        copy('c7', { names: ['faktura.pdf.exe'], state: 'stopped', why: 'threat', detail: 'faktura.pdf.exe', scan: 'threat', found: [{ name: 'faktura.pdf.exe', result: 'threat', word: 'Eicar-Test-Signature' }] }),
        copy('c8', { to: true, names: ['web'], more: 2, of: 40, state: 'stopped', why: 'unchecked', detail: 'web/x.bin', scan: 'unchecked', found: [{ name: 'web/x.bin', result: 'unchecked', word: 'no-scanner' }], makers: [{ name: 'tool.exe', by: '' }] }))
      await p.shows('Čistý')
      await p.shows('setup.exe má podpis: Example Software s.r.o.')
      await p.shows('Nedal sa skontrolovať: má heslo')
      await p.shows('a ďalšie, ktoré sa nedali skontrolovať: 3')
      await p.shows('Zablokovaný: Eicar-Test-Signature. Kópia bola odstránená.')
      await p.shows('Nedal sa skontrolovať: žiadny skener nie je dostupný')
      await p.shows('Preto z tohto kopírovania neprišlo nič.')
      await p.hides('Neskontrolované na vírusy')
      await p.picture('4 results')
    },
  },
  'remote: the folders of a PC': {
    scenario: { size: [1280, 760], remote: { devices: [pc()], own: ['C:', 'Users', 'jana'], noBin: false, approve: { device: 'PC-RECEPTION', username: 'anna', computer: 'PC-1', kind: 'screen', copy_to: true, copy_from: true, until: 1798300000 },
      folders: { '/': [file('C:', 0, { kind: 'folder', ok: false }), file('D:', 0, { kind: 'folder', ok: false })], '/C:': [file('Users', 0, { kind: 'folder' })], '/C:/Users': [file('jana', 0, { kind: 'folder' })], '/C:/Users/jana': [file('Desktop', 0, { kind: 'folder' }), file('report.pdf', 8_400_000), file('old.txt', 200)] } } },
    async run(p) {
      await p.clickInTopBar('Remote management')
      await p.clickInTopBar('Screen: PC-RECEPTION')
      await step(p, { do: 'approved' })
      await step(p, { do: 'state', state: { now: 'open', monitor: 0, monitors: [{ width: 1280, height: 800, primary: true }], prompt: false } })
      await p.click('Files')
      await lists(p, 'report.pdf')
      await p.picture('1 beside the screen')
      await key(p, 'Backspace')
      await key(p, 'Backspace')
      await lists(p, 'Users')
      await key(p, 'Backspace')
      await lists(p, 'D:')
      await p.shows('This computer')
      p.check(await p.evaluate(`[...document.querySelectorAll('button')].filter(b => ['New folder', 'Delete', 'Upload…'].includes(b.title || b.innerText.trim())).every(b => b.disabled)`), 'something can be put beside the drives')
      await p.picture('2 the drives')
      await p.clickInTopBar('Type a folder')
      await p.type('input[aria-label="Type a folder"]', 'C:\\Users\\jana')
      await p.evaluate(`document.querySelector('input[aria-label="Type a folder"]').form.requestSubmit()`)
      await lists(p, 'old.txt')
      await p.evaluate(`${entry('old.txt')}.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))`)
      await p.clickInTopBar('Delete')
      await p.shows('Move old.txt to the recycle bin?')
      await p.picture('3 recycle bin')
      await p.click('Move')
      await until(p, `!document.querySelector('[role=dialog]')`, 'the question stays')
      await p.evaluate(`window.__scenario.remote.noBin = true`)
      await p.evaluate(`${entry('report.pdf')}.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, button: 0 }))`)
      await p.clickInTopBar('Delete')
      await p.click('Move')
      await p.shows('There is no recycle bin here.')
      const asked = (await p.calls('Delete')).length
      await p.picture('4 no bin')
      await sleep(200)
      p.check((await p.calls('Delete')).length === asked, 'it deletes without a second yes')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === 'Delete').click()`)
      await until(p, `!document.querySelector('[role=dialog]')`, 'the question stays')
      p.check((await p.calls('Delete')).at(-1).at(-1) === true, 'not for good')
    },
  },
  'remote: a scanner': {
    scenario: { size: [1180, 760], lang: 'sk', remote: { access: { manage: true, two: true, confirm: 2, checked: true, scanners: 1, groups: [{ id: 'g1', name: 'Servers' }, { id: 'g2', name: 'PCs', unscanned: true }] },
      devices: [web, device('scan1', 'SCAN-1', { terminal: false, scanner: true, group: '' }), device('scan2', 'SCAN-2', { terminal: false, scanner: true, group: '' })],
      scanners: [{ id: 'scan1', name: 'SCAN-1', connected: true, copies: 1, why: '', signatures: 1798200000, engine: '1.4.6', newer: '' }, { id: 'scan2', name: 'SCAN-2', connected: true, copies: 0, why: 'silent', signatures: 0, engine: '', newer: '' }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('Skener: Funguje')
      await p.shows('Skener: Ešte sa neohlásil') // a new one, and not that it has been silent for a day
      await p.picture('1 its row')
      await p.click('Pridať zariadenie')
      await p.click('Skener')
      await p.shows('Lepší je samostatný stroj')
      await p.shows('HHHH scanner')
      p.check(!(await p.text()).includes('ESET'), 'ESET is offered, although the program doesn’t have it yet')
      await p.picture('2 the line')
      await p.evaluate(`window.__scenario.remote.scanners[0].why = 'old-signatures'; window.__scenario.remote.waiting = [{ code: 'ABCD-EFGH-JKLM-NPQR', computer: 'scan02', system: 'Debian GNU/Linux 13', address: '192.0.2.44', asked: 1798200000, scanner: true, apart: 'one' }]`)
      await sleep(5500) // the list is asked every 5 seconds
      await p.shows('Kódy sú rovnaké')
      await p.click('Kódy sú rovnaké')
      await until(p, `!!document.querySelector('[role=dialog] input')`, 'it doesn’t ask for a name')
      p.check(!await p.evaluate(`!!document.querySelector('[role=dialog] select')`), 'it asks for a group')
      await p.picture('3 its name')
      await p.evaluate(`window.__scenario.remote.facts = [{ what: 'device', more: true, name: 'scan02', group: 'Servers' }, { what: 'scanner', more: true, name: 'scan02' }, { what: 'checked', more: true }]`)
      await p.evaluate(`document.querySelector('[role=dialog] form').requestSubmit()`)
      await p.shows('scan02 kontroluje kopírované súbory pre všetkých')
      await p.picture('4 what it means')
    },
  },
  'remote: a scanner with ESET': {
    scenario: { size: [960, 660], remote: { line: { eset: 'curl -fsS https://vpn.example.com/api/v1/remote/agent/install | sudo sh -s -- https://vpn.example.com MMMM-NNNN scanner-eset' }, access: { manage: true, two: true, confirm: 2, checked: true, scanners: 2, groups: [{ id: 'g1', name: 'Servers' }],
      news: { ...noNews, alerts: [alert('s1', 'scan.threat', { who: ['peter'], device: 'SRV-DB01', of: 'ESET' }), alert('s2', 'scan.trouble', { device: 'SCAN-2', of: 'eset' }), alert('s3', 'scan.trouble', { device: 'SCAN-1', of: 'no-eset' })] } },
      devices: [web, device('scan1', 'SCAN-1', { terminal: false, scanner: true, group: '' }), device('scan2', 'SCAN-2', { terminal: false, scanner: true, group: '' })],
      scanners: [{ id: 'scan1', name: 'SCAN-1', connected: true, copies: 1, why: '', signatures: 1798200000, engine: '1.4.6', newer: '', eset: '13.2.58.0' }, { id: 'scan2', name: 'SCAN-2', connected: true, copies: 0, why: 'eset', signatures: 1798200000, engine: '1.4.6', newer: '', eset: '13.2.58.0' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Scanner: Works with ClamAV and ESET')
      await p.shows('Scanner: ESET doesn’t answer on the scanner')
      await p.shows('systemctl status efs proidentity-eset')
      await p.picture('1 both rows')
      await p.click('Add a device')
      await p.click('Scanner')
      await p.shows('HHHH scanner') // ClamAV is chosen first
      p.check(!(await p.text()).includes('Prepare your ESET first'), 'ESET is chosen without a click')
      await p.click('ClamAV and ESET (your own licence)')
      await p.shows('Prepare your ESET first')
      await p.shows('MMMM-NNNN scanner-eset')
      await p.shows('Once a day a harmless test virus appears in your ESET console')
      await p.picture('2 with ESET')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] p')].at(-1).scrollIntoView()`)
      const high = await p.evaluate(`(b => [b.top, innerHeight - b.bottom])(document.querySelector('[role=dialog] > div').getBoundingClientRect())`)
      p.check(high.every(x => x >= 0), `the dialog is higher than the window: ${high}`)
      await p.picture('3 its end')
      await p.click('ClamAV (free)')
      await p.shows('HHHH scanner')
      await p.click('Linux or Mac')
      p.check(!(await p.text()).includes('ClamAV (free)'), 'the choice stands at a device, too')
      await p.click('Close')
      await p.clickInTopBar('Waiting for you')
      await p.shows('it was blocked: found by ESET')
      await p.shows('The scanner SCAN-2 doesn’t check files as it should: ESET doesn’t answer on the scanner')
      await p.shows('The scanner SCAN-1 doesn’t check files as it should: ESET is gone there, and only ClamAV checks')
    },
  },
  'remote: files that couldn’t be checked, for a group': {
    scenario: { size: [1180, 760], remote: { access: { manage: true, two: true, confirm: 2, checked: true, scanners: 1, people: [somebody('anna', { me: true, manages: true })], groups: [{ id: 'g1', name: 'Servers' }, { id: 'g2', name: 'PCs', unscanned: true }],
      news: { ...noNews, alerts: [alert('s1', 'scan.threat', { who: ['peter'], device: 'SRV-DB01', of: 'Eicar-Test-Signature' }), alert('s2', 'scan.threat', { device: 'SRV-DB01', of: 'Win.Test.EICAR_HDB-1' }),
        alert('s3', 'scan.trouble', { device: 'SCAN-1', of: 'old-signatures' }), alert('s4', 'scan.trouble', { device: 'SCAN-1', of: 'silent' }), alert('s5', 'scan.trouble', { device: 'SCAN-1', of: 'newer', version: '1.5.0' })] } }, devices: [web] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Check of copied files')
      await p.evaluate(`[...document.querySelectorAll('h3,h2')].find(h => h.innerText.includes('Check of copied files')).scrollIntoView({ block: 'center' })`)
      await p.picture('1 the page')
      await p.evaluate(`document.querySelector('button[aria-label="Change: Servers"]').click()`)
      await p.shows('Only checked files')
      await p.picture('2 the switch')
      await p.pick('Also files that couldn’t be checked, with a note')
      await p.evaluate(`document.querySelector('[role=dialog] form').requestSubmit()`)
      await until(p, `!document.querySelector('[role=dialog] input[name=files]')`, 'nothing is asked')
      p.check((await p.calls('SetGroup')).at(-1).at(-1) === true, 'the switch isn’t sent')
      await p.evaluate(`document.querySelector('[role=dialog] button[aria-label]')?.click()`)
      await p.clickInTopBar('Waiting for you')
      await p.shows('A threat was found in a file that peter was copying, and it was blocked: Eicar-Test-Signature')
      await p.shows('The scanner SCAN-1 doesn’t check files as it should: the scanner isn’t up to date')
      await p.shows('The scanner SCAN-1 has said nothing for a day.')
      await p.shows('has an old ClamAV')
      await p.picture('3 alerts')
    },
  },
  'remote: drop files on a server': {
    scenario: { size: [1180, 720], remote: { devices: [web], approve: { device: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'terminal', copy_to: true, copy_from: true, until: 1798300000 }, folders } },
    async run(p) {
      await terminal(p)
      await step(p, { do: 'approved' })
      await step(p, { do: 'ready' })
      await p.click('Files')
      await lists(p, 'update.sh')
      const place = text => p.evaluate(`(() => { const r = (${text ? entry(text) : `document.querySelector('.remote-terminal')`}).getBoundingClientRect(); return [r.x + 60, r.y + r.height / 2] })()`)
      const drop = async (x, y, picture) => {
        for (const type of ['dragEnter', 'dragOver']) await p.send('Input.dispatchDragEvent', { type, x, y, data: dragged })
        await sleep(80)
        if (picture) await p.picture(picture)
        await p.send('Input.dispatchDragEvent', { type: 'drop', x, y, data: dragged })
        await sleep(150)
      }
      await drop(...await place('update.sh'), 'over')
      await p.calledWith('Put', 's1', 'dropped', { list: 1, entry: -1, up: 0 })
      await drop(...await place('logs'))
      await p.calledWith('Put', 's1', 'dropped', { list: 1, entry: 1, up: 0 })
      await drop(...await place(''))
      await p.called('Put', 2) // the terminal takes no files
      await sleep(400)
      p.check(await p.evaluate(`location.protocol === 'http:' && !!document.querySelector('.remote-terminal')`), 'the browser has opened the file instead of the app')
    },
  },
  'remote: files with a PC': {
    scenario: { remote: { devices: [pc()], approve: { device: 'PC-RECEPTION', username: 'anna', computer: 'PC-1', kind: 'screen', copy_to: true, copy_from: true, until: 1798300000 }, clipboardFiles: '' } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Screen: PC-RECEPTION')
      await p.shows('Copy to the device and from it')
      await step(p, { do: 'approved' })
      await step(p, state('open'))
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await acts(p)
      // Files in our clipboard: the PC pastes them itself, so no key goes there.
      await key(p, 'v', { ctrl: true })
      await p.calledWith('Put', 's1', 'clipboard', { list: 0, entry: -1 })
      p.check(!(await acts(p)).some(a => a.do === 'paste' || a.key === 'v'), 'Ctrl+V goes there before the files')
      await p.evaluate(`window.__scenario.remote.clipboardFiles = 'there'`)
      await key(p, 'v', { ctrl: true })
      await sleep(100)
      p.check((await acts(p)).some(a => a.key === 'v' && a.down), 'what lies there already isn’t pasted')
      await p.evaluate(`window.__scenario.remote.clipboardFiles = 'none'; window.__clipboard = 'a text'`)
      await key(p, 'v', { ctrl: true })
      await sleep(100)
      same(p, (await acts(p)).filter(a => a.do === 'paste'), [{ do: 'paste', text: 'a text' }])
      // Ctrl+C there: a text comes by itself, and without one there may be files.
      await key(p, 'c', { ctrl: true })
      await step(p, { do: 'copied', text: 'a text' })
      await sleep(100)
      await p.called('Take', 0)
      await sleep(100)
      await key(p, 'c', { ctrl: true })
      await step(p, { do: 'copied', text: '' })
      await p.called('Take', 1)
      await p.evaluate(`window.__scenario.remote.nothingThere = true`)
      await p.clickInTopBar('Take what was copied there')
      await step(p, { do: 'copied', text: '' })
      await p.toast('No text and no files were copied there.')

      const r = await p.evaluate(`(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height } })()`)
      const drag = (type, x, y) => p.send('Input.dispatchDragEvent', { type, x: r.x + (x + 0.5) * r.w / 400, y: r.y + (y + 0.5) * r.h / 300, data: dragged })
      await drag('dragEnter', 200, 150)
      await drag('dragOver', 200, 150)
      await p.shows('Copy there')
      await p.picture('1 over')
      await drag('drop', 200, 150)
      await sleep(100)
      const put = (await p.calls('Put')).at(-1)
      same(p, [put[1], put[2].drop, put[2].monitor, put[2].x, put[2].y], ['dropped', true, 0, 200, 150])

      const tell = (...copies) => p.evaluate(`window.__events['remote.copies'](${JSON.stringify({ session: 's1', copies })})`)
      await tell(copy('c1', { names: ['scan.pdf'], state: 'done', total: 8e5 }), copy('c2', { to: true, names: ['offer.docx', 'prices.xlsx'], state: 'runs', bytes: 2e6, total: 7e6, files: 1, of: 2 }))
      await p.shows('Ready. Paste with Ctrl+V')
      await p.shows('2 of 2')
      await p.picture('2 copies')
      await tell(copy('c2', { to: true, names: ['offer.docx', 'prices.xlsx'], state: 'done', total: 7e6, how: 'ready' }))
      await p.shows('Ready there. Paste with Ctrl+V')
      // Those lie in the clipboard there now, in the place of our text. Ctrl+V means ours again.
      await acts(p)
      await key(p, 'v', { ctrl: true })
      await sleep(100)
      same(p, (await acts(p)).filter(a => a.do === 'paste'), [{ do: 'paste', text: 'a text' }])
      // Something else was copied here meanwhile, so what has come waits for a button.
      await tell(copy('c3', { names: ['setup.msi'], state: 'done', total: 5, how: 'held' }))
      await p.shows('Ready, but you have copied something else since.')
      await p.picture('3 held')
      await p.click('Into the clipboard')
      await p.calledWith('CopyDo', 'c3', 'clipboard')
      await p.click('Close').catch(() => p.evaluate(`document.querySelector('section[aria-label="Copied files"] button[aria-label="Close"]').click()`))
      await p.gone('Ready, but')
      await p.evaluate(`window.__scenario.remote.putFails = 'file-no-to: '`)
      await key(p, 'v', { ctrl: true })
      await p.toast('You may not copy files to this device.')
    },
  },
  'remote: the right to copy files': {
    scenario: { remote: { access: { people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true, { copy_from: true })] }), somebody('peter')] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Who may what')
      await p.shows('Servers: Terminal, Files (from the device), Live view')
      await p.clickInTopBar('Change: peter')
      const files = `document.querySelector('select[aria-label="Servers: Files"]')`
      p.check(await p.evaluate(`${files}.disabled`), 'files without a terminal or a screen')
      await p.evaluate(`document.querySelector('[role=dialog] input[aria-label="Servers: Terminal"]').click()`)
      await sleep(80)
      p.check(await p.evaluate(`${files}.value`) === '0', 'it is on by itself')
      await p.evaluate(`(() => { ${files}.value = '3'; ${files}.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await p.picture('form')
      await signs(p)
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', true, false, { copy_to: true, copy_from: true })] })
    },
  },
  'remote: many small files hide nothing': {
    scenario: { remote: { recordings: { recordings: recordings() }, shown: shown(), opened: { ...opened(), complete: true, problem: '', marks: icons(0, 700), more: 1302 },
      further: { 0: { marks: icons(650, 1400), next: 7 }, 7: { marks: [...icons(1400, 2000), mark(3_900, { file: fact('from', '/srv/crm/customers.sql', { size: 9e8, over: true, sum: 'cd'.repeat(32) }) }), mark(69_000, { note: 'end exit' })], next: 0 } } } },
    async run(p) {
      const text = `(document.querySelector('.w-56')?.innerText ?? '')`
      const plays = async () => {
        await p.click('Recordings')
        await p.shows('SRV-WEB01')
        await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith('Play: SRV-WEB01')).click()`)
        await p.type('[role=dialog] input', 'Ticket 4711')
        await p.click('Load and play')
        await until(p, `(${text}).includes('0.svg')`, 'no file stands there')
      }
      const toEnd = async () => {
        await p.evaluate(`document.querySelector('.w-56').scrollTop = 1e9`)
        await sleep(200)
        await p.evaluate(`document.querySelector('.w-56').scrollTop = 1e9`)
        await until(p, `(${text}).includes('customers.sql')`, 'the one that nobody should notice doesn’t stand there')
      }
      await p.clickInTopBar(title)
      await p.evaluate(`window.__more = new Promise(r => { window.__moreCame = r }); 0`)
      await plays()
      await p.shows('1302 more are being loaded…')
      await p.picture('1 loading')
      await p.evaluate(`window.__moreFails = 'server: gone'; window.__moreCame()`)
      await p.shows('1302 more couldn’t be loaded.')
      await p.evaluate(`window.__moreFails = ''; window.__more = null`)
      await p.click('Retry')
      await until(p, `!(${text}).includes(' more ')`, 'it still says that something is missing')
      await toEnd()
      p.check(await p.evaluate(`document.querySelectorAll('.w-56 button').length`) < 200, 'all of them are drawn')
      await p.picture('2 end')

      // An incomplete one shows them while it plays.
      await p.evaluate(`Object.assign(window.__scenario.remote, { opened: { ...window.__scenario.remote.opened, id: 'p2', complete: false, problem: 'x', marks: [], more: 0 }, shown: [${JSON.stringify(icons(0, 2100, 100).map(m => ({ at: m.at, mark: m })))}, [{ at: 200, mark: ${JSON.stringify(mark(200, { file: fact('from', '/srv/crm/customers.sql', { size: 9e8, over: true, sum: 'cd'.repeat(32) }) }))} }]] })`)
      await p.clickInTopBar('Close SRV-WEB01')
      await plays()
      await toEnd()
    },
  },
  'remote: a long recording': {
    scenario: { remote: { recordings: { recordings: recordings() }, shown: shown(), opened: { ...opened(), complete: true, problem: '', marks: [...opened().marks,
      mark(3_000, { file: fact('from', '/var/backups/customers.sql.gz', { size: 4.2e6 }) }), mark(3_900, { file: fact('from', '/var/backups/customers.sql.gz', { size: 4.2e6, over: true, sum: 'ab'.repeat(32) }) }),
      mark(5_000, { file: fact('delete', '/tmp/old', { over: true }) }), mark(6_000, { file: fact('to', '/root/setup.sh', { size: 900, over: true, why: 'full' }) }),
      mark(7_000, { file: fact('from', '/srv/salaries.xlsx', { size: 52e6, came: 50e6, over: true, why: 'cancelled' }) })] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Recordings')
      await p.shows('SRV-WEB01')
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith('Play: SRV-WEB01')).click()`)
      await p.type('[role=dialog] input', 'Ticket 4711')
      await p.click('Load and play')
      await p.shows('SHA-256 abababababababab…')
      await p.shows('setup.sh to the device (900 B): not done')
      await p.shows('salaries.xlsx from the device (49.6 MB): broken off after 47.7 MB')
      p.check((await p.text()).split('customers.sql.gz').length === 2, 'a file stands there twice')
      await p.picture('1 files')
      await p.clickInTopBar('Pause')
      // The next part takes long. Meanwhile somebody jumps elsewhere, and nobody waits for the first one.
      const jump = to => p.evaluate(`(() => { const r = document.querySelector('input[type=range]'); Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(r, ${to}); r.dispatchEvent(new Event('input', { bubbles: true })) })()`)
      await p.evaluate(`window.__loads = new Promise(r => { window.__loaded = r }); 0`) // 0: otherwise this waits for it, too
      await jump(65_000)
      await p.shows('Loading…')
      await p.picture('2 loading')
      await p.evaluate('window.__loads = null')
      await jump(3_000)
      await until(p, `(${screen}).includes('step 3 ') && !(${screen}).includes('step 4 ')`, 'the last jump counts')
      await p.gone('Loading…')
      await p.evaluate('window.__loaded()')
      await sleep(300)
      p.check(!(await p.evaluate(screen)).includes('step 4 '), 'an answer from before the jump')
      // A part that was changed on the server isn't shown. Elsewhere it goes on.
      await p.evaluate(`window.__broken = 'part-changed: '`)
      await jump(69_000)
      await p.shows('This part of the recording is missing or was changed')
      await p.shows('A part is missing')
      p.check(!(await p.text()).includes('Complete'), 'it still says that it is complete')
      await p.picture('3 changed')
      await p.evaluate(`window.__broken = ''`)
      await jump(2_000)
      await until(p, `(${screen}).includes('step 2 ')`, 'it doesn’t go on at another place')
      await p.gone('This part of the recording is missing')
    },
  },
  'remote: a switch behind a server is added': {
    scenario: { remote: { devices: [web, pc(), device('old', 'SRV-OLD', { connected: false })], touch: 400, looks: 600, seen: [{ web: true, ssh: true, plain: false, old: true, at: '' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Add a device')
      await p.evaluate(`[...document.querySelectorAll('[role=radio]')].find(b => b.innerText.trim() === 'Switch, printer…').click()`)
      await p.shows('where nothing can be installed')
      p.check(await p.blocked('Go on'), 'nothing is typed yet')
      await p.type('[role=dialog] input[placeholder="SWITCH-3"]', 'SWITCH-3')
      const address = '[role=dialog] input[placeholder="192.168.1.2"]'
      await p.type(address, 'https://192.0.2.7:8443/login.html')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] input[type=checkbox]')][1].click()`)
      await p.picture('1 form')
      await p.click('Go on') // first the person sees what the app has made of it
      await sleep(200)
      await p.called('SetTarget', 0)
      p.check(await p.evaluate(`document.querySelector('${address}').value`) === '192.0.2.7', 'the address isn’t tidied')
      await p.picture('2 tidied')
      await p.evaluate(`window.__scenario.remote.facts = [{ what: 'device', more: true, name: 'SWITCH-3', group: 'Servers', address: '192.0.2.7', through: 'SRV-WEB01', opens: ['web 8443', 'terminal 22'] }]`)
      await p.click('Go on')
      await p.shows('New device: SWITCH-3, group Servers. 192.0.2.7, reached through SRV-WEB01: Web page 8443, Terminal 22')
      await p.shows('After that SRV-WEB01 looks there. You start that in the list of devices.')
      await p.picture('3 what it is')
      await p.click('Confirm')
      await p.click('Look there now') // jana has agreed meanwhile
      await p.shows('SRV-WEB01 is looking for SWITCH-3')
      await p.picture('4 looking')
      await p.calledWith('SetTarget', 7, { id: '', through: 'web01', name: 'SWITCH-3', group: 'g1', new_group: '', address: '192.0.2.7', web: [8443], ssh: 22, rdp: 0, vnc: 0 })
      await p.shows('SWITCH-3 knows only old encryption')
      await p.picture('5 old encryption')
      await p.called('KeepTarget', 0)
      await p.click('Use it anyway')
      await p.calledWith('KeepTarget', 't1', true)
      await p.toast('SWITCH-3 is ready.')
      await p.shows('192.0.2.7 · through SRV-WEB01')
      await p.has('Web page')
      await p.picture('6 in the list')
      // Whoever removes the server is told what goes with it.
      await p.clickInTopBar('Change: SRV-WEB01')
      await p.click('Remove')
      await p.shows('These are reached through it and go with it: SWITCH-3')
      await p.picture('7 remove')
    },
  },
  'remote: a printer that can’t be reached': {
    scenario: { lang: 'sk', remote: { devices: [web], touch: 50, seen: ['look-no-name: ', 'unmarked: SWITCH-3', 'look-no-answer: ', { web: true, ssh: false, plain: true, old: false, at: '192.0.2.8', like: 'SWITCH-3' }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Pripájať sa cez toto zariadenie k ďalším: SRV-WEB01')
      await p.type('[role=dialog] input[placeholder="SWITCH-3"]', 'TLAČIAREŇ')
      await p.type('[role=dialog] input[placeholder="192.168.1.2"]', 'printer')
      await podpise(p)
      await p.gone('Je to tak správne?')
      await p.click('Pozrieť sa tam teraz')
      await p.shows('SRV-WEB01 tento názov nepozná.')
      await p.shows('V zozname už je, ale zatiaľ sa nedá otvoriť.')
      await p.picture('1 no name')
      await p.click('Pozrieť znova')
      await p.shows('TLAČIAREŇ je to isté zariadenie ako SWITCH-3, ktoré je kritické')
      await p.click('Zrušiť')
      await p.clickInTopBar('Zmeniť: TLAČIAREŇ')
      await p.type('[role=dialog] input[placeholder="192.168.1.2"]', 'printer.example')
      await podpise(p)
      await p.calledWith('SetTarget', 8, { id: 't1', through: 'web01', name: 'TLAČIAREŇ', group: 'g1', new_group: '', address: 'printer.example', web: [443, 80], ssh: 0, rdp: 0, vnc: 0 })
      await p.gone('Je to tak správne?')
      await p.click('Pozrieť sa tam teraz')
      await p.shows('Nič tam neodpovedá.')
      await p.click('Zrušiť')
      await p.shows('Ešte sa tam nenašlo')
      await p.picture('2 unfinished')
      await p.click('Pozrieť sa tam teraz')
      await p.shows('Stránka TLAČIAREŇ nie je šifrovaná')
      await p.shows('Rovnaký certifikát ukazuje aj SWITCH-3.')
      await p.picture('3 not encrypted')
      await p.click('Použiť')
      await p.calledWith('KeepTarget', 't1', false)
      await p.toast('TLAČIAREŇ je pripravené. printer.example (192.0.2.8)')
      await p.shows('printer.example (192.0.2.8) · cez SRV-WEB01')
    },
  },
  'remote: whose address stands behind a name': {
    scenario: { remote: { devices: [web], touch: 50, seen: [{ web: true, ssh: false, plain: false, old: false, at: '192.0.2.66' }, { web: true, ssh: false, plain: false, old: false, at: '192.0.2.8' }, { web: true, ssh: false, plain: false, old: false, at: '' }] } },
    async run(p) {
      const add = async address => {
        await p.clickInTopBar('Reach other devices through this one: SRV-WEB01')
        await sleep(100)
        await p.type('[role=dialog] input[maxlength="80"]', 'PRINTER')
        await p.type('[role=dialog] input[maxlength="300"]', address)
        await signs(p)
        await p.gone('Is this right?')
        await p.click('Look there now')
      }
      await p.clickInTopBar(title)
      await add('printer.example')
      await p.shows('Is this the right address?')
      await p.shows('printer.example (192.0.2.66)')
      await p.picture('question')
      await p.click('Don’t use it')
      await p.gone('Is this the right address?')
      await p.called('KeepTarget', 0)
      await add('printer.example')
      await p.shows('printer.example (192.0.2.8)')
      await p.click('Use it')
      await p.called('KeepTarget', 1)
      await p.toast('PRINTER is ready. printer.example (192.0.2.8)')
      await p.clickInTopBar('Light colours')
      await p.picture('said on a light page')
      await add('192.0.2.8') // that was typed, so there is nothing to ask
      await p.called('KeepTarget', 2)
      await p.gone('Is this the right address?')
    },
  },
  'remote: the web page of a switch': {
    scenario: { remote: { devices: [web, target()], access: { phone: true }, approve: { device: 'SWITCH-3', through: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'web', until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Web page')
      await p.shows('Touch your security key')
      const [[id, light, words, phone]] = await p.calls('Page')
      p.check(id === 't1' && !light && !phone && words.through === 'through SRV-WEB01' && words.watched === '{names} is watching' && words.saved.startsWith('{file}') && Object.values(words).every(w => w), JSON.stringify([id, light, words]))
      await p.shows('SRV-WEB01')
      await p.picture('1 touch')
      await p.evaluate(`window.__step({ do: 'approved' }); window.__step({ do: 'ready' }); window.__step({ do: 'watched', watchers: ['jana'] })`)
      await p.shows('The page of SWITCH-3 is open in a window of its own.')
      await p.shows('jana is watching')
      await p.picture('2 open')
      await p.click('Show the window')
      await p.calledWith('Front', 's1')
      await p.clickInTopBar('Close SWITCH-3')
      await p.shows('End the connection to SWITCH-3?')
      await p.click('Cancel')
      await p.evaluate(`window.__step({ do: 'end', why: 'identity' })`)
      await p.shows('SWITCH-3 identifies itself differently than when it was added.')
      p.check(!await p.has('Connect again'), 'one can go on')
      await p.picture('3 another certificate')
      await p.click('Look again')
      await p.shows('Change SWITCH-3')
      await p.shows('SRV-WEB01 looks there once more.')
      await p.picture('4 look again')
    },
  },
  'remote: the terminal of a switch': {
    scenario: { remote: { devices: [web, target()], access: { phone: true } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Terminal: SWITCH-3')
      await p.shows('A password typed here passes through SRV-WEB01, which can see it.')
      await p.hides('Key file')
      await p.shows('Phone') // it opens every kind of connection
      await p.picture('1 login')
      await p.type('[role=dialog] input', 'admin')
      await p.click('Connect')
      await p.shows('SWITCH-3 has proven who it is. The password passes through SRV-WEB01')
      await p.picture('2 password')
      await p.evaluate(`window.__step({ do: 'end', why: 'exit' })`) // a switch says nothing more about it
      await p.shows('SWITCH-3 has ended the connection.')
      await p.click('Connect again')
      await p.shows('SWITCH-3 has proven who it is.')
      await p.evaluate(`window.__step({ do: 'end', why: 'identity' })`)
      await p.has('Look again')
    },
  },
  'remote: web pages among connections, recordings and rights': {
    scenario: { remote: {
      access: { people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true, { screen: true, web: true })] }), somebody('peter')] },
      running: [{ id: 's9', kind: 'web', name: 'SWITCH-3', through: 'SRV-WEB01', watch: true, username: 'peter.novak', computer: 'PC-PETER', since: 1798200000, watchers: [], gap: false, mine: false }],
      recordings: { recordings: [{ ...recordings()[2], kind: 'web', name: 'SWITCH-3', through: 'SRV-WEB01' }] },
      opened: { ...opened(), kind: 'web', device: 'SWITCH-3', through: 'SRV-WEB01', complete: true, problem: '', why: 'The nightly backup has failed', marks: [mark(20, { note: 'agreed jana' }), mark(100, { note: 'opened https://192.0.2.7/login?…' }), mark(300, { note: 'saving 0 záloha 1.zip' }), mark(500, { note: 'saved 943718400 záloha 1.zip' }), mark(600, { note: 'unsaved 5000 záloha 2.zip' }), mark(800, { note: 'hung-up' }), mark(900, { note: 'end closed' })], more: 0 },
      shown: [samples.pictures.map((picture, i) => ({ at: i * 100, picture }))],
    } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Running')
      await p.shows('SWITCH-3 · through SRV-WEB01')
      await p.shows('Web page ·')
      await p.picture('1 running')
      await p.clickInTopBar('Recordings')
      await p.shows('recorded in the admin’s app')
      await p.picture('2 recordings')
      await p.click('Play')
      await p.type('[role=dialog] input', 'to look at it')
      await p.click('Load and play')
      await p.shows('Opened https://192.0.2.7/login?…')
      await p.shows('jana has agreed to this connection')
      await p.shows('Why: The nightly backup has failed')
      await p.shows('záloha 1.zip from the device: begins')
      await p.shows('záloha 1.zip from the device (900.0 MB)')
      await p.shows('záloha 2.zip from the device: broken off after 4.9 KB')
      await p.shows('The device has hung up')
      await p.shows('recorded in the admin’s app')
      await p.picture('3 player')
      await p.clickInTopBar('Who may what')
      await p.shows('Servers: Terminal, Screen (Control), Web page, Live view')
      await p.clickInTopBar('Change: peter')
      await p.evaluate(`document.querySelector('[role=dialog] input[aria-label="Servers: Web page"]').click()`)
      await p.picture('4 rights')
      await signs(p)
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', false, false, { web: true })] })
    },
  },
  'remote: a remote desktop': {
    scenario: { size: [1180, 720], remote: { devices: [server(), old(), web], approve: { device: 'SRV-WIN', username: 'anna', computer: 'PC-1', kind: 'desktop', until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('192.0.2.20 · through SRV-WEB01')
      await p.picture('1 devices')
      await p.clickInTopBar('Remote desktop: SRV-WIN')
      await p.calledWith('Desktop', 'win01', false, '', '', false)
      await p.shows('Touch your security key')
      await p.picture('2 touch')
      await step(p, { do: 'approved' })
      await step(p, { do: 'login' })
      await p.shows('SRV-WIN gets the password.')
      p.check(await p.blocked('Log in'), 'nothing is typed yet')
      await p.picture('3 login')
      await p.type('[data-page] form input:not([type=password])', 'COMPANY\\anna')
      await p.type('[data-page] form input[type=password]', 'secret')
      await p.click('Log in')
      await p.shows('Logging in…')
      const [[, name, password, room]] = await p.calls('LogIn')
      p.check(name === 'COMPANY\\anna' && password === 'secret' && room.width === 1180 && room.height > 400 && room.height < 720 && room.scale === 100, JSON.stringify([name, password, room]))
      p.check(!(await p.evaluate('document.documentElement.outerHTML')).includes('secret'), 'the password stays in the page')
      await step(p, state('open', { monitors: monitors.slice(0, 1) }))
      await step(p, { do: 'ready' })
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await drawnRight(p)
      await p.picture('4 open')
      p.check(!await p.has('Real size (100 %)'), 'the desktop has the size of its place anyway')
      await acts(p)

      const press = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers }).then(() => p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers }))
      const keys = async () => (await acts(p)).filter(a => a.do !== 'size').map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.code : a.do + ':' + (a.text ?? a.key ?? a.code ?? ''))
      // The place on the keyboard counts, whatever it writes here. Before the first one the lock keys are told.
      for (const [key, code] of [['ľ', 'Digit2'], ['Dead', 'Equal'], ['z', 'KeyY'], ['Enter', 'NumpadEnter'], ['ArrowLeft', 'ArrowLeft'], ['F11', 'F11']]) await press(key, code)
      same(p, await keys(), ['locks:0', '+3', '-3', '+13', '-13', '+21', '-21', '+284', '-284', '+331', '-331', '+87', '-87'])
      const down = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers }), up = (key, code, modifiers = 0) => p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers })
      await p.evaluate(`window.__clipboard = 'from here'`)
      await down('Control', 'ControlLeft', 2)
      await press('v', 'KeyV', 2)
      same(p, await keys(), ['+29', 'paste:from here', '+47', '-47']) // Windows has the text before the key
      await press('c', 'KeyC', 2)
      await up('Control', 'ControlLeft')
      same(p, await keys(), ['copy:c', '+46', '-46', '-29'])
      await step(p, { do: 'copied', text: 'from there' })
      await until(p, `window.__clipboard === 'from there'`, 'the text doesn’t arrive')
      await p.clickInTopBar('Take what was copied there')
      same(p, await keys(), ['copy:'])
      await step(p, { do: 'copied', text: '', why: 'too-long' })
      await p.toast('The text there is too long')
      for (const [label, ...want] of [['Ctrl + Alt + Del', 'attention:'], ['Alt + Tab', '+56', '+15', '-15', '-56'], ['Windows + E', '+347', '+18', '-18', '-347']]) {
        await p.clickInTopBar('More keys')
        await p.click(label)
        same(p, await keys(), want)
      }
      await p.clickInTopBar('Full screen')
      await sleep(600)
      await acts(p)
      for (const [Do, key, place] of [['down', 91, 347], ['down', 89, 21], ['up', 89, 21], ['up', 91, 347]]) await p.evaluate(`window.__events['remote.combo']({ session: 's1', do: '${Do}', key: ${key}, place: ${place} })`)
      same(p, await keys(), ['+347', '+21', '-21', '-347']) // here, too, the place on the keyboard
      await p.evaluate(`window.__events['remote.combo']({ session: 's1', do: 'out' })`)
      await sleep(600)
      await p.evaluate(`document.querySelector('[data-page] textarea').focus()`)
      await acts(p)
      await down('Shift', 'ShiftLeft', 8)
      await p.evaluate(`document.activeElement.blur()`)
      same(p, await keys(), ['locks:0', '+42', 'let-go:'])

      // The desktop follows the window.
      await p.send('Emulation.setDeviceMetricsOverride', { width: 1000, height: 640, deviceScaleFactor: 1, mobile: false })
      await sleep(500)
      same(p, (await acts(p)).filter(a => a.do === 'size').map(a => a.x), [1000])
      await step(p, { do: 'watched', watchers: ['jana'] })
      await p.shows('jana is watching')
      await p.clickInTopBar('Close SRV-WIN')
      await p.shows('The programs there go on.')
      await p.click('Cancel')
      await step(p, { do: 'end', why: 'desktop-taken' })
      await p.shows('Somebody has signed in there with the same account')
      await p.picture('5 taken')
      await p.click('Connect again')
      await p.called('Desktop', 2)
      await step(p, { do: 'login' })
      p.check(await p.evaluate(`document.querySelector('[data-page] form input').value`) === 'COMPANY\\anna', 'the name has to be typed again')
      await step(p, { do: 'end', why: 'desktop-login' })
      await p.shows('Windows has refused the login.')
      await p.click('Connect again')
      await p.called('Desktop', 3)
      await step(p, { do: 'end', why: 'forbidden', detail: 'rdp: rule broken: H.264' })
      await p.shows('something came that it never lets through')
      await p.picture('6 forbidden')
    },
  },
  'remote: attempts without a picture': {
    scenario: { size: [1000, 760], remote: { recordings: { recordings: [...recordings(), ...[['app:login', 'SRV-WIN'], ['not-opened', 'SRV-SLOW'], ['closed', 'SWITCH-9']].map(([nothing, name], i) => ({ ...recordings()[2], id: `a${i}`, name, kind: 'desktop', nothing }))] } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Recordings')
      await p.shows('Attempts without a picture: 3')
      const visible = name => p.evaluate(`[...document.querySelectorAll('[data-page] li')].some(e => e.innerText.includes('${name}') && e.checkVisibility())`)
      p.check(!await visible('SRV-SLOW'), 'an attempt stands among the recordings')
      p.check(await visible(recordings()[2].name), 'a recording is hidden')
      await p.picture('1 list')
      await p.evaluate(`[...document.querySelectorAll('summary')].find(e => e.innerText.includes('without a picture')).click()`)
      p.check(await visible('SRV-SLOW') && await visible('SRV-WIN'), 'the attempts can’t be opened')
      for (const words of ['Login refused, by the word of the app', 'Not opened in time', 'Ended before that']) await p.shows(words)
      p.check(!await p.has('Not opened in time, by'), 'what the device knows itself is called the word of the app')
      await p.picture('2 attempts')
    },
  },

  'remote: a slow remote desktop': {
    scenario: { size: [1180, 720], lang: 'sk', remote: { devices: [server()] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      const signIn = async n => {
        await p.called('Desktop', n)
        await p.type('[data-page] form input:not([type=password])', 'anna')
        await p.type('[data-page] form input[type=password]', 'secret')
        await p.click('Prihlásiť')
        await p.shows('Prihlasuje sa…')
      }
      await p.clickInTopBar('Vzdialená plocha: SRV-WIN')
      await signIn(1)
      await sleep(3_500)
      p.check(!await p.has('Windows ešte otvára plochu…'), 'it is said before it takes long')
      await sleep(2_000)
      await p.shows('Windows ešte otvára plochu…')
      await p.shows('až dve minúty')
      await p.picture('1 still opens')
      await step(p, state('open', { monitors: monitors.slice(0, 1) }))
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      p.check(!await p.has('Windows ešte otvára plochu…'), 'it is open')
      await step(p, { do: 'end', why: 'desktop-not-opened' })
      await p.shows('Windows na zariadení SRV-WIN neotvoril plochu ani za dve minúty.')
      p.check(!await p.has('nahrať'), 'it blames the recording')
      await p.picture('2 not opened')
      await p.click('Pripojiť znova')
      await signIn(2)
      await sleep(5_500)
      await p.click('Zrušiť')
      await p.calledWith('Close', 's1')
    },
  },

  'remote: files with a remote desktop': {
    scenario: { size: [1180, 720], lang: 'sk', remote: { devices: [server()], approve: { device: 'SRV-WIN', username: 'anna', computer: 'PC-1', kind: 'desktop', copy_to: true, copy_from: true, until: 1798300000 }, clipboardFiles: 'press' } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Vzdialená plocha: SRV-WIN')
      await p.shows('Kopírovať do zariadenia aj z neho')
      await p.picture('1 touch')
      await step(p, { do: 'approved' })
      await step(p, { do: 'login' })
      await p.type('[data-page] form input:not([type=password])', 'anna')
      await p.type('[data-page] form input[type=password]', 'secret')
      await p.click('Prihlásiť')
      await step(p, state('open', { monitors: monitors.slice(0, 1) }))
      await step(p, { do: 'ready' })
      await step(p, { do: 'pictures', pictures: samples.pictures })
      await seen(p)
      await acts(p)
      const press = (key, code) => p.send('Input.dispatchKeyEvent', { type: 'rawKeyDown', key, code, modifiers: 2 }).then(() => p.send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, modifiers: 2 }))
      const did = async () => { await sleep(100); return (await acts(p)).filter(a => !['size', 'locks', 'move'].includes(a.do)).map(a => a.do === 'key' ? (a.down ? '+' : '-') + a.code : a.do + ':' + (a.text ?? a.key ?? a.code ?? '')) }
      const ctrlV = ['+29', '+47', '-47', '-29']
      // Windows has taken the offer: only now Ctrl+V is pressed there. While another copy runs, it isn't.
      await press('v', 'KeyV')
      same(p, await did(), ctrlV)
      await p.evaluate(`window.__scenario.remote.clipboardFiles = ''`)
      await press('v', 'KeyV')
      same(p, await did(), [])
      // A text goes as before, also the same one again: the files have taken its place there.
      await p.evaluate(`window.__scenario.remote.clipboardFiles = 'none'; window.__clipboard = 'a text'`)
      for (const paste of [['paste:a text'], []]) {
        await press('v', 'KeyV')
        same(p, await did(), [...paste, ...ctrlV])
      }
      await p.evaluate(`window.__scenario.remote.clipboardFiles = 'press'`)
      await press('v', 'KeyV')
      await p.evaluate(`window.__scenario.remote.clipboardFiles = 'none'`)
      await press('v', 'KeyV')
      same(p, await did(), [...ctrlV, 'paste:a text', ...ctrlV])
      // Ctrl+C there: without a text there may be files.
      await press('c', 'KeyC')
      await step(p, { do: 'copied', text: '' })
      await p.called('Take', 1)
      await acts(p)

      const r = await p.evaluate(`(() => { const r = document.querySelector('canvas').getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height } })()`)
      await p.evaluate(`window.__scenario.remote.dropped = 'press'`)
      for (const type of ['dragEnter', 'dragOver', 'drop']) await p.send('Input.dispatchDragEvent', { type, x: r.x + 200.5 * r.w / 400, y: r.y + 150.5 * r.h / 300, data: dragged })
      await sleep(100)
      same(p, (await acts(p)).filter(a => a.do === 'button').map(a => [a.x, a.y, a.code, !!a.down]), [[200, 150, 1, true], [200, 150, 1, false]])

      const tell = (...copies) => p.evaluate(`window.__events['remote.copies'](${JSON.stringify({ session: 's1', copies })})`)
      await tell(copy('c1', { names: ['zmluva.pdf'], state: 'stopped', why: 'refused', detail: 'zmluva.pdf' }), copy('c2', { to: true, names: ['ponuka.docx', 'ceny'], state: 'done', how: 'some', files: 3, of: 5, bytes: 2e6, total: 7e6 }),
        copy('c3', { to: true, names: ['film.mp4'], state: 'runs', bytes: 6e8, total: 14e8, of: 1 }), copy('c4', { to: true, names: ['navod.pdf'], state: 'waits', how: 'ready' }))
      await p.shows('Pripravené tam. Vložte cez Ctrl+V')
      await p.shows('Vložené tam: 3 z 5. Ostatné sa tam vynechali.')
      await p.shows('Windows tam tento súbor nevydá.')
      await p.picture('2 copies')
      await tell(copy('c1', { names: ['zmluva.pdf'], state: 'stopped', why: 'cut' }), copy('c2', { to: true, names: ['ponuka.docx'], state: 'stopped', why: 'not-taken' }))
      await p.shows('Spojenie sa prerušilo a nič nedokončené neostalo.')
      p.check(!await p.has('Pokračovať'), 'it goes on where it was')
      await p.picture('3 broken')
    },
  },
  'remote: a Windows without our program': {
    scenario: { lang: 'sk', remote: { devices: [web], touch: 50, seen: [{ web: false, ssh: false, rdp: true, vnc: true, plain: false, old: false, at: '' }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Svetlé farby')
      await p.clickInTopBar('Pripájať sa cez toto zariadenie k ďalším: SRV-WEB01')
      await p.type('[role=dialog] input[placeholder="SWITCH-3"]', 'STARY-SRV')
      await p.type('[role=dialog] input[placeholder="192.168.1.2"]', '192.0.2.20')
      for (const i of [0, 2, 3]) await p.evaluate(`[...document.querySelectorAll('[role=dialog] input[type=checkbox]')][${i}].click()`)
      await p.click('Iný port')
      await p.type('[role=dialog] input[placeholder="5900"]', '5901')
      await p.picture('1 form')
      await podpise(p)
      await p.gone('Je to tak správne?')
      await p.click('Pozrieť sa tam teraz')
      await p.calledWith('SetTarget', 7, { id: '', through: 'web01', name: 'STARY-SRV', group: 'g1', new_group: '', address: '192.0.2.20', web: [], ssh: 0, rdp: 3389, vnc: 5901 })
      await p.shows('VNC na zariadení STARY-SRV nie je šifrované')
      await p.picture('2 not encrypted')
      await p.click('Použiť')
      await p.toast('STARY-SRV je pripravené.')
      await p.picture('3 in the list')
      await p.clickInTopBar('Vzdialená plocha: STARY-SRV')
      await p.shows('Heslo dostane STARY-SRV.')
      await p.picture('4 login')
      await step(p, { do: 'end', why: 'identity' })
      await p.shows('STARY-SRV sa preukazuje inak, než keď bolo pridané. Windows to robí sám asi dvakrát za rok')
      await p.click('Pozrieť znova')
      await p.shows('Zmeniť STARY-SRV')
      await p.click('Zrušiť')
      await p.clickInTopBar('VNC: STARY-SRV')
      await step(p, { do: 'ready' })
      await p.shows('STARY-SRV je otvorené vo vlastnom okne.')
      await p.picture('5 VNC')
      const [[, light, words]] = await p.calls('VNC')
      p.check(light && words.plain.startsWith('VNC nie je šifrované') && words.logIn === 'Prihlásiť', JSON.stringify(words))
      await step(p, { do: 'end', why: 'vnc-login' })
      await p.shows('Prihlásenie bolo odmietnuté.')
    },
  },
  'remote: desktops among connections, recordings and rights': {
    scenario: { remote: {
      devices: [old()],
      access: { people: [somebody('anna', { me: true, manages: true, recordings: true, groups: [right('g1', true, true, { screen: true, web: true, desktop: true })] }), somebody('peter')] },
      running: [{ id: 's9', kind: 'desktop', name: 'OLD-SRV', through: 'SRV-WEB01', watch: true, username: 'peter.novak', computer: 'PC-PETER', since: 1798200000, watchers: [], gap: false, mine: false }],
      recordings: { recordings: [{ ...recordings()[2], kind: 'desktop', name: 'OLD-SRV', through: 'SRV-WEB01' }] },
      opened: { ...opened(), kind: 'desktop', device: 'OLD-SRV', through: 'SRV-WEB01', complete: true, problem: '', marks: [mark(100, { note: 'pasted 28 characters' }), mark(900, { note: 'end closed' })], more: 0 },
      shown: [samples.pictures.map((picture, i) => ({ at: i * 100, picture }))],
    } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Running')
      await p.shows('Remote desktop ·')
      await p.picture('2 running')
      await p.clickInTopBar('Recordings')
      await p.shows('recorded in the admin’s app')
      await p.click('Play')
      await p.type('[role=dialog] input', 'to look at it')
      await p.click('Load and play')
      await p.shows('Text pasted there (28 characters)')
      await p.shows('recorded in the admin’s app')
      await p.picture('3 player')
      await p.clickInTopBar('Who may what')
      await p.shows('Servers: Terminal, Screen (Control), Web page, Remote desktop, Live view')
      await p.clickInTopBar('Change: peter')
      await p.evaluate(`document.querySelector('[role=dialog] input[aria-label="Servers: Remote desktop"]').click()`)
      await sleep(80)
      await p.evaluate(`(() => { const files = document.querySelector('select[aria-label="Servers: Files"]'); files.value = '1'; files.dispatchEvent(new Event('change', { bubbles: true })) })()`)
      await p.picture('4 rights')
      await signs(p)
      await p.calledWith('SetPerson', 7, 'id-peter', { manages: false, recordings: false, groups: [right('g1', false, false, { desktop: true, copy_to: true })] })
    },
  },
  'remote: a switch in light colours': {
    scenario: { lang: 'sk', remote: { devices: [web, pc(), target(), target({ id: 't2', name: 'TLAČIAREŇ-2', terminal: false, target: { through: 'SRV-WEB01', through_id: 'web01', address: 'printer.example', at: '192.0.2.8', web: [80], ssh: 0, found: true, password: false } })], approve: { device: 'SWITCH-3', through: 'SRV-WEB01', username: 'anna', computer: 'PC-1', kind: 'web', until: 1798300000 } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Svetlé farby')
      await p.shows('192.0.2.7 · cez SRV-WEB01')
      await p.picture('1 list')
      await p.clickInTopBar('Pripájať sa cez toto zariadenie k ďalším: SRV-WEB01')
      await p.picture('2 form')
      await p.click('Zrušiť')
      await p.clickInTopBar('Webová stránka: SWITCH-3')
      await p.shows('Dotknite sa bezpečnostného kľúča')
      await p.picture('3 touch')
      await p.evaluate(`window.__step({ do: 'approved' }); window.__step({ do: 'ready' })`)
      await p.shows('Stránka SWITCH-3 je otvorená vo vlastnom okne.')
      await p.picture('4 open')
      const [[, light]] = await p.calls('Page')
      p.check(light, 'the window gets the dark colours')
    },
  },
  'remote: many new computers at once': {
    scenario: { remote: { devices: [web], arrived: [{ group_id: 'g1', group: 'Servers', list: many(12) }], waiting: [{ code: 'WWWW-1111-2222-3333', computer: 'pc-03', system: 'Windows 11 Pro 25H2', address: '192.168.1.99', user: '', asked: 1798200000, apart: 'name', group_id: 'g1' }],
      facts: many(12).slice(0, 10).map(n => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, not_compared: true })) } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('New computers for Servers: 12')
      await p.shows('A device has this name already')
      await p.picture('1 list')
      p.check(await p.has('Let in 11'), 'one from outside is ticked, or not all others')
      await p.evaluate(`document.querySelector('input[aria-label="PC-05"]').click()`)
      await p.click('Let in 10')
      await p.shows('Let in 10 computers?')
      await p.shows('10 new computers in the group Servers: PC-01, PC-02')
      await p.shows('Nobody has compared the codes')
      await p.picture('2 question')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === 'Let in 10').click()`)
      await p.toast('Now jana has to confirm it')
      const [[, group, ids]] = await p.calls('LetIn')
      p.check(group === 'g1' && ids.length === 10 && !ids.includes('n5') && !ids.includes('n12'), `another choice than on the screen: ${ids}`)
    },
  },
  'remote: the second person sees the same computers': {
    scenario: { lang: 'sk', remote: { access: { news: { ...noNews, changes: [{ number: 12, by: ['jana'], since: 1798200000, others: 1, who: ['anna'], can: true, mine: false, part: false, newcomers: many(6),
      facts: many(6).map(n => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, not_compared: true })) }] } },
      facts: many(6).map(n => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, not_compared: true })), others: 0 } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Čaká na vás')
      await p.shows('Nové počítače v skupine Servers (6): PC-01')
      await p.click('Pozrieť sa')
      await p.shows('EXAMPLE\\user1')
      await p.shows('192.168.1.21')
      await p.picture('1 question')
      p.check(!await p.blocked('Potvrdiť'), 'it asks for codes that nobody has')
    },
  },
  'remote: only the security key opens recordings': {
    scenario: { remote: { devices: [web], access: { keys: [{ id: 'k1', model: 'YubiKey 5C', code: 'KKKK-1111-2222-3333' }], phone: true, phones: [{ id: 'p1', model: '', code: 'HHHH-1111-2222-3333' }] }, recordings: { recordings: recordings() } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Recordings')
      await p.shows('SRV-WEB01')
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith('Play: SRV-WEB01')).click()`)
      await p.shows('Recordings are encrypted for your security key. The phone can approve, but it can’t open them.')
      await p.type('[role=dialog] input', 'Ticket 4711')
      p.check(await p.has('Load and play'), 'the button is gone, although there is a key')
      await p.picture('1 both')
      await p.click('Cancel')
      await p.evaluate(`window.__scenario.remote.access.keys = []`)
      await until(p, `!document.querySelector('[role=dialog]')`, 'the dialog stays')
      await sleep(1200)
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.getAttribute('aria-label')?.startsWith('Play: SRV-WEB01')).click()`)
      await p.shows('You have no security key here yet.')
      await p.type('[role=dialog] input', 'Ticket 4711')
      p.check(!await p.has('Load and play'), 'the button is there, although only a phone is')
      await p.picture('2 only phone')
    },
  },
  'remote: the password in the field for the user name': {
    scenario: { remote: { devices: [web], noPassword: true } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Terminal')
      await p.evaluate(`window.__clipboard = 'Secret-4711'`)
      await p.type('[role=dialog] input', 'Secret-4711')
      await p.click('Connect')
      await p.shows('Is this the user name, or the password?')
      same(p, (await p.calls('Connect')).length, 0)
      await p.picture('1 asks')
      await p.type('[role=dialog] input', 'root')
      await p.click('Connect')
      await sleep(200)
      same(p, (await p.calls('Connect')).length, 1)
      await p.evaluate(`window.__step({ do: 'end', why: 'login' })`)
      await p.shows('SRV-WEB01 doesn’t let “root” in: wrong user name, password or key.')
      await p.picture('2 refused')
      await p.click('Log in again')
      await until(p, `document.activeElement?.value === 'root'`, 'the cursor isn’t in the user name')
      await p.evaluate(`window.__clipboard = 'root'`) // it has got in with this one before, so nobody asks
      await p.click('Connect')
      await sleep(200)
      same(p, (await p.calls('Connect')).length, 2)
    },
  },
  'remote: computers that prove whose installer they came with': {
    scenario: { remote: { devices: [web], arrived: [{ group_id: 'g1', group: 'Servers', list: many(4).map((n, i) => ({ ...n, proven: i < 3 })) }],
      facts: many(4).map((n, i) => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, ...(i < 3 ? { proven: true } : { not_compared: true }) })) } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Comes with the installer that this app has made')
      await p.picture('1 list')
      await p.click('Let in 4')
      await p.shows('4 new computers in the group Servers: PC-01')
      await p.shows('Nobody has compared the codes of PC-04.')
      await p.shows('The others have come with an installer')
      await p.picture('2 question')
    },
  },
  'remote: the second person has no code to compare for proven computers': {
    scenario: { lang: 'sk', remote: { access: { news: { ...noNews, changes: [{ number: 12, by: ['jana'], since: 1798200000, others: 1, who: ['anna'], can: true, mine: false, part: false, newcomers: many(1),
      facts: many(1).map(n => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, proven: true })) }] } },
      facts: many(1).map(n => ({ what: 'device', more: true, name: n.name, group: 'Servers', code: n.code, proven: true })), others: 0 } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Čaká na vás')
      await p.click('Pozrieť sa')
      await p.shows('Nový počítač: PC-01, skupina Servers')
      await p.shows('Prišli s inštalátorom, ktorý vytvorila aplikácia toho, kto to navrhuje')
      await p.picture('1 question')
      p.check(!await p.blocked('Potvrdiť'), 'it asks for a code')
    },
  },
  'remote: a server keeps back updates from all, and hides new versions': {
    scenario: { remote: { devices: [web], access: { news: { ...noNews, alerts: [...many(30).map((n, i) => alert('l' + i, 'device.late', { device: n.name, version: '0.9.1' })), alert('n', 'agent.old', { version: '0.9.3' })] } } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Waiting for you')
      await p.shows('30 computers still have the old version 0.9.1')
      await p.shows('PC-01, PC-02')
      await p.shows('heard of no newer version than 0.9.3')
      p.check(await p.evaluate(`document.querySelectorAll('section[aria-label="Alerts"] li').length`) === 2, 'one line for each of 30 computers')
      await p.picture('1 alerts')
      await p.click('Mark as seen')
      const [[ids]] = await p.calls('SeenAlerts')
      p.check(ids.length === 31, `only so many are seen: ${ids.length}`)
    },
  },
  'remote: a computer that was here before takes its old place': {
    scenario: { remote: { devices: [web, pc()], waiting: [{ code: 'WWWW-1111-2222-3333', computer: 'PC-RECEPTION', system: 'Windows 11 Pro 25H2', address: '192.168.1.99', user: 'EXAMPLE\\eva', asked: 1798200000, apart: 'lost', group_id: 'g1' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Says that it was here before and has lost its keys')
      await p.click('Compare the code')
      await p.click('The codes are the same')
      await p.shows('It takes the place of the old entry')
      await p.picture('1 which')
      await signs(p)
      await p.calledWith('ReplaceDevice', 7, 'WWWW-1111-2222-3333', 'pc01')
    },
  },
  'remote: a code is compared later': {
    scenario: { remote: { devices: [web, pc({ code: 'CCCC-1111-2222-3333' })], facts: [{ what: 'compared', more: true, name: 'PC-RECEPTION', group: 'Servers', code: 'CCCC-1111-2222-3333' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('Code not compared')
      await p.clickInTopBar('Change: PC-RECEPTION')
      await p.shows('Until then you can only watch there')
      await p.picture('1 device')
      await p.click('Compare now')
      await p.shows('CCCC-1111-2222-3333')
      await p.click('The codes are the same')
      await p.shows('Somebody has compared the code of PC-RECEPTION')
      await p.click('Confirm')
      await p.calledWith('CompareDevice', 7, 'pc01', 'CCCC-1111-2222-3333')
    },
  },
  'remote: an installer for a group': {
    scenario: { size: [1180, 820], remote: { devices: [web], updates: versions(), installers: [{ id: 'i1', group: 'Servers', by: 'jana', until: 1798900000, computers: 30, used: 12, stopped: false, own: true, works: true }, { id: 'i2', group: 'Servers', by: 'anna', until: 1798000000, computers: 5, used: 5, stopped: false, own: false, works: false }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Installation')
      await p.shows('12 of 30 computers')
      await p.shows('A few computers try it first')
      await p.picture('1 page')
      await p.click('New installer')
      await p.type('[role=dialog] input[inputmode=numeric]', '14')
      await p.picture('2 new')
      await p.click('Make it')
      await p.shows('Installer for Servers')
      await p.calledWith('NewInstaller', 'g1', 30, 14, false, false)
      await p.click('Save the installer…')
      await p.shows('Saved and checked: C:/Users/anna')
      await p.picture('3 windows')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].at(-1).click()`)
      await p.shows('Run this line on each Linux server')
      await p.picture('4 linux')
      await p.click('Close')
      await p.evaluate(`document.querySelectorAll('section[aria-label=Installers] li button')[1].click()`)
      await p.shows('Stop this installer?')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] button')].find(b => b.innerText.trim() === 'Stop').click()`)
      await p.calledWith('StopInstaller', 'i9')
    },
  },
  'remote: computers outside': {
    scenario: { size: [1180, 820], remote: { nobodyOutside: true, updates: versions(), installers: [],
      devices: [{ ...web, id: 'pc1', name: 'PC-HOME', computer: 'pc-home', connected: true, outside: true }, { ...web, id: 'pc2', name: 'PC-07', computer: 'pc-07', connected: false, blocked: true }],
      arrived: [{ group_id: 'g1', group: 'Servers', list: [{ id: 'n1', code: 'NNNN-1111-2222-3333', name: 'PC-BRANCH', user: '', system: 'Windows 11 Pro 25H2', address: '198.51.100.7', asked: 1798000000, outside: true }] }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('PC-07 reaches the server, but its network blocks the tunnel (UDP). Or the router doesn’t forward the port yet.')
      await p.shows('from outside your network')
      await p.picture('1 devices')
      await p.clickInTopBar('Installation')
      await p.click('New installer')
      await p.evaluate(`document.querySelectorAll('[role=dialog] input[type=checkbox]')[0].click()`)
      await p.shows('In your router, forward UDP port 51850 to 192.168.1.10.')
      await p.picture('2 new')
      await p.click('Make it')
      await p.calledWith('NewInstaller', 'g1', 30, 7, false, true)
      await p.shows('for computers outside your network')
      await p.picture('3 files')
    },
  },
  'remote: over which way a computer is connected': {
    scenario: { size: [1180, 820], remote: { installers: [], devices: [{ ...web, id: 'pc1', name: 'PC-HERE', way: 'local' }, { ...web, id: 'pc2', name: 'PC-VPN', way: 'vpn' }, { ...web, id: 'pc3', name: 'PC-HOME', way: 'outside', outside: true },
      { ...web, id: 'pc4', name: 'PC-OLD' }, { ...web, id: 'pc5', name: 'PC-GONE', connected: false, way: '' }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('PC-GONE')
      const said = await p.evaluate(`[...document.querySelectorAll('li')].filter(x => x.innerText.includes('PC-')).map(x => x.innerText.match(/PC-\\w+/)[0] + ' ' + (x.innerText.match(/onnected(?: · (local|VPN|outside))?/) || [])[1]).join(', ')`)
      p.check(said === 'PC-HERE local, PC-VPN VPN, PC-HOME outside, PC-OLD undefined, PC-GONE undefined', 'the ways are: ' + said)
      await p.picture('1 devices')
    },
  },
  'remote: a line and an installer without a permit': {
    scenario: { size: [1180, 900], remote: { access: { manage: true, two: true }, updates: versions(), devices: [web], state: { domain: 'example.com', permit: { state: 'none', until: 0, company: '', domain: '' } },
      installers: [{ id: 'i1', group: 'Servers', by: 'anna', until: 1798900000, computers: 30, used: 12, stopped: false, own: false, outside: false, works: true }], localOnly: true,
      line: { line: 'for a in https://192.168.1.10:7443; do ...', windows: '', scanner: 'the line of a scanner', until: 1798900000, local_only: true } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.click('Add a device')
      await p.shows('It works in the network of your server and in its VPN. With a free permit it also works under your domain, from everywhere.')
      await p.picture('1 line')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].find(b => b.innerText.trim() === 'Windows').click()`)
      await p.shows('There is no line for Windows, because this one leads to an IP address of the server.')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].find(b => b.innerText.trim() === 'Scanner').click()`)
      await p.shows('the line of a scanner')
      p.check(!await p.has('With a free permit it also works'), 'a scanner needs no permit')
      await p.click('Close')
      // A server that has no local place: a scanner still gets its line.
      await p.evaluate(`window.__scenario.remote.line = { line: '', windows: '', scanner: 'the line of a scanner', until: 1798900000, needs_permit: true }`)
      await p.click('Add a device')
      await p.shows('For a domain you need a free permit.')
      await p.picture('2 no line')
      await p.evaluate(`[...document.querySelectorAll('[role=dialog] [role=radio]')].find(b => b.innerText.trim() === 'Scanner').click()`)
      await p.shows('the line of a scanner')
      await p.click('Close')
      await p.click('Installation')
      await p.click('Show')
      await p.shows('With a free permit it also works under your domain, from everywhere.')
      await p.picture('3 installer')
      await p.click('Ask for a free permit')
      await p.shows('Save the request and send it')
    },
  },
  'remote: a server with only a public address': {
    scenario: { size: [1180, 820], remote: { updates: versions(), outside: { to: '' }, installers: [], devices: [web],
      arrived: [{ group_id: 'g1', group: 'Servers', list: [{ id: 'n1', code: 'NNNN-1111-2222-3333', name: 'PC-07', user: 'peter', system: 'Windows 11 Pro 25H2', address: '198.51.100.7', asked: 1798200000, outside: false, no_local: true, proven: true }] }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('over the internet: nobody can check from where')
      await p.shows('Comes with the installer that this app has made')
      p.check(await p.evaluate(`[...document.querySelectorAll('table input[type=checkbox]')].every(x => !x.checked)`), 'it is ticked, although nobody knows from where it comes')
      await p.picture('1 list')
      await p.click('Installation')
      await p.click('New installer')
      await p.pick('For computers outside your network, such as home offices')
      await p.shows('If your server or its provider has a firewall, open UDP port 51850 there.')
      await p.picture('2 installer')
    },
  },
  'remote: a computer that went home, while nobody has switched on computers outside': {
    scenario: { lang: 'sk', size: [1180, 820], remote: { devices: [{ ...web, id: 'pc2', name: 'PC-07', computer: 'pc-07', connected: false, shut: 7443 }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('PC-07 sa dostane na server, ale nie na jeho port 7443.')
      await p.picture('1 shut')
      await p.click('Povoliť počítače mimo siete')
      await p.called('LetOutside', 1)
      await p.shows('Tento to skúsi znova sám, najneskôr o dve minúty.')
      await p.picture('2 soon')
    },
  },
  'remote: počítače mimo siete, a server v Dockeri': {
    scenario: { lang: 'sk', size: [1180, 820], remote: { nobodyOutside: true, updates: versions(), outside: { on: false, ready: false, lacks: 'Run on the server: docker/remote.sh outside' }, installers: [],
      devices: [{ ...web, id: 'pc1', name: 'PC-HOME', computer: 'pc-home', connected: true, outside: true }, { ...web, id: 'pc2', name: 'PC-07', computer: 'pc-07', connected: false, blocked: true }] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('PC-07 sa dostane na server, ale jeho sieť blokuje tunel (UDP). Alebo router ešte nepresmerúva port.')
      await p.picture('1 devices')
      await p.clickInTopBar('Inštalácia')
      await p.click('Nový inštalátor')
      await p.evaluate(`document.querySelectorAll('[role=dialog] input[type=checkbox]')[0].click()`)
      await p.shows('docker/remote.sh outside')
      await p.picture('2 new')
    },
  },
  'remote: versions, one that went back, and a new address': {
    scenario: { lang: 'sk', size: [1180, 900], remote: { devices: [web], updates: { ...versions(), state: 'stopped', stopped: 'PC-02', no_news: true } } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.clickInTopBar('Inštalácia')
      await p.shows('Verzia 0.9.3 na počítači PC-02 nefungovala')
      await p.shows('Už dva týždne nedostal novú verziu')
      await p.picture('1 page')
      await p.click('Pokračovať')
      await p.calledWith('UpdateNow', true)
      await p.click('Všetkým hneď')
      await p.calledWith('UpdateNow', false)
      await p.click('Zmeniť')
      await p.type('[role=dialog] input', 'new.example.com')
      await p.picture('2 address')
      await podpise(p)
      await p.calledWith('SetAddress', 7, 'new.example.com')
      await p.shows('O novej adrese ešte nevedia: PC-02')
    },
  },
  'remote: a program that isn’t ours': {
    scenario: { remote: { devices: [web], linesFail: 'not-ours: the signature is wrong', updates: { problem: 'not-ours', detail: 'x', version: '' }, installers: [{ id: 'i1', group: 'Servers', by: 'jana', until: 1798900000, computers: 30, used: 12, stopped: false, own: false, works: true }] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Installation')
      await p.shows('The server gives out a program that isn’t ours')
      await p.click('Show')
      await p.shows('nothing was saved or installed')
      p.check(!await p.has('Save the installer…'), 'it can be saved')
    },
  },
  'remote: the own computer, without any other right': {
    scenario: { remote: { state: { show: '', own: true }, own: { server: 'vpn.example.com', code: 'SSSS-1111-2222-3333', known: false } } },
    async run(p) {
      await p.clickInTopBar('Add this computer')
      await p.shows('SSSS-1111-2222-3333')
      await p.picture('1 page')
      await p.click('The codes are the same')
      await p.shows('Windows now asks for an administrator')
      await p.shows('The computer now waits until your company lets it in')
      await p.calledWith('AddOwn', 'SSSS-1111-2222-3333')
      await p.picture('2 done')
    },
  },
  'remote: the own computer, and somebody says no to Windows': {
    scenario: { remote: { devices: [web], state: { own: true }, ownFails: 'install-ended: ', own: { server: 'vpn.example.com', code: 'SSSS-1111-2222-3333', known: true } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('This computer isn’t among your company’s devices yet.')
      await p.click('Add this computer')
      await sleep(200)
      await p.hides('SSSS-1111')
      await p.click('Add this computer')
      await p.shows('It wasn’t installed')
      await p.picture('1 no')
    },
  },
  'remote: alerts about versions': {
    scenario: { size: [1100, 760], remote: { devices: [web], access: { news: { ...noNews, alerts: [alert('b1', 'update.back', { device: 'PC-02', version: '0.9.3' }), alert('b2', 'update.stopped', { device: 'PC-02' }), alert('b3', 'device.late', { device: 'PC-ACCOUNTING', version: '0.9.1' }), alert('b4', 'update.agents'), alert('b5', 'switched', { who: ['jana'] }), alert('b6', 'switched.off')] } } } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.clickInTopBar('Waiting for you')
      await p.shows('The new version 0.9.3 didn’t work on PC-02')
      await p.shows('PC-ACCOUNTING still has the old version 0.9.1')
      await p.shows('jana has switched remote management on')
      await p.shows('on the server itself')
      await p.picture('1 alerts')
    },
  },
  'remote: switched on in the panel while the app is open': {
    scenario: { remote: { state: { show: '' } } },
    async run(p) {
      await sleep(400)
      await p.hides(title)
      await p.evaluate(`window.__scenario.remote.state = { show: 'setup' }; window.dispatchEvent(new Event('focus'))`)
      await p.clickInTopBar(title)
      await p.shows('Set up remote management')
    },
  },
  'remote: a server without a permit': {
    scenario: { size: [1180, 900], remote: { needsPermit: true, state: { domain: 'example.com', permit: { state: 'none', until: 0, company: '', domain: '' } }, access: { manage: true, two: true }, devices: [pc({ id: 'u1', name: 'PC-HOME', outside: true })] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('This server isn’t verified')
      await p.shows('People at your computers see a warning at each connection over a VPN or from outside, but not in the server’s own local network. A free permit takes it away.')
      await p.shows('Beta')
      await p.picture('1 list')
      await p.click('Installation') // an installer with a domain
      await p.click('New installer')
      await p.click('Make it')
      await p.shows('For a domain you need a free permit.')
      await p.picture('2 for a domain')
      await p.click('Ask for a free permit')
      await p.type('[role=dialog] label:first-child input', 'Example Ltd')
      await p.click('Save the request')
      await p.calledWith('AskPermit', 'Example Ltd', 'example.com')
      await p.shows('proidentity-permit-request.json')
      await p.shows('support@proidentity.cloud')
      await p.shows('1111-2222-3333-4444')
      await p.picture('3 request')
      await p.click('Open the permit')
      await p.shows('This server has a permit now')
      await p.hides('This server isn’t verified')
      await p.hides('For a domain you need a free permit.')
      await p.click('Make it')
      await p.shows('Installer for')
      await p.click('Close')
      await p.click('Security keys') // there stands the way to the next one
      await p.shows('Permit of this server: Example Ltd, example.com')
      await p.picture('4 permit')
      await p.click('New permit')
      await p.shows('Save the request and send it')
    },
  },
  'remote: a shared address in the request, and no line for Windows at an IP address': {
    scenario: { size: [1180, 900], remote: { line: { windows: '' }, state: { domain: '', permit: { state: 'over', until: 1798000000, company: 'Example Ltd', domain: '' } }, access: { manage: true, two: true }, devices: [web] } },
    async run(p) {
      await p.clickInTopBar(title)
      await p.shows('on people at your computers see a warning at each connection over a VPN or from outside')
      await p.click('Ask for a free permit')
      await p.type('[role=dialog] label:nth-child(2) input', 'company.duckdns.org')
      await p.click('Save the request')
      await p.shows('This is a shared address of a free service')
      await p.picture('1 shared')
      await p.click('Close')
      await p.click('Add a device')
      await p.click('Windows')
      await p.shows('There is no line for Windows, because this one leads to an IP address')
      await p.picture('2 no line')
    },
  },
  'remote: a permit that ends, and one that is for another server, in Slovak': {
    scenario: { lang: 'sk', size: [1180, 900], remote: { permitFails: 'permit-other-server: ', state: { domain: 'example.com', permit: { state: 'ends', until: 1799800000, company: 'Príklad s.r.o.', domain: 'example.com' } }, access: { manage: true, two: true, news: { ...noNews, alerts: [alert('p1', 'permit.ends'), alert('p2', 'outside.on', { who: ['jana'] })] } },
      devices: [pc({ id: 'u1', name: 'PC-DOMA', outside: true })] } },
    async run(p) {
      await p.clickInTopBar('Vzdialená správa')
      await p.shows('Povolenie tohto servera')
      await p.picture('1 list')
      await p.click('Požiadať o bezplatné povolenie')
      await p.click('Otvoriť povolenie')
      await p.shows('Toto povolenie je pre iný server')
      await p.picture('2 other server')
      await p.click('Zavrieť')
      await p.clickInTopBar('Čaká na vás')
      await p.shows('Povolenie tohto servera sa čoskoro skončí')
      await p.shows('jana povoľuje počítače mimo siete')
      await p.picture('3 alerts')
    },
  },
}
