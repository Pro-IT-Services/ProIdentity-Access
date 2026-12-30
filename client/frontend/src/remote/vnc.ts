/**
 * The page in the window for VNC. The app serves it (browse/vnc.go), and its browser gets nothing but this page
 * and one web socket with the bytes of VNC. So what a hostile server sends is read only here, in a process with
 * few rights. What somebody copies there never gets to this computer's clipboard, and nothing of ours goes there.
 */
import RFB from '@novnc/novnc'

const $ = <T extends HTMLElement = HTMLElement>(what: string) => document.querySelector<T>(what)!
const { words, light } = await (await fetch('/words')).json() as { words: Record<string, string>; light: boolean }
document.documentElement.className = light ? 'light' : ''
$('#says').textContent = words.connecting

const bytes = new URL('/vnc', location.href)
bytes.protocol = 'wss:'
const rfb = new RFB($('#screen'), bytes.href)
rfb.scaleViewport = true
rfb.background = 'transparent'
rfb.showDotCursor = true
/** What this computer takes for itself, by the names of the keys and as VNC numbers them. */
const KEYS: [string, [number, string][]][] = [
  ['Ctrl+Alt+Del', [[0xffe3, 'ControlLeft'], [0xffe9, 'AltLeft'], [0xffff, 'Delete']]], ['Windows', [[0xffeb, 'MetaLeft']]], ['Alt+Tab', [[0xffe9, 'AltLeft'], [0xff09, 'Tab']]],
  ['Alt+F4', [[0xffe9, 'AltLeft'], [0xffc1, 'F4']]], ['Ctrl+Esc', [[0xffe3, 'ControlLeft'], [0xff1b, 'Escape']]], ['Print Screen', [[0xff61, 'PrintScreen']]],
]
$('nav').append(...KEYS.map(([label, keys]) => {
  const b = document.createElement('button')
  b.type = 'button'
  b.textContent = label
  b.onclick = () => {
    for (const k of keys) rfb.sendKey(...k, true)
    for (const k of [...keys].reverse()) rfb.sendKey(...k, false)
    rfb.focus()
  }
  return b
}))

rfb.addEventListener('credentialsrequired', e => {
  const asks = e.detail.types, form = $<HTMLFormElement>('form'), user = $<HTMLInputElement>('#who input'), password = $<HTMLInputElement>('#secret input')
  $('#title').textContent = words.logInTo
  $('#danger').textContent = words.plain
  $('#who span').textContent = words.user
  $('#secret span').textContent = words.password
  $('#go').textContent = words.logIn
  $('#who').hidden = !asks.includes('username')
  $('#says').hidden = !(form.hidden = false)
  ;(asks.includes('username') ? user : password).focus()
  form.onsubmit = e => {
    e.preventDefault()
    rfb.sendCredentials({ username: user.value, password: password.value, target: '' })
    password.value = ''
    $('#says').hidden = !(form.hidden = true)
  }
})
rfb.addEventListener('serververification', () => rfb.approveServer()) // nobody knows its key. The window says that VNC is open
rfb.addEventListener('securityfailure', () => { void fetch('/refused', { method: 'POST' }) })
rfb.addEventListener('connect', () => {
  void fetch('/open', { method: 'POST' }) // the recording begins
  $('#middle').hidden = true
  $('nav').hidden = false
  rfb.focus()
})
