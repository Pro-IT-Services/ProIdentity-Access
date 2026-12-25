// The page tests: a name, what the stand-in for the Go side has and answers, and what
// has to happen. Texts of the Go side are made up here, all others are the app's own.
import { config, sleep, texts } from './page.mjs'

const away = "Can't reach vpn.example.com. Check your internet connection; the server may also be down."
const mayStay = 'A copy may already be on the server. If it appears in the list, you can delete it there.'
const importsOff = 'Your administrator has turned off importing your own profiles.'
const oldAndroid = 'An older version of the Android app stored this profile.'
const broken = "parse config: This doesn't look like a complete WireGuard configuration. ([Peer] AllowedIPs)"

const home = ['b', 'Home', 'disconnected', ['10.7.0.2/32']]
const lab = ['uconf:1', 'Office lab']
const several = [
  lab, home,
  ['uconf:3', 'Summer house', 'connected', ['10.9.0.2/32']],
  ['d', 'Workshop with a rather long name', 'disconnected', ['10.8.0.2/32']],
]

/** All calls that one page (or question) made have its mark, and no other page has the same. */
async function onePage(p, ...names) {
  const marks = new Set((await Promise.all(names.map(p.calls))).flat().map(args => args[0]))
  p.check(marks.size === 1 && ![...marks][0].includes('undefined'), `made for the pages ${[...marks]}`)
  return [...marks][0]
}

const importing = {
  'import: nothing is asked before there is a file': {
    async run(p) {
      await p.openImport()
      await sleep(200)
      await p.hides(p.t('profile.onAll'))
    },
  },
  'import: on all devices': {
    async run(p) {
      await p.fillImport()
      for (const text of ['profile.onAll', 'profile.serverCopy', 'profile.oneAtATime']) await p.shows(p.t(text))
      await p.picture('filled')
      await p.click(p.t('common.import'))
      await p.called('ImportSharedTunnel', 1)
      const [[, ...args]] = await p.calls('ImportSharedTunnel')
      p.check(JSON.stringify(args) === JSON.stringify(['Home', config.trim()]), JSON.stringify(args))
      await p.called('ImportTunnel', 0)
      await p.openList()
      await p.shows(p.t('profile.onAll'))
      await p.hides(p.t('profile.onlyHere'), 'also marked as local')
    },
  },
  'import: only here': {
    async run(p) {
      await p.fillImport()
      await p.pick(p.t('profile.onlyHere'))
      await p.gone(p.t('profile.serverCopy'))
      await p.click(p.t('common.import'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
      await p.called('ImportSharedTunnel', 0)
      await p.openList()
      await p.shows(p.t('profile.onlyHere'))
      await p.shows(p.t('profile.share'))
    },
  },
  'import: the server had it already': {
    scenario: { tunnels: [['uconf:7', 'Home', 'connected']], importAll: [{ known: 'uconf:7' }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.called('ImportSharedTunnel', 1)
      await p.openList()
      const rows = (await p.rows()).filter(row => row.startsWith('Home'))
      p.check(rows.length === 1 && rows[0].includes(p.t('common.disconnect')), JSON.stringify(rows))
    },
  },
  'import: fails, and then only here': {
    scenario: { importAll: [{ err: `${away} ${mayStay}` }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.shows(mayStay)
      p.check(await p.inSight(p.t('profile.onlyHere')), 'the way out is out of sight')
      await p.picture('refused')
      await p.click(p.t('common.tryAgain'))
      await p.called('ImportSharedTunnel', 2)
      await p.shows(away)
      await p.called('ImportTunnel', 0) // nothing is decided for the person
      await p.click(p.t('profile.onlyHere'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
      await p.called('KeepOnlyHere', 1)
      const order = await p.evaluate(`window.__calls.map(c => c[0]).filter(c => /ImportTunnel|KeepOnlyHere/.test(c)).join()`)
      p.check(order === 'ImportTunnel,KeepOnlyHere', `deleted there before it is stored here: ${order}`)
      const mark = await onePage(p, 'ImportSharedTunnel', 'KeepOnlyHere')
      await p.calledWith('KeepOnlyHere', mark, 'n1') // the one that is here now
      await p.gone(p.t('import.title'))

      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.called('ImportSharedTunnel', 3)
      p.check((await p.calls('ImportSharedTunnel'))[2][0] !== mark, 'the next import counts as the same page')
    },
  },
  'import: it stays on the server although it was to be only here': {
    scenario: { importAll: [{ err: away }], keepOnlyHere: [{ err: 'A copy of the profile is still on the server.' }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.shows(away)
      await p.pick(p.t('profile.onlyHere')) // the other way to say so
      await p.click(p.t('common.import'))
      await p.toast('A copy of the profile is still on the server.')
      await p.openList()
      await p.shows('Home')
    },
  },
  'import: not stored here either': {
    scenario: { importAll: [{ err: away }], importHere: [{ err: 'The disk is full.' }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.click(p.t('profile.onlyHere'))
      await p.shows('The disk is full.')
      await p.called('KeepOnlyHere', 0) // the copy on the server can be the only one
    },
  },
  'import: only here was chosen, and that fails': {
    scenario: { importHere: [{ err: 'The disk is full.' }, 'ok'] },
    async run(p) {
      await p.fillImport()
      await p.pick(p.t('profile.onlyHere'))
      await p.click(p.t('common.import'))
      await p.shows('The disk is full.')
      p.check(!await p.has(p.t('profile.onlyHere')), 'offers what was chosen already')
      await p.click(p.t('common.import'))
      await p.gone(p.t('import.title'))
      await p.called('ImportTunnel', 2)
    },
  },
  'import: fails, and works the second time': {
    scenario: { importAll: [{ err: away }, 'ok'] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.shows(away)
      await p.click(p.t('common.tryAgain'))
      await p.gone(away)
      await p.called('ImportSharedTunnel', 2)
      await onePage(p, 'ImportSharedTunnel')
      await p.called('ImportTunnel', 0)
    },
  },
  'import: turned off meanwhile': {
    scenario: { importAll: [{ err: importsOff, off: true }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.shows(importsOff)
      await p.gone(p.t('profile.onAll'))
      await p.hides(p.t('profile.onlyHere'))
      p.check(await p.blocked(p.t('common.import')), 'import is still possible')
    },
  },
  'import: a file with a mistake': {
    scenario: { importAll: [{ err: broken }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.shows('([Peer] AllowedIPs)')
      await p.hides('parse config')
      p.check(!await p.has(p.t('profile.onlyHere')), 'offers this device for it')
    },
  },
  'import: signed out': {
    scenario: { signedIn: false },
    async run(p) {
      await p.fillImport()
      await sleep(200)
      await p.hides(p.t('profile.onAll'))
      await p.click(p.t('common.import'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
    },
  },
  'import: without a server': {
    scenario: { signedIn: false, standalone: true },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
      await p.openList()
      await p.shows(p.t('profile.onlyHere'))
      await p.neverShowed(p.t('profile.onAll'))
      await p.neverShowed(p.t('profile.share'))
    },
  },
  'import: the sign-in ends before the button is pressed': {
    async run(p) {
      await p.fillImport()
      await p.shows(p.t('profile.onAll'))
      await p.signInEnds()
      await p.closeSignIn()
      await p.shows(p.t('app.sessionExpired'))
      p.check(await p.blocked(p.t('common.import')), 'would be stored here without a word')
      p.check(await p.inSight(p.t('profile.onlyHere')), 'the way out is out of sight')
      await p.click(p.t('profile.onlyHere'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
      await p.called('ImportSharedTunnel', 0)
    },
  },
  'import: the sign-in ends, and it was to stay here': {
    async run(p) {
      await p.fillImport()
      await p.pick(p.t('profile.onlyHere'))
      await p.signInEnds()
      await p.closeSignIn()
      await p.click(p.t('common.import'))
      await p.calledWith('ImportTunnel', 'Home', config.trim())
    },
  },
  'import: the sign-in ends while it runs': {
    scenario: { slow: 1200, importAll: [{ err: `Your session expired. Please sign in again. ${mayStay}` }] },
    async run(p) {
      await p.fillImport()
      await p.click(p.t('common.import'))
      await p.called('ImportSharedTunnel', 1)
      await p.signInEnds()
      await p.closeSignIn()
      p.check(!await p.has(p.t('profile.onlyHere')), 'a second import can be started next to it')
      await p.shows(mayStay)
      p.check(await p.blocked(p.t('common.import')), 'would be stored here without a word')
      await p.click(p.t('profile.onlyHere'))
      await p.called('ImportTunnel', 1)
    },
  },
  'import: a file with a mistake after the sign-in has ended': {
    scenario: { importHere: [{ err: broken }, 'ok'] },
    async run(p) {
      await p.fillImport()
      await p.shows(p.t('profile.onAll'))
      await p.signInEnds()
      await p.closeSignIn()
      await p.click(p.t('profile.onlyHere'))
      await p.shows('([Peer] AllowedIPs)')
      p.check(!await p.has(p.t('profile.onlyHere')), 'offers what can only fail again')
      await p.type('textarea', `${config}# corrected`)
      await p.gone('([Peer] AllowedIPs)')
      await p.click(p.t('profile.onlyHere'))
      await p.calledWith('ImportTunnel', 'Home', `${config}# corrected`)
    },
  },
}

const ticked = `document.querySelector('form input[type=checkbox]').checked`

const passwords = {
  'password: seen and deleted': {
    scenario: { openvpn: true, saved: true },
    async run(p) {
      await p.openList()
      await p.shows(p.t('ovpn.savedHere'))
      await p.picture('row')
      await p.click(p.t('ovpn.forget'))
      await p.shows(p.t('ovpn.forgetConfirm', { name: 'Accounting' }))
      await p.shows(p.t('ovpn.forgetDesc'))
      await p.picture('question')
      await p.click(p.t('common.cancel'))
      await p.called('ForgetOpenVPNPassword', 0)
      await p.click(p.t('ovpn.forget'))
      await p.click(p.t('common.delete'))
      await p.calledWith('ForgetOpenVPNPassword', 'o1')
      await p.gone(p.t('ovpn.savedHere'))
      await p.shows('Accounting')
      await p.called('DeleteLocalOpenVPNProfile', 0)
    },
  },
  'password: could not be deleted': {
    scenario: { openvpn: true, saved: true, forget: [{ err: 'Access is denied.' }] },
    async run(p) {
      await p.openList()
      await p.click(p.t('ovpn.forget'))
      await p.click(p.t('common.delete'))
      await p.toast('Access is denied.')
      await p.shows(p.t('ovpn.savedHere'))
    },
  },
  'password: remembered from now on': {
    scenario: { openvpn: true, saved: false },
    async run(p) {
      await p.openList()
      await p.shows('Accounting')
      await p.hides(p.t('ovpn.savedHere'))
      await p.click(p.t('common.connect'))
      await p.shows(p.t('ovpn.remember'))
      p.check(!await p.evaluate(ticked), 'remembers without being asked')
      await p.pick(p.t('ovpn.remember'))
      await p.click(p.t('common.connect'))
      await p.shows(p.t('ovpn.savedHere'))
      await p.click(p.t('common.connect')) // the profile's own again
      await p.shows(p.t('ovpn.remember'))
      p.check(await p.evaluate(ticked), 'the form does not know that it is saved')
      await p.click(p.t('common.connect'))
      await p.called('ManagedConnectOpenVPN', 2)
      await p.called('ForgetOpenVPNPassword', 0)
    },
  },
  'password: the form is open again before the list knows of it': {
    scenario: { openvpn: true, saved: false, slowProfiles: 600 },
    async run(p) {
      await p.openList()
      await p.click(p.t('common.connect'))
      await p.pick(p.t('ovpn.remember'))
      await p.click(p.t('common.connect'))
      await p.gone(p.t('ovpn.remember'))
      await p.click(p.t('common.connect')) // the profile's own again
      await p.hides(p.t('ovpn.savedHere'), 'the list knows already')
      await p.shows(p.t('ovpn.savedHere'))
      p.check(await p.evaluate(ticked), 'the form does not know that it is saved')
      await p.click(p.t('common.connect'))
      await p.called('ManagedConnectOpenVPN', 2)
      await p.called('ForgetOpenVPNPassword', 0)
    },
  },
  'password: no longer remembered': {
    scenario: { openvpn: true, saved: true, connectOpenVPN: [{ err: 'The service is not running.' }, 'ok'] },
    async run(p) {
      await p.openList()
      await p.click(p.t('common.connect'))
      await p.shows(p.t('ovpn.remember'))
      await p.pick(p.t('ovpn.remember'))
      await p.picture('form')
      await p.click(p.t('common.connect'))
      await p.shows('The service is not running.')
      await p.called('ForgetOpenVPNPassword', 0) // needed to try again
      await p.click(p.t('common.connect'))
      await p.calledWith('ForgetOpenVPNPassword', 'o1')
      await p.gone(p.t('ovpn.savedHere'))
      const order = await p.evaluate(`window.__calls.map(c => c[0]).filter(c => /ConnectOpenVPN|ForgetOpenVPN/.test(c)).join()`)
      p.check(order === 'ManagedConnectOpenVPN,ManagedConnectOpenVPN,ForgetOpenVPNPassword', order)
    },
  },
}

const uninstalling = {
  'uninstall: what was imported stays, or goes too': {
    scenario: { uninstall: [{ err: 'The uninstall was cancelled. Nothing was removed.' }] },
    async run(p) {
      const kept = `document.querySelector('[role=dialog] input[type=checkbox]').checked`
      await p.clickInTopBar(p.t('common.settings'))
      await p.click(p.t('settings.uninstallApp'))
      await p.shows(p.t('wizard.keepData'))
      p.check(await p.evaluate(kept), 'would delete the tunnels without being asked to')
      await p.picture('question')
      await p.click(p.t('settings.confirmUninstall'))
      await p.calledWith('UninstallApp', true)
      await p.shows('The uninstall was cancelled. Nothing was removed.')
      await p.pick(p.t('wizard.keepData'))
      await p.click(p.t('settings.confirmUninstall'))
      await p.calledWith('UninstallApp', false)
      await p.shows('The uninstall was cancelled. Nothing was removed.')
      await p.click(p.t('common.cancel'))
      await p.click(p.t('settings.uninstallApp'))
      p.check(await p.evaluate(kept), 'still would delete them the next time')
    },
  },
}

const list = {
  'list: where each profile is': {
    scenario: { tunnels: several, openvpn: true, servers: true },
    async run(p) {
      await p.openList()
      await p.shows('Accounting')
      await p.scrollDown()
      await p.picture('list')
      const rows = await p.rows()
      const names = rows.map(row => row.split(' | ')[0]).join()
      p.check(names === 'Office,Home,Office lab,Summer house,Workshop with a rather long name,Accounting', `order: ${names}`)
      const [all, here, share] = ['profile.onAll', 'profile.onlyHere', 'profile.share'].map(key => p.t(key))
      for (const [name, has, hasNot] of [
        ['Office lab', [all], [here, share]],
        ['Summer house', [all], [here, share]],
        ['Home', [here, share], [all]],
        ['Accounting', [here], [all, share]],
        ['Office |', [], [all, here, share]],
      ]) {
        const row = rows.find(row => row.startsWith(name))
        p.check(has.every(text => row.includes(text)) && !hasNot.some(text => row.includes(text)), row)
      }
      const bins = await p.evaluate(`[...document.querySelectorAll('button')].filter(b => b.getAttribute('aria-label') === ${JSON.stringify(p.t('common.delete'))}).length`)
      p.check(bins === 4, `${bins} can be deleted: not the connected one, nor the server`)
    },
  },
  'list: share': {
    scenario: { tunnels: [home], share: [{ err: away }, 'ok'] },
    async run(p) {
      await p.openList()
      await p.click(p.t('profile.share'))
      await p.shows(p.t('profile.serverCopy'))
      await p.shows(p.t('profile.oneAtATime'))
      p.check(await p.has(p.t('common.cancel')), 'no way back')
      await p.called('ShareTunnel', 0)
      await p.click(p.t('profile.share'))
      await p.shows(away)
      await p.picture('failed')
      await p.click(p.t('common.tryAgain'))
      await p.called('ShareTunnel', 2)
      const mark = await onePage(p, 'ShareTunnel')
      await p.calledWith('ShareTunnel', mark, 'b')
      await p.gone(p.t('profile.serverCopy'))
      await p.shows(p.t('profile.onAll'))
      await p.gone(p.t('profile.onlyHere'))
      await p.called('KeepOnlyHere', 0)
    },
  },
  'list: sharing fails, and it stays only here': {
    scenario: { tunnels: [home], share: [{ err: `${away} ${mayStay}` }], keepOnlyHere: [{ err: mayStay }] },
    async run(p) {
      await p.openList()
      await p.click(p.t('profile.share'))
      await p.click(p.t('profile.share'))
      await p.shows(mayStay)
      p.check(!await p.has(p.t('common.cancel')), 'what happens to the copy on the server when cancelled?')
      await p.click(p.t('profile.onlyHere'))
      await p.gone(p.t('profile.serverCopy'))
      await p.called('KeepOnlyHere', 1)
      await p.calledWith('KeepOnlyHere', await onePage(p, 'ShareTunnel', 'KeepOnlyHere'), 'b')
      await p.toast(mayStay)
      await p.shows(p.t('profile.share'))
    },
  },
  'list: delete a shared profile': {
    scenario: { tunnels: [lab, home], delete: [{ err: away }, 'ok'] },
    async run(p) {
      await p.openList()
      await p.askToDelete('Office lab')
      await p.shows(p.t('profile.deleteShared'))
      await p.called('DeleteTunnel', 0)
      await p.click(p.t('common.delete'))
      await p.shows(away)
      await p.shows('Office lab')
      await p.click(p.t('common.tryAgain'))
      await p.calledWith('DeleteTunnel', 'uconf:1')
      await p.gone('Office lab')
      await p.shows('Home')
    },
  },
  'list: delete a profile of this device': {
    scenario: { tunnels: [lab, home] },
    async run(p) {
      await p.openList()
      await p.askToDelete('Home')
      await p.shows(p.t('profile.deleteLocal'))
      await p.hides(p.t('profile.deleteShared'))
      await p.click(p.t('common.cancel'))
      await p.gone(p.t('profile.deleteLocal'))
      await p.called('DeleteTunnel', 0)
    },
  },
  'list: connecting fails': {
    scenario: { tunnels: [lab], connect: [{ err: oldAndroid }] },
    async run(p) {
      await p.openList()
      await p.click(p.t('common.connect'))
      await p.toast(oldAndroid)
    },
  },
  'main view: connecting fails': {
    scenario: { tunnels: [lab], connect: [{ err: oldAndroid }] },
    async run(p) {
      await p.click(p.t('common.connect'))
      await p.toast(oldAndroid)
    },
  },
}

const refreshing = {
  'refresh: when the window or the list comes to the front': {
    scenario: { tunnels: [home] },
    async run(p) {
      await sleep(300)
      await p.called('ManagedCheckServerNow', 0)
      await p.evaluate(`window.dispatchEvent(new Event('focus'))`)
      await p.called('ManagedCheckServerNow', 1)
      await p.openList()
      await p.called('ManagedCheckServerNow', 2)
      await p.addOnServer('uconf:9', 'From the phone')
      await p.shows('From the phone')
    },
  },
  'refresh: not when signed out': {
    scenario: { signedIn: false },
    async run(p) {
      await sleep(300)
      await p.evaluate(`window.dispatchEvent(new Event('focus'))`)
      await sleep(200)
      await p.called('ManagedCheckServerNow', 0)
    },
  },
  "refresh: an older list doesn't replace a newer one": {
    scenario: { tunnels: [home] },
    async run(p) {
      await p.openList()
      await p.shows('Home')
      await p.evaluate('void (window.__state.slowList = 1500)')
      await p.emit('servers.changed')
      await sleep(100)
      await p.addOnServer('uconf:9', 'From the phone')
      await p.shows('From the phone')
      await sleep(1700)
      p.check((await p.text()).includes('From the phone'), 'the older answer replaced it')
    },
  },
  "refresh: an older list doesn't undo a change made here": {
    scenario: { tunnels: [home, ['c', 'Cottage']] },
    async run(p) {
      const olderList = async () => {
        await p.evaluate('void (window.__state.slowList = 900)')
        await p.emit('servers.changed')
      }
      await p.openList()
      await p.shows('Cottage')
      await olderList()
      await p.askToDelete('Cottage')
      await p.click(p.t('common.delete'))
      await p.gone('Cottage')
      await sleep(1000)
      await p.hides('Cottage', 'deleted, and back again')

      await olderList()
      await p.click(p.t('profile.share'))
      await p.shows(p.t('profile.serverCopy'))
      await p.click(p.t('profile.share'))
      await p.gone(p.t('profile.onlyHere'))
      await sleep(1000)
      await p.hides(p.t('profile.onlyHere'), 'shared, and back again')

      await p.key('Escape')
      await sleep(200)
      await p.fillImport()
      await p.pick(p.t('profile.onlyHere'))
      await p.type('[role=dialog] input:not([type])', 'New one')
      await olderList()
      await p.click(p.t('common.import'))
      await p.called('ImportTunnel', 1)
      await p.openList()
      await p.shows('New one')
      await sleep(700)
      p.check((await p.text()).includes('New one'), 'imported, and gone again')
    },
  },
}

const leaving = {
  'sign out': {
    scenario: { tunnels: [lab, home] },
    async run(p) {
      await p.openList()
      await p.shows('Office lab')
      await p.key('Escape')
      await p.clickInTopBar(p.t('common.more'))
      await p.click(p.t('topbar.signOutAs', { username: 'anna' }))
      await p.openList()
      await p.shows('Home')
      await p.hides('Office lab')
    },
  },
  'the sign-in runs out': {
    scenario: { tunnels: [['uconf:1', 'Office lab', 'connected'], ['uconf:2', 'Cottage']] },
    async run(p) {
      await p.shows('Office lab')
      await p.signInEnds()
      await p.shows(p.t('app.sessionExpired'))
      await sleep(300)
      p.check((await p.text()).includes('Office lab'), 'a running connection vanished')
      await p.shows(p.t('common.disconnect'))
    },
  },
  'someone else signs in': {
    scenario: { tunnels: [['uconf:1', 'Private of Anna', 'connected'], home] },
    async run(p) {
      await p.shows('Private of Anna')
      await p.signInEnds()
      await p.shows(p.t('app.sessionExpired'))
      await sleep(300)
      await p.type('[role=dialog] input:not([type=password])', 'ben')
      await p.type('[role=dialog] input[type=password]', 'x')
      await p.click(p.t('common.signIn'))
      await p.called('ManagedLogin', 1)
      await sleep(200) // the list is read every few seconds anyway
      await p.hides('Private of Anna')
    },
  },
  'another server': {
    scenario: { tunnels: [lab, home], servers: true },
    async run(p) {
      await p.openList()
      await p.shows('Office lab')
      await p.key('Escape')
      await p.clickInTopBar(p.t('common.settings'))
      await p.click(p.t('settings.rerunWizard'))
      await p.evaluate(`[...document.querySelectorAll('button')].find(b => b.innerText.includes(${JSON.stringify(p.t('wizard.managedDesc'))})).click()`)
      await p.shows(p.t('wizard.managementServerUrl'))
      await p.type('input', 'https://other.example.com')
      await p.click(p.t('common.continue'))
      await p.called('ManagedSaveServerURL', 1)
      await p.shows(p.t('wizard.registerDevice'))
      await p.clickInTopBar(p.t('common.close')) // and goes no further
      await p.openList()
      await p.shows('Home')
      const rows = (await p.rows()).map(row => row.split(' | ')[0]).join()
      p.check(rows === 'Home', `shows what is on the old server: ${rows}`)
    },
  },
  'the device was removed on the server': {
    scenario: { tunnels: [lab, home] },
    async run(p) {
      await p.evaluate(`void (window.__state.signedIn = false, window.__state.tunnels = window.__state.tunnels.filter(t => t.id === 'b'), window.__calls.length = 0)`)
      await p.emit('installation_revoked')
      await p.called('ListTunnels', 1) // for the ones that stay
    },
  },
  'a connected profile was deleted on another device': {
    scenario: { tunnels: [['uconf:1', 'Office lab', 'connected']] },
    async run(p) {
      await p.shows(p.t('common.disconnect'))
      await p.evaluate('void (window.__state.tunnels = [])')
      await p.emit('wgprofile.lost', { name: 'Office lab', reason: 'the profile was deleted, so the connection was ended' })
      await p.toast('Office lab: the profile was deleted, so the connection was ended')
      await p.emit('wgprofile.lost', { reason: '“Office lab” has changed on the server.' }) // stored again there
      await p.toast('“Office lab” has changed on the server.')
      await p.hides('undefined')
    },
  },
}

// In every language, because the texts are of different length: nothing the person has
// to choose from is below the edge. The smallest window is 800 x 580, and on Windows
// about 40 of that is the title bar.
const looks = {}
for (const lang of Object.keys(texts)) {
  for (const size of [[800, 580], [784, 541], [960, 621], [784, 601]]) {
    looks[`looks: import, ${lang}, ${size.join(' x ')}`] = {
      scenario: { lang, size },
      async run(p) {
        const spaceBelow = () => p.evaluate(`(() => {
          const edge = document.querySelector('[role=dialog] .overflow-y-auto').getBoundingClientRect().bottom
          return [...document.querySelectorAll('fieldset label')].map(l => Math.round(edge - l.getBoundingClientRect().bottom))
        })()`)
        await p.fillImport()
        await sleep(400)
        const all = await spaceBelow()
        await p.picture('all')
        await p.pick(p.t('profile.onlyHere'))
        await sleep(100)
        const here = await spaceBelow()
        await p.picture('here')
        p.check(all.length === 2 && [...all, ...here].every(space => space >= 0), `a choice is below the edge: ${all} and ${here}`)
      },
    }
  }
  looks[`looks: list and questions, ${lang}`] = {
    scenario: { lang, size: [784, 541], tunnels: several, openvpn: true, saved: true },
    async run(p) {
      await p.openList()
      await p.shows('Accounting')
      await p.scrollDown()
      await p.picture('list')
      await p.askToDelete('Office lab')
      await p.shows(p.t('profile.deleteShared'))
      await p.picture('delete')
      const inside = `(() => { const r = [...document.querySelectorAll('[role=dialog]')].at(-1).lastElementChild.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight })()`
      p.check(await p.evaluate(inside), 'the question before deleting is larger than the window')
      await p.click(p.t('common.cancel'))
      await p.click(p.t('profile.share'))
      await p.shows(p.t('profile.serverCopy'))
      await p.picture('share')
      p.check(await p.evaluate(inside), 'the question before sharing is larger than the window')
      await p.click(p.t('common.cancel'))
      await p.click(p.t('ovpn.forget'))
      await p.shows(p.t('ovpn.forgetDesc'))
      await p.picture('password')
      p.check(await p.evaluate(inside), 'the question before deleting a password is larger than the window')
    },
  }
}

export const cases = { ...importing, ...list, ...passwords, ...uninstalling, ...refreshing, ...leaving, ...looks }
