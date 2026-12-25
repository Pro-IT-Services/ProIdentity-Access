// Run with: node --test src/lib/sharedProfiles.test.ts (in frontend; Node 22.18 or later)
import test from 'node:test'
import assert from 'node:assert/strict'
import { afterFailedImport, byName, canShare, canStoreForAll, choiceLost, importErrorText, isShared, newPage, tellHere, withProfile } from './sharedProfiles.ts'

const signedIn = { logged_in: true, allow_personal_import: true }
const signedOut = { logged_in: false, allow_personal_import: true }
const turnedOff = { logged_in: true, allow_personal_import: false }

test('the choice is there only when signed in and imports are allowed', () => {
  assert.equal(canStoreForAll(signedIn), true)
  assert.equal(canStoreForAll({ logged_in: true }), true) // a server that doesn't say
  assert.equal(canStoreForAll(signedOut), false)
  assert.equal(canStoreForAll(turnedOff), false)
})

test('only a profile of this device that is not in use can be shared', () => {
  const local = { id: 'a1', status: 'disconnected' }
  assert.equal(canShare(local, signedIn), true)
  assert.equal(canShare({ ...local, status: 'error' }, signedIn), true)
  assert.equal(canShare({ ...local, status: 'connected' }, signedIn), false)
  assert.equal(canShare({ ...local, status: 'connecting' }, signedIn), false)
  assert.equal(canShare({ ...local, id: 'uconf:1' }, signedIn), false)
  assert.equal(canShare(local, signedOut), false)
  assert.equal(canShare(local, turnedOff), false)
  assert.equal(isShared('uconf:1'), true)
  assert.equal(isShared('a1'), false)
})

test('after a failed import nothing is decided for the person', () => {
  const away = new Error("Can't reach vpn.example.com.")
  assert.deepEqual(afterFailedImport(away, signedIn), { tryAgain: true, onlyHere: true })
  // Signed out meanwhile: "try again" would store it here without saying so.
  assert.deepEqual(afterFailedImport(new Error('auth invalid'), signedOut), { tryAgain: false, onlyHere: true })
  assert.deepEqual(afterFailedImport(new Error('turned off'), turnedOff), { tryAgain: false, onlyHere: false })
  assert.deepEqual(afterFailedImport('parse config: line 2', signedIn), { tryAgain: true, onlyHere: false })
})

test('the choice is not taken back in silence when the sign-in ends', () => {
  assert.equal(choiceLost(true, true, signedOut), true)
  assert.equal(choiceLost(true, false, signedOut), false) // it was to stay here anyway
  assert.equal(choiceLost(false, true, signedOut), false) // signed out from the start: nothing was asked
  assert.equal(choiceLost(true, true, signedIn), false)
  assert.equal(choiceLost(true, true, turnedOff), false) // the Go side refuses, and says why
})

test('a file with a mistake in it is told without the mark of the Go side', () => {
  assert.equal(importErrorText(new Error('parse config: It needs a [Peer] section.')), 'It needs a [Peer] section.')
  assert.equal(importErrorText("Can't reach vpn.example.com."), "Can't reach vpn.example.com.")
})

test('the end of the sign-in is told in one place', () => {
  assert.equal(tellHere(new Error('auth invalid')), false)
  assert.equal(tellHere(new Error('not logged in')), false)
  assert.equal(tellHere(new Error('This profile was deleted.')), true)
})

test('a profile the server already had is not listed twice', () => {
  const list = [{ id: 'uconf:1', status: 'connected' }]
  assert.deepEqual(withProfile(list, { id: 'uconf:1', status: 'disconnected' }), list)
  assert.deepEqual(withProfile(list, { id: 'uconf:2', status: 'disconnected' }).map(p => p.id), ['uconf:1', 'uconf:2'])
})

test('no page can delete what another one has sent', () => {
  assert.notEqual(newPage(), newPage())
})

test('profiles are sorted by name, and always the same way', () => {
  const list = [{ id: 'uconf:2', name: 'Office' }, { id: 'a', name: 'home' }, { id: 'uconf:1', name: 'Office' }]
  const want = ['a', 'uconf:1', 'uconf:2']
  assert.deepEqual([...list].sort(byName).map(p => p.id), want)
  assert.deepEqual([...list].reverse().sort(byName).map(p => p.id), want)
})
