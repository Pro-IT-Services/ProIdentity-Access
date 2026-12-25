// Run with: node --test src/lib/pushApproval.test.ts (in frontend; Node 22.18 or later)
import test from 'node:test'
import assert from 'node:assert/strict'
import { askPhone, signInEnded, waitForAnswer } from './pushApproval.ts'

// A clock on which waiting takes no time.
function fakeClock() {
  let ms = 0
  return { now: () => ms, sleep: async (n: number) => { ms += n } }
}

// Answers the polls in turn (an Error is a failed poll), the last one again and again.
function polls(...answers: (string | Error)[]) {
  let asked = 0
  const poll = async () => {
    const a = answers[Math.min(asked++, answers.length - 1)]
    if (a instanceof Error) throw a
    return a
  }
  return Object.assign(poll, { asked: () => asked })
}

const sent = async () => ({ request_id: 'r1' })
const never = () => false
const hiccup = new Error('vpn.example.com has a problem right now (HTTP 502). Try again in a moment.')

test('a request that could not be sent did not expire: the reason is shown', async () => {
  const reason = "ProIdentity can't be reached right now. Use a code from your authenticator, or try again."
  const poll = polls('expired')
  for (const failure of [new Error(reason), reason]) { // Wails 2.13, 2.12
    assert.deepEqual(await askPhone(async () => { throw failure }, poll, never, fakeClock()), { status: 'unsent', reason })
  }
  // Without a reason the sheet has a text of its own.
  assert.deepEqual(await askPhone(async () => { throw new Error('') }, poll, never, fakeClock()), { status: 'unsent', reason: '' })
  assert.equal(poll.asked(), 0)
})

test('failed polls do not end the waiting', async () => {
  const poll = polls('pending', hiccup, hiccup, 'pending', 'approved')
  assert.deepEqual(await askPhone(sent, poll, never, fakeClock()), { status: 'approved', requestId: 'r1' })
  assert.equal(await waitForAnswer(polls(hiccup, 'denied'), never, fakeClock()), 'denied')
})

test('expired: the server says so, or the two minutes are over', async () => {
  const early = fakeClock()
  assert.deepEqual(await askPhone(sent, polls('pending', 'expired'), never, early), { status: 'expired' })
  assert.equal(early.now(), 4000)
  for (const last of ['pending', hiccup]) {
    const clock = fakeClock()
    assert.equal(await waitForAnswer(polls(last), never, clock), 'expired')
    assert.equal(clock.now(), 120_000)
  }
})

test('a sign-in that ended stops asking, and is not an answer about the request', async () => {
  for (const text of ['auth invalid', 'device revoked', 'not logged in', 'session creation failed: setup_required']) {
    const over = new Error(text)
    assert.ok(signInEnded(over), text)
    assert.deepEqual(await askPhone(async () => { throw over }, polls('pending'), never, fakeClock()), { status: 'ended' })
    const poll = polls('pending', over, 'approved')
    assert.deepEqual(await askPhone(sent, poll, never, fakeClock()), { status: 'ended' })
    assert.equal(poll.asked(), 2)
  }
  assert.ok(!signInEnded(hiccup))
})

// While signing in, the session that ended is an older one.
test('signing in goes on when an older sign-in ends', async () => {
  assert.equal(await waitForAnswer(polls(new Error('auth invalid'), 'approved'), never, fakeClock()), 'approved')
})

test('nothing comes back once cancelled', async () => {
  let cancelled = false
  const cancelling = (result: () => string) => async () => { cancelled = true; return result() }
  const isCancelled = () => cancelled
  assert.equal(await askPhone(sent, cancelling(() => 'approved'), isCancelled, fakeClock()), null)
  cancelled = false
  assert.equal(await askPhone(sent, cancelling(() => { throw hiccup }), isCancelled, fakeClock()), null)
  cancelled = false
  assert.equal(await askPhone(async () => { cancelled = true; throw hiccup }, polls('pending'), isCancelled, fakeClock()), null)
})
