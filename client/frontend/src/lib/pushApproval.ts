import { errorText } from './errorText.ts'

/** Where an approval request stands, for the person to see. */
export type PushState =
  | { status: 'pending' | 'denied' | 'expired' }
  | { status: 'approved'; requestId: string }
  /** No request was sent, and this is why ('' when nothing says why). */
  | { status: 'unsent'; reason: string }

// The server drops a request two minutes after it was made.
const LIFETIME_MS = 120_000
const POLL_MS = 2000

const realClock = {
  now: () => Date.now(),
  sleep: (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms)),
}

/**
 * True when a call failed because the sign-in is over or the account must be set
 * up first. The Go side tells App.tsx so with an event, which opens what is
 * needed, so the caller only has to stop.
 */
export function signInEnded(e: unknown): boolean {
  return /^(auth invalid|device revoked|not logged in)$|setup_required/.test(errorText(e))
}

/**
 * Waits for the answer to an approval request; null once cancelled. A failed poll
 * says nothing about the request, so only the server's answer or the end of the
 * request's time ends the waiting.
 */
export async function waitForAnswer(
  poll: () => Promise<string>, cancelled: () => boolean, clock = realClock,
): Promise<'approved' | 'denied' | 'expired' | null> {
  const end = clock.now() + LIFETIME_MS
  for (;;) {
    await clock.sleep(POLL_MS)
    if (cancelled()) return null
    let status = ''
    try { status = await poll() } catch { /* ask again */ }
    if (cancelled()) return null
    if (status === 'approved' || status === 'denied' || status === 'expired') return status
    if (clock.now() >= end) return 'expired'
  }
}

/**
 * Asks for an approval while signed in, and waits for the answer. "ended": see
 * signInEnded; null once cancelled.
 */
export async function askPhone(
  create: () => Promise<{ request_id: string }>, poll: (requestId: string) => Promise<string>,
  cancelled: () => boolean, clock = realClock,
): Promise<PushState | { status: 'ended' } | null> {
  let requestId: string
  try {
    requestId = (await create()).request_id
  } catch (e) {
    if (cancelled()) return null
    return signInEnded(e) ? { status: 'ended' } : { status: 'unsent', reason: errorText(e) }
  }
  let ended = false
  const status = await waitForAnswer(async () => {
    try {
      return await poll(requestId)
    } catch (e) {
      ended = signInEnded(e)
      throw e
    }
  }, () => ended || cancelled(), clock)
  if (cancelled()) return null
  if (!status) return { status: 'ended' }
  return status === 'approved' ? { status, requestId } : { status }
}
