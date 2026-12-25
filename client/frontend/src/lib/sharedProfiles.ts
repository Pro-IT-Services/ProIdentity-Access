import { errorText } from './errorText.ts'
import { signInEnded } from './pushApproval.ts'

// Imported WireGuard profiles are on all of the person's devices or only on this
// one. The server's docs/user-profiles-api.md has the rules, the same in all apps.

interface Settings { logged_in: boolean; allow_personal_import?: boolean }

/** On all of the person's devices, so stored on the server. */
export const isShared = (tunnelId: string) => tunnelId.startsWith('uconf:')

export const importsAllowed = (s: Settings) => s.allow_personal_import !== false

/** Whether an import can go to all devices. Otherwise it stays here and nothing is asked. */
export const canStoreForAll = (s: Settings) => s.logged_in && importsAllowed(s)

/** Whether a profile that is only here can be shared now. One in use isn't changed. */
export function canShare(profile: { id: string; status: string }, s: Settings): boolean {
  const inUse = profile.status === 'connected' || profile.status === 'connecting'
  return canStoreForAll(s) && !isShared(profile.id) && !inUse
}

/**
 * What is left after an import for all devices failed. It was stored nowhere, so
 * the person chooses again; settings are the ones after the failure. A file with
 * a mistake in it can't stay here either.
 */
export function afterFailedImport(e: unknown, s: Settings): { tryAgain: boolean; onlyHere: boolean } {
  return { tryAgain: canStoreForAll(s), onlyHere: importsAllowed(s) && !badFile.test(errorText(e)) }
}

/**
 * The sign-in ended after the person was asked, with "On all my devices" chosen.
 * Importing now would keep the profile only here without saying so.
 */
export const choiceLost = (asked: boolean, forAll: boolean, s: Settings) => asked && forAll && !s.logged_in

const badFile = /^parse config:\s*/

/** Why an import failed, for the person to read. */
export const importErrorText = (e: unknown) => errorText(e).replace(badFile, '')

let pages = 0

/** Names an import page or a question that is open. The copies it sends to the server are its own, see keepOnlyHere. */
export const newPage = () => `${Date.now()}-${++pages}`

/** The list with a profile that was just stored. The server can have had it already: then it stays as it is, maybe connected. */
export function withProfile<T extends { id: string }>(list: T[], profile: T): T[] {
  return list.some(p => p.id === profile.id) ? list : [...list, profile]
}

/** The list keeps its order: the service gives the profiles in a different one each time. */
export function byName(a: { id: string; name: string }, b: { id: string; name: string }): number {
  return a.name.localeCompare(b.name) || a.id.localeCompare(b.id)
}

/** A failure the person has to be told about here; App.tsx tells the others. */
export const tellHere = (e: unknown) => !signInEnded(e)
