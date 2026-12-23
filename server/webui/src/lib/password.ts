// Random passwords for the generator. Uses the browser's cryptographic random
// source, and rejection sampling so every character is equally likely.

export interface PasswordOptions {
  length: number
  upper: boolean
  lower: boolean
  digits: boolean
  symbols: boolean
  minDigits: number
  minSymbols: number
  avoidAmbiguous: boolean
}

export const DEFAULT_PASSWORD_OPTIONS: PasswordOptions = {
  length: 20, upper: true, lower: true, digits: true, symbols: true,
  minDigits: 1, minSymbols: 1, avoidAmbiguous: true,
}

export const MIN_LENGTH = 8
export const MAX_LENGTH = 128

const SETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  digits: '0123456789',
  symbols: '!@#$%^&*-_=+?',
}
// Characters easily mistaken for one another when read or typed.
const AMBIGUOUS = /[O0oIl1|]/g

function randomIndex(n: number): number {
  const limit = Math.floor(0x100000000 / n) * n
  const buf = new Uint32Array(1)
  for (;;) {
    crypto.getRandomValues(buf)
    if (buf[0] < limit) return buf[0] % n
  }
}

function pick(chars: string): string {
  return chars[randomIndex(chars.length)]
}

/** Returns a password, or throws with a message when the options can't be met. */
export function generatePassword(o: PasswordOptions): string {
  const clean = (s: string) => (o.avoidAmbiguous ? s.replace(AMBIGUOUS, '') : s)
  const sets = {
    upper: o.upper ? clean(SETS.upper) : '',
    lower: o.lower ? clean(SETS.lower) : '',
    digits: o.digits ? clean(SETS.digits) : '',
    symbols: o.symbols ? SETS.symbols : '',
  }
  const all = sets.upper + sets.lower + sets.digits + sets.symbols
  if (!all) throw new Error('Choose at least one kind of character.')
  const length = Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.floor(o.length) || MIN_LENGTH))
  const minDigits = o.digits ? Math.max(0, Math.floor(o.minDigits) || 0) : 0
  const minSymbols = o.symbols ? Math.max(0, Math.floor(o.minSymbols) || 0) : 0
  // At least one of every chosen kind, and the minimums.
  const required: string[] = []
  if (sets.upper) required.push(pick(sets.upper))
  if (sets.lower) required.push(pick(sets.lower))
  for (let i = 0; i < Math.max(minDigits, sets.digits ? 1 : 0); i++) required.push(pick(sets.digits))
  for (let i = 0; i < Math.max(minSymbols, sets.symbols ? 1 : 0); i++) required.push(pick(sets.symbols))
  if (required.length > length) throw new Error('The minimums don\'t fit in that length.')
  const chars = [...required]
  while (chars.length < length) chars.push(pick(all))
  // Shuffle so the required characters aren't at the start.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1)
    ;[chars[i], chars[j]] = [chars[j], chars[i]]
  }
  return chars.join('')
}
