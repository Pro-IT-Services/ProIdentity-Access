// The password typed at sign-in, handed to the account setup page so it can
// replace a temporary password without asking for it again. Memory only, and
// taken once.
let signInPassword: string | null = null

export function handOverSignInPassword(password: string) {
  signInPassword = password || null
}

export function takeSignInPassword(): string | null {
  const p = signInPassword
  signInPassword = null
  return p
}
