import { create } from 'zustand'
import { errorText } from './errorText'
import { t } from '../i18n'

/** A server without a domain has made its certificate itself (internal/managed/owncert.go). */
export interface OwnCertificate { host: string; code: string; other: boolean }

/** The question that is open now, and what the person answers. */
export const useOwnCertificate = create<{ asks: (OwnCertificate & { answer: (same: boolean) => void }) | null }>(() => ({ asks: null }))

export function ownCertificateIn(e: unknown): OwnCertificate | null {
  const m = /^own-certificate (\S+) (\S+) (true|false)$/m.exec(errorText(e))
  return m && { host: m[1], code: m[2], other: m[3] === 'true' }
}

/** Runs call. If the server's certificate is one that nobody knows, the person compares its code, and call runs once more. */
export async function withOwnCertificate<T>(trust: (host: string, code: string) => Promise<void>, call: () => Promise<T>): Promise<T> {
  try {
    return await call()
  } catch (e) {
    const own = ownCertificateIn(e)
    if (!own) throw e
    const same = await new Promise<boolean>(answer => useOwnCertificate.setState({ asks: { ...own, answer } }))
    useOwnCertificate.setState({ asks: null })
    if (!same) throw new Error(t('cert.refused'))
    await trust(own.host, own.code)
    return call()
  }
}
