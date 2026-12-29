import type { ElementType, ReactNode } from 'react'

/** One more page of the panel, with its place in the navigation. */
export interface RemotePage {
  path: string
  group: string
  label: string
  icon: ElementType
  element: ReactNode
}

/**
 * Pages of a part that normal builds don't have: none. See '@remote' in vite.config.ts.
 * user is '' while nobody is signed in.
 */
export function useRemotePages(_user: string): RemotePage[] {
  return []
}

/** What that part says below the ProIdentity API key. It asks again when saved changes. */
export function ApiKeyNote(_: { saved: boolean }): ReactNode {
  return null
}
