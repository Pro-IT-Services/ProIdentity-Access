import type { ElementType, ReactNode } from 'react'

/** One more view in the main navigation. */
export interface RemoteView {
  title: string
  icon: ElementType
  /** Has to stay in place while it isn't visible, so that its terminals go on. */
  page: (visible: boolean, onClose: () => void) => ReactNode
}

/**
 * What normal builds have instead of remote management: nothing. '@remote' is this file, or
 * remote/index.tsx in a build with PROIDENTITY_REMOTE=1 (vite.config.ts).
 * username is '' while nobody is signed in.
 */
export function useRemote(_username: string): RemoteView | null {
  return null
}
