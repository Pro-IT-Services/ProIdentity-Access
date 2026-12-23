import { isMac } from '../../lib/platform'

/**
 * Moves the window on macOS where nothing else at its top does: the page covers
 * the title bar there. Put it before the content, which then stays on top of it.
 */
export function WindowDragStrip() {
  return isMac ? <div aria-hidden="true" className="drag fixed inset-x-0 top-0 h-12" /> : null
}
