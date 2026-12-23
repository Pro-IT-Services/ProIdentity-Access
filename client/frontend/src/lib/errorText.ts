/**
 * The text to show for a failed call. Wails passes a failed Go call as an Error
 * (as plain text up to 2.12), and String() of an Error starts with "Error: ".
 * fallback is for a failure without a text of its own.
 */
export function errorText(e: unknown, fallback = ''): string {
  const text = String((e as { message?: unknown } | null | undefined)?.message ?? e ?? '')
  return text.replace(/^Error:\s*/, '') || fallback
}
