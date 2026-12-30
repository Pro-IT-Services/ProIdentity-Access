import { useEffect, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'

/** A line that somebody needs elsewhere. */
export function CopyLine({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  useEffect(() => setCopied(false), [text])
  return (
    <div className="mt-1.5 flex items-start gap-2">
      <code className="min-w-0 flex-1 select-all break-all rounded-md border border-border bg-secondary/60 p-3 font-mono text-xs">{text}</code>
      <Button type="button" variant="outline" size="sm" onClick={() => navigator.clipboard.writeText(text).then(() => setCopied(true)).catch(() => {})}>
        {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}{copied ? 'Copied' : 'Copy'}
      </Button>
    </div>
  )
}
