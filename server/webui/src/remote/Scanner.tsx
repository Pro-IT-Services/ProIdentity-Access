import { useState } from 'react'
import { StatusPill } from '@/components/StatusPill'
import { Button } from '@/components/ui/button'
import { remoteApi, type ScannerHere } from './api'
import { CopyLine } from '@/components/CopyLine'
import { Problem, useFresh } from './parts'

const PILL: Record<ScannerHere['state'], ['idle' | 'ok' | 'warn', string]> = {
  none: ['idle', 'Not on this server'],
  installs: ['idle', 'Is being installed'],
  waits: ['warn', 'Waits'],
  runs: ['ok', 'On'],
  failed: ['warn', 'Doesn\'t work'],
}

// MB of free memory. Below the first one the server refuses (scannerNeeds)
const LEAST = 2000
const ENOUGH = 2600

/** The scanner on the same machine as this server. All others are added in the Access app. */
export default function Scanner() {
  const [x, error, reload] = useFresh(remoteApi.scanner, true)
  const [line, setLine] = useState('')
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  if (!x) return null
  const install = async () => {
    setBusy(true)
    setProblem('')
    try {
      setLine((await remoteApi.installScanner()).line ?? '')
    } catch (e) {
      setProblem(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
      reload()
    }
  }
  const [kind, label] = PILL[x.state]
  const can = x.state === 'none' || x.state === 'failed'
  return (
    <section className="mt-6 rounded-xl border border-border bg-card p-5 text-sm">
      <div className="flex items-center gap-3">
        <h2 className="font-semibold">Scanner for copied files</h2>
        <StatusPill kind={kind} label={label} />
      </div>
      <div className="mt-3 empty:hidden"><Problem text={error || problem} /></div>
      {can && (
        <p className="mt-3 text-muted-foreground">
          It looks for threats in every file that somebody copies through remote management, before the file arrives.
        </p>
      )}
      {x.state === 'failed' && <p className="mt-3 font-medium break-words">{x.why}</p>}
      {x.state === 'installs' && <p className="mt-3">ClamAV and its signatures are loaded now. That takes a few minutes.</p>}
      {x.state === 'waits' && <p className="mt-3 font-medium">It is installed. The Access app shows it now: compare the code there, and let it in.</p>}
      {x.state === 'runs' && <p className="mt-3 text-muted-foreground">Everything else about it is in the Access app.</p>}
      {can && (
        <>
          <p className="mt-3">
            <span className="font-medium">A machine of its own is better:</span> checking needs about 3 GB of memory and much of the processor, and whoever breaks into this server then has the scanner, too.
            The Access app has the line for it: Remote management, Add a device, Scanner.
          </p>
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Button variant="outline" disabled={busy || x.memory < LEAST} onClick={install}>{x.docker ? 'Show the line for this server' : 'Install it on this server'}</Button>
            <span className={x.memory < ENOUGH ? 'text-warning' : 'text-muted-foreground'}>
              Free memory here: {(x.memory / 1000).toFixed(1)} GB{x.memory < LEAST ? '. That is too little: this server would run out of memory while a large file is checked' : x.memory < ENOUGH && ', so checking will be slow'}
            </span>
          </div>
        </>
      )}
      {line && <div className="mt-4"><span className="font-medium">Run this on the server, in its folder:</span><CopyLine text={line} /></div>}
    </section>
  )
}
