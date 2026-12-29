import { useState } from 'react'
import { Button } from '../components/ui/Button'
import { cn } from '../lib/cn'
import { service, type Arrived, type Devices, type Newcomer } from './api'
import { AskChange } from './Changes'
import { clockDate } from './parts'
import { rt } from './texts'

/** So many at once, that a person can still look at them: papers.MostAtOnce. */
const MOST = 100

/** The new computers of one group. Those that fit are ticked, and one touch lets in all of them, once a second person has agreed. */
export function ArrivedList({ arrived: a, from, onDone }: { arrived: Arrived; from: Devices; onDone: () => void }) {
  const [changed, setChanged] = useState<Record<string, boolean>>({}) // by the person. Whoever comes meanwhile is ticked, if it is known that it comes from inside
  const [asking, setAsking] = useState<{ list: number; chosen: Newcomer[] } | null>(null)
  const ticked = (n: Newcomer) => changed[n.id] ?? !(n.outside || n.no_local)
  const all = a.list.filter(ticked), chosen = all.slice(0, MOST)
  return (
    <section aria-label={rt('arrivedFor', { group: a.group, n: a.list.length })} className="mb-5 rounded-lg border border-primary/40 bg-primary/10">
      <div className="flex items-center gap-4 px-4 py-3">
        <div className="min-w-0 flex-1"><h2 className="text-sm font-semibold">{rt('arrivedFor', { group: a.group, n: a.list.length })}</h2>
          <p className="mt-0.5 text-xs text-muted-foreground">{rt('arrivedText')}{all.length > MOST && ` ${rt('atMost', { n: MOST })}`}</p></div>
        <Button size="sm" disabled={!chosen.length} onClick={() => setAsking({ list: from.list, chosen })}>{rt('letIn', { n: chosen.length })}</Button>
      </div>
      <div className="max-h-80 overflow-y-auto border-t border-primary/20">
        <NewcomerTable list={a.list} ticked={ticked} onTick={(list, on) => setChanged(c => ({ ...c, ...Object.fromEntries(list.map(n => [n.id, on])) }))} />
      </div>
      {asking && <AskChange wide title={asking.chosen.length === 1 ? rt('letInOne', { name: asking.chosen[0].name }) : rt('letInTitle', { n: asking.chosen.length })} label={rt('letIn', { n: asking.chosen.length })} make={() => service.LetIn(asking.list, a.group_id, asking.chosen.map(n => n.id))}
        say={<div className="mt-1 max-h-60 overflow-y-auto rounded-md border border-border"><NewcomerTable list={asking.chosen} /></div>} onClose={() => setAsking(null)} onDone={() => { setAsking(null); onDone() }} />}
    </section>
  )
}

/** What each computer says about itself, and from where the server says that it asks. The second person sees the same. */
export function NewcomerTable({ list, ticked, onTick }: { list: Newcomer[]; ticked?: (n: Newcomer) => boolean; onTick?: (list: Newcomer[], on: boolean) => void }) {
  const box = 'w-4 h-4 accent-[hsl(var(--primary))] align-middle', near = list.filter(n => !n.outside)
  return (
    <table className="w-full text-left text-sm text-foreground">
      <thead><tr className="text-[11px] text-muted-foreground">
        {onTick && <th className="w-10 pl-4 py-2"><input type="checkbox" aria-label={rt('selectAll')} className={box} checked={near.length > 0 && near.every(n => ticked!(n))} onChange={e => onTick(near, e.target.checked)} /></th>}
        <th className={cn('py-2 font-medium', !onTick && 'pl-3')}>{rt('computer')}</th><th className="px-3 font-medium">{rt('signedIn')}</th><th className="px-3 font-medium">{rt('address')}</th><th className="px-3 font-medium">{rt('waitsSince')}</th>
      </tr></thead>
      <tbody className="divide-y divide-border">
        {list.map(n => (
          <tr key={n.id}>
            {onTick && <td className="pl-4 py-2"><input type="checkbox" aria-label={n.name} className={box} checked={ticked!(n)} onChange={e => onTick([n], e.target.checked)} /></td>}
            <td className={cn('py-2 font-medium break-all', !onTick && 'pl-3')}>{n.name}{n.proven && <span className="block break-normal text-[11px] font-normal text-success">{rt('proven')}</span>}</td>
            <td className={cn('px-3 break-all', !n.user && 'text-muted-foreground')}>{n.user || rt('nobodySignedIn')}</td>
            <td className="px-3 break-all">{n.address}{(n.outside || n.no_local) && <span className="block text-[11px] text-warning">{rt(n.outside ? 'outside' : 'noLocal')}</span>}</td>
            <td className="px-3 whitespace-nowrap text-xs text-muted-foreground">{clockDate(n.asked)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
