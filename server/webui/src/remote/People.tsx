import { KeyRound } from 'lucide-react'
import { PageHeader } from '@/components/PageHeader'
import { Empty } from '@/components/Empty'
import { StatusPill } from '@/components/StatusPill'
import { TableCell, TableRow } from '@/components/ui/table'
import { remoteApi, type Right } from './api'
import { Frame, Problem, time, Two, useFresh } from './parts'

/** Who confirms with what, and who may use which devices. Only to look at. */
export default function People() {
  const [all, error] = useFresh(remoteApi.rights, false)
  return (
    <div className="p-6 max-w-7xl mx-auto" data-page="proidentity-remote-pages">
      <PageHeader title="People and rights" description={`To change something, open the Access app.${!all ? '' : all.one_admin ? ' One admin is enough for every change there.' : ' Whatever gives somebody something needs a second person there.'}`} />
      <Problem text={error} />
      {all?.people.length === 0 && <Empty icon={KeyRound} title="Nobody yet" hint="Remote management has to be set up first, in the Access app." />}
      {!!all?.people.length && (
        <>
          <h2 className="mb-3 text-sm font-semibold">People</h2>
          <p className="mb-3 text-sm text-muted-foreground">{all.codes ? 'People may also confirm with the code from the phone. That is less secure than a security key (YubiKey): a harmful program on such a computer could connect to all the others, too, and watch recordings.' : 'Only security keys (YubiKey) and the ProIdentity app count, not the code from the phone.'}</p>
          <Frame heads={['Person', 'Confirms with', 'Also may']}>
            {all.people.map(p => (
              <TableRow key={p.username}>
                <TableCell><Two first={p.username} second={p.name ?? ''} /></TableCell>
                <TableCell>
                  {[count(p.keys, 'security key'), count(p.phones, 'phone'), p.computers > 0 && `code from the phone (on ${count(p.computers, 'computer')})`].filter(Boolean).join(', ') || <span className="text-muted-foreground">None</span>}
                  {p.keys + p.phones + p.computers === 1 && p.manages && <span className="ml-2 text-xs text-muted-foreground">A second one is safer</span>}
                  {p.waiting > 0 && <StatusPill kind="warn" label="Waits to be confirmed" className="ml-2" />}
                </TableCell>
                <TableCell>{[p.manages && 'Change rights', p.recordings && 'See recordings', p.alone && 'Open critical devices without others'].filter(Boolean).join(', ') || <span className="text-muted-foreground">Nothing more</span>}</TableCell>
              </TableRow>
            ))}
          </Frame>
          <h2 className="mt-8 mb-3 text-sm font-semibold">Groups of devices</h2>
          <Frame heads={['Group', 'Devices', 'Terminal', 'Screen', 'Web pages', 'Remote desktop', 'Copy files', 'Watch others']}>
            {all.groups.map(g => (
              <TableRow key={g.name}>
                <TableCell className="font-medium">{g.name}</TableCell>
                <TableCell>{g.devices}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.use))}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.screen || r.screen_view), screen)}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.web))}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.desktop))}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.copy_to || r.copy_from), copies)}</TableCell>
                <TableCell>{names(g.rights.filter(r => r.watch))}</TableCell>
              </TableRow>
            ))}
          </Frame>
          {all.rules.length > 0 && (
            <>
              <h2 className="mt-8 mb-3 text-sm font-semibold">Rules for single devices</h2>
              <Frame heads={['Who', 'Device', 'May', 'Each connection needs the yes of']}>
                {all.rules.map((r, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-medium">{r.who}</TableCell>
                    <TableCell>{r.device}</TableCell>
                    <TableCell>{r.rights}</TableCell>
                    <TableCell>{r.ask.join(' or ') || 'nobody, no approval'}</TableCell>
                  </TableRow>
                ))}
              </Frame>
            </>
          )}
          {all.limited.length > 0 && (
            <>
              <h2 className="mt-8 mb-3 text-sm font-semibold">Access for a limited time</h2>
              <Frame heads={['Person', 'Device', 'May', 'Until']}>
                {all.limited.map(l => (
                  <TableRow key={l.username + l.device}>
                    <TableCell className="font-medium">{l.username}</TableCell>
                    <TableCell>{l.device}</TableCell>
                    <TableCell>{l.rights}</TableCell>
                    <TableCell>{time(l.until)}</TableCell>
                  </TableRow>
                ))}
              </Frame>
            </>
          )}
        </>
      )}
    </div>
  )
}

const count = (n: number, what: string) => (n === 0 ? '' : `${n} ${what}${n > 1 ? 's' : ''}`)

/** What somebody may do with the screen, if it isn't simply seeing and controlling after a question. */
const screen = (r: Right) => {
  const more = [!r.screen && 'only sees', r.direct && 'without asking'].filter(Boolean).join(', ')
  return more ? `${r.who} (${more})` : r.who
}

/** In which direction somebody may copy files, if it isn't both. */
const copies = (r: Right) => (r.copy_to && r.copy_from ? r.who : `${r.who} (only ${r.copy_to ? 'to' : 'from'} the device)`)

const names = (list: Right[], word = (r: Right) => r.who) => list.map(word).join(', ') || <span className="text-muted-foreground">Nobody</span>
