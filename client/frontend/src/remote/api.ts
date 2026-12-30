/** What the page asks the Go side: client/internal/remote, whose comments explain it. */
import { errorText } from '../lib/errorText'

export interface State { show: '' | 'setup' | 'confirm' | 'ready' | 'compare' | 'changed'; server: string; code: string; running?: boolean; end?: boolean
  own?: boolean /* this person may add this computer, also without any right */; none?: boolean /* the server has said that this person has no right here, or none any more */; docker?: boolean
  file_here?: boolean /* the recovery file lies on this same computer */
  permit?: Permit /* only for whoever manages access */; domain?: string /* what the page proposes for the request */ }

/** The free permit of the server. ends: within 30 days. over: it has ended, and counts for 30 more days. bad: the server shows one that doesn't count. */
export interface Permit { state: 'none' | 'good' | 'ends' | 'over' | 'bad'; until: number; company: string; domain: string /* '': the server has only an IP address */ }

/** What root types on the server. It never comes from the server, which only says whether it runs in Docker. */
export const confirmLine = (code: string, docker?: boolean) => `sudo ${docker ? 'docker exec proidentity-server /app/proidentity' : 'proidentity'} remote confirm ${code}`

export interface Device {
  id: string
  ok: boolean // somebody has confirmed it as the server shows it. Otherwise nothing goes on
  name: string
  group: string
  group_id: string
  computer: string
  system: string
  connected: boolean
  last_seen: number
  terminal: boolean // this person may open one
  screen: boolean // may see and control it
  see: boolean // may see it
  watch: boolean
  windows: boolean // it has a screen, and the others have a terminal
  mac: boolean
  page?: boolean // may open its web page
  desktop?: boolean // may open a Remote Desktop, and it is switched on there
  vnc?: boolean
  target?: Target // it has no program of ours, and another device reaches it
  critical?: number // so many others have to agree to each connection
  alone?: boolean // this person may open critical devices without them
  until?: number // the end of an access for a limited time, if there is only that
  ask?: string[] // the kinds that this person has no right to, and could ask for
  kinds?: string[] // only for whoever may confirm changes: all that others can get there for a limited time
  code?: string // nobody has compared this one yet
  gone?: boolean // somebody has taken the agent away there
  outside?: boolean // it is connected from outside the company's network
  way?: '' | 'local' | 'vpn' | 'outside' // how it is connected now, as it says itself
  blocked?: boolean // it reaches the server, but its network blocks the tunnel
  shut?: number // the server's private port, if only that one is out of its reach and computers outside are switched off
  scanner?: boolean // it checks files for everybody, and nobody can do anything else with it
  approval?: Record<string, string[]> // for these kinds each connection of this person needs somebody's yes, and who can say it. []: nobody is left
  rules_wait?: boolean // what comes only from a rule doesn't work there yet, because its agent has to update itself first
  rules?: Rule[]; rule_kinds?: string[] // only for whoever may confirm changes: the rules of this machine, and all that one can give there
}

/** Somebody whom a rule names. id: 'person:' or 'role:' and the ID. by_code: this one, or somebody in the role, has only the code from the phone for a yes. */
export interface Party { id: string; name: string; role: boolean; by_code: boolean }
/** What somebody may do on one machine alone. ask: each connection needs the yes of one of these. nobody: none of them can say it now, so nobody
 *  connects by it. already: for whom it changes nothing or less than it says, because a right for group, or without one another rule, gives these kinds without approval. */
export interface Rule { id: string; who: Party; kinds: string[]; ask: boolean; yes: Party[]; nobody: boolean; already: { who: string; kinds: string[]; group: string }[] }
/** What the person chooses. who and yes: as in Party.id. */
export interface NewRule { who: string; kinds: string[]; ask: boolean; yes: string[] }

/** found: somebody has looked there, so it can be opened. password: its terminal takes no key file. */
export interface Target { through: string; through_id: string; address: string; at: string; web: number[]; ssh: number; rdp: number; vnc: number; found: boolean; password: boolean; mine?: boolean /* nobody has looked there yet, and this app can */ }
/** What the person types. id '': a new one. */
export interface NewTarget { id: string; through: string; name: string; group: string; new_group: string; address: string; web: number[]; ssh: number; rdp: number; vnc: number }
/** What was found there. plain: a page without encryption. */
export interface Seen { web: boolean; ssh: boolean; rdp: boolean; vnc: boolean; plain: boolean; old: boolean; at: string; same: string; like: string; hidden: number }

/** apart: why it isn't among those that can be let in at once. group_id: of its installer. */
export interface WaitingDevice { code: string; computer: string; system: string; address: string; user?: string; asked: number; apart?: '' | 'one' | 'group' | 'name' | 'lost' | 'scanner'; group_id?: string; scanner?: boolean /* it wants to check files for everybody */ }
/** A computer that has come with an installer. outside: from outside the local network and the VPN. */
export interface Newcomer { id: string; code: string; name: string; user: string; system: string; address: string; asked: number; outside: boolean
  no_local?: boolean /* the server has only a public address, so nobody can say from where it comes */; proven?: boolean /* it has come with an installer that this app has made */ }
export interface Arrived { group_id: string; group: string; list: Newcomer[] }
/** list and groups: as in Access, from the same list as the devices. */
export interface Devices { list: number; groups: Group[]; devices: Device[]; arrived?: Arrived[]; waiting: WaitingDevice[]; nobody_outside?: boolean /* no computer has ever come through the tunnel */ }

/** works: a further computer can come with it. group '': it is gone. */
export interface Installer { id: string; group: string; by: string; until: number; computers: number; used: number; stopped: boolean; own: boolean; outside?: boolean; works: boolean }
/** Computers outside the network: what the router forwards. lacks: what somebody has to do on the server first. */
export interface Outside { on: boolean; address: string; port: number; to: string; last?: number; ready: boolean; lacks?: string }
/** The ways to give it out. */
/** local_only: without a permit they carry only the server's local addresses. */
export interface InstallerLines { version: string; name: string; script: string; arguments: string; unix: string; local_only?: boolean }

/** signed: the device has signed it itself. late: it gets no updates although there are some. back: this version hasn't worked there. */
export interface Version { id: string; name: string; version: string; signed: boolean; old: boolean; trying: boolean; back: string; crashed: boolean; late: boolean }
/** problem: why the server gives out no agent. moved: two people have signed address. unheard: these don't know that yet. */
export interface Updates { list: number; version: string; problem: string; detail: string; state: '' | 'testing' | 'stopped' | 'wide'; stopped: string; no_news: boolean; devices: Version[]; address: string; moved: boolean; unheard: string[] }

export interface Own { server: string; code: string; known: boolean }

/** A security key, or a phone: then without model. */
export interface Key { id: string; model: string; code: string; not_compared?: boolean /* a phone whose code nobody has compared */; here?: boolean /* a computer: this one */ }
/** One line of the list of security keys that work. */
export interface KeyKind { name: string; connection: string; firmware: string }
/** Somebody whose codes don't count, because they come from another phone than before. code: for root on the server. */
export interface NewPhone { person: string; username: string; code: string; me: boolean }
/** A security key or a phone that waits for somebody who confirms it. */
export interface NewKey { person: string; username: string; name: string; computer: string; model: string; code: string; before: boolean; several?: boolean /* more than one waits for this person */; phone?: boolean; reset?: boolean /* a phone that came after a reset of the ProIdentity account */; root?: boolean /* somebody has typed its code on the server, for the second person who may confirm */; by_code?: boolean /* a computer, model is its name: this person confirms with the code from the phone */ }
/** screen: sees and controls. see: only sees. direct: one of the two, and the person there isn't asked.
 *  web: the web pages of devices without a program of ours. desktop: Remote Desktop, and VNC.
 *  copy_to, copy_from: files to the device and from it, with a terminal, a controlled screen or a Remote Desktop. */
export interface Grant { group: string; terminal: boolean; watch: boolean; screen: boolean; see: boolean; direct: boolean; web: boolean; desktop: boolean; copy_to: boolean; copy_from: boolean }
export interface Rights { manages: boolean; recordings: boolean; alone?: boolean; groups: Grant[] }
/** An access of somebody that ends by itself. device: as in Device.id. */
export interface Limited { device: string; name: string; kinds: string[]; until: number }
export interface Person extends Rights { id: string; username: string; name: string; me: boolean; keys: Key[]; computers?: Key[]; phones?: Key[]; limited?: Limited[] }
/** Somebody has a security key, or confirms with the code from the phone. */
export const signs = (p: { keys: Key[]; computers?: Key[] }) => p.keys.length + (p.computers?.length ?? 0) > 0
/** without: members who have no security key yet, so nothing is confirmed for them. */
export interface Role extends Rights { id: string; name: string; people: string[]; without?: string[] }
/** unscanned: files that no scanner could check may be copied, with a note, the critical devices too. A threat never. */
export interface Group { id: string; name: string; unscanned?: boolean }

/** One thing that a change does: Fact in server/remote/access/facts.go. more: somebody gets it, otherwise it goes. */
export interface Effect {
  what: string; more: boolean; who?: string; role?: boolean; name?: string; was?: string; group?: string; was_group?: string
  address?: string; opens?: string[]; through?: string; code?: string; kinds?: string[]; until?: number; others?: number; was_others?: number
  not_compared?: boolean // a new device whose code nobody has compared
  proven?: boolean // nobody had to: the app of whoever proposes it has checked that it came with its installer
  ask?: boolean; yes?: { who: string; role?: boolean }[] // of a rule: each connection needs the yes of one of these
}
/** already: who has kinds on name already without approval, by the right for group, or without one by another rule. nobody-can-agree: then nobody can say yes for who on name.
 *  without-yes: until then who needs no yes of these people for kinds there. agrees: who can say yes from now on when others connect to name.
 *  unseen: the server doesn't show the device with the code name, so nobody here can tell whether its rules still ask for a yes. */
export interface Warning { what: 'one-left' | 'few-left' | 'no-viewer-left' | 'together' | 'same-address' | 'same-critical' | 'same-certificate' | 'hidden' | 'already' | 'nobody-can-agree' | 'without-yes' | 'agrees' | 'unseen'; name: string; others: number; left: number; who?: string; kinds?: string[]; group?: string; yes?: Party[]; until?: number }
/** A change that nobody has signed yet, as the person sees it. Sign takes exactly this one. id '': there is nothing to change.
 *  others: so many people have to agree after this one, and who could. 0: it counts at once. again: with one admin the same person looks at it
 *  once more after the touch. It is the number of the list then, and of the change in it, for AnswerChange. */
export interface Draft { id: string; facts: Effect[]; warnings: Warning[]; others: number; who: string[]; again?: number }

/** A change that stands in the list and waits. by: who has signed it, the first one has proposed it. can: this person can
 *  agree. part: not everything of it can be shown here. */
export interface Waits { number: number; by: string[]; since: number; facts: Effect[]; others: number; who: string[]; can: boolean; mine: boolean; part: boolean
  newcomers?: Newcomer[] /* the computers in it that came with an installer */ }
/** Somebody's connection needs the yes of this person. late: then nobody can agree any more. critical: because the device is a critical one, otherwise by a
 *  rule. direct: nobody at the PC is asked then. by: how this person can say yes here. []: with nothing that counts there. */
export interface Connects extends Approve { id: string; name: string; late: number; critical: boolean; direct: boolean; by: Other[] }
/** Somebody asks for access. device: as in Device.id, on: its name. */
export interface Wants { id: string; username: string; name: string; device: string; on: string; kinds: string[]; hours: number; why: string; asked: number; mine: boolean }
/** who: usernames, or nobody: the recovery file. of: whose change was refused, or the critical device that this one looks like. part: there is more that has no words here. */
export interface Alert { id: string; at: number; kind: string; who?: string[]; of?: string; device?: string; version?: string; facts?: Effect[]; part?: boolean; seen: boolean }
/** problem: why something of it may be missing. new_key: recordings need a new key. advice: two people would be safer than one admin. */
export interface News { changes: Waits[]; connections: Connects[]; limited: Wants[]; new_key: boolean; advice?: boolean; alerts: Alert[]; problem: string }

/** Who may do what, from the list that the app has checked itself. */
export interface Access {
  /** Its number. Every change gives back the one that was on the screen: if there is a newer list meanwhile, nothing is signed. */
  list: number
  server: string
  registered: boolean; manage: boolean; agrees?: boolean /* a rule asks for this person's yes */; recordings: boolean; phone: boolean; colleague: boolean; older: boolean; docker?: boolean
  keys: Key[]; own: string; next: boolean
  codes?: boolean // the company lets people confirm with the code from the phone
  code?: boolean // this person does so on this computer
  computers?: Key[] // all of this person's
  joins?: { name: string; address: string } // a further one has proven itself with the characters that this app shows
  joining?: boolean // this computer is such a further one, and waits for the first one
  new_phones?: NewPhone[]
  further?: string // code of a further key that waits for a second person
  two?: boolean // there was a second person who may confirm
  one_admin?: boolean // the company has chosen: each who may confirm changes does it alone
  confirm?: number // so many may confirm now
  critical?: number // so many devices need others who agree
  quiet?: boolean // nobody is told who watches live
  checked?: boolean // a scanner has to look at copied files first
  scanners?: number
  news?: News
  foreign?: boolean // a key waits in this person's name that this app hasn't registered
  phones?: Key[]
  add_phone?: boolean // the server can ask phones
  own_phone?: OwnPhone // waits
  older_here?: boolean // this app doesn't know these steps either
  older_on?: string; older_by?: string[] // with older: which device knows newer steps, and who has signed them
  waiting: NewKey[]; people: Person[]; roles: Role[]; groups: Group[]
}

/** What a phone shows, in the same words, always in English. */
export interface OnPhone { title: string; fields: { label: string; value: string }[] }
export type OwnPhone = NewKey

export interface Someone { id: string; username: string; name: string }
export interface Known { people: Someone[]; roles: Role[] }

/** before: the session that has ended in the same tab. What broke off with it can go on. */
export interface Login { user: string; key_file: string; passphrase: string; phone: boolean; cols: number; rows: number; before: string; why: string; files?: boolean /* also the rights to copy files that need somebody's yes */ }

/** The other thing with which this person could approve the same. */
export type Other = 'key' | 'phone' | 'code'
/** What somebody approves. phone: what the phone shows; none with a security key. through: the device that
 *  reaches it, if it has no program of ours. */
export interface Approve { device: string; through?: string; username: string; computer: string; kind: string; copy_to?: boolean; copy_from?: boolean; until: number; phone?: OnPhone; other?: Other; code?: boolean /* with the 6 digits from the phone */
  /** If others have to agree: why, and how many. waits: they are asked now. */
  why?: string; others?: number; waits?: { agreed: string[]; who: string[]; until: number }
}

/** A place on a device: an entry of a folder that is shown, or with -1 the folder itself, or so many
 *  folders above it. path is only what the person has typed. list 0: the person's own folder. A PC has its drives above everything: ['C:', 'Users']. */
export interface At { list: number; entry: number; up?: number; path?: string }
/** Names are escaped already. An entry is meant by its place in the list. ok: it can be copied. */
export interface Entry { name: string; kind: 'file' | 'folder' | 'link' | 'other'; size: number; time: number; mode: string; ok: boolean }
export interface Folder { number: number; parts: string[]; entries: Entry[]; full: boolean }
/** On a PC: the point where somebody has dropped files. Otherwise they come like with Ctrl+V. */
export interface Where extends At { drop?: boolean; monitor?: number; x?: number; y?: number }

/** One line in the list of what is copied: see Copy in copies.go. */
export interface CopyLine {
  id: string
  to: boolean
  names: string[] | null
  more: number
  folder: string
  path: string
  files: number
  of: number
  bytes: number
  total: number
  left: number
  state: 'waits' | 'runs' | 'asks' | 'done' | 'stopped'
  same: string[] | null
  waits: number
  how: string
  why: string
  detail: string
  again: boolean
  /** What a scanner does with the files now. password: CopyPassword answers for the file locked. */
  check?: '' | 'waits' | 'checks' | 'password'
  checked?: number // bytes, of total
  locked?: string
  tries?: number
  /** Afterwards. '': there is no scanner, so nobody has looked. found: the files that aren't clean, a threat first. */
  scan?: '' | 'clean' | 'threat' | 'unchecked'
  found?: Found[] | null
  others?: number
  makers?: { name: string; by: string }[] | null
}
/** word: the name of the threat, or why it couldn't be checked: 'scan.…' in the texts. */
export interface Found { name: string; result: 'threat' | 'unchecked'; word: string }

/** why: it doesn't work, in the words of the texts, or 'silent'. newer: there has been this ClamAV for a month. */
export interface Scanner { id: string; name: string; connected: boolean; copies: number; why: string; signatures: number; engine: string; newer: string; eset?: string /* its version, if ESET checks beside ClamAV */ }

export interface Monitor { width: number; height: number; primary: boolean }
/** What a screen shows, or why it shows nothing now. prompt: Windows asks for an administrator. */
export interface ScreenState { now: 'asking' | 'open' | 'paused' | 'locked'; monitor: number; monitors: Monitor[] | null; prompt: boolean }
/** A part of a change on the screen: see tiles.ts. data: base64. */
export interface Picture { number: number; monitor: number; width: number; height: number; first: boolean; last: boolean; data: string }

/** One thing that somebody does with a screen. What isn't there is 0, '' or false. A desktop has 'size' and
 *  'locks', and its keys go by their place (code), see DesktopHands. */
export interface Act {
  do: 'move' | 'button' | 'wheel' | 'across' | 'key' | 'char' | 'attention' | 'let-go' | 'paste' | 'copy' | 'show' | 'size' | 'locks'
  monitor?: number; x?: number; y?: number; code?: number; down?: boolean; key?: string; text?: string; hidden?: boolean
}

/** A key of a combination like Windows + E or Alt + Tab, from the app and past the browser. 'out': the person wants to leave the
 *  picture. 'over': nothing of it is held any more. key: as Windows numbers it. held: places of the others that are held. */
export interface Combo { session: string; do: 'down' | 'up' | 'out' | 'over'; key: number; place: number; held: number[] | null }

/** The place for a desktop, in points of the screen, and how large letters are here, in percent. */
export interface Room { width: number; height: number; scale: number }

export interface Step {
  do: 'approve' | 'approved' | 'password' | 'login' | 'ready' | 'output' | 'size' | 'watched' | 'state' | 'pictures' | 'copied' | 'end'
  approve?: Approve
  output?: string // base64
  cols?: number // with 'size', only while watching
  rows?: number
  watchers?: string[] // with 'watched': who sees this session now. None: nobody
  state?: ScreenState
  pictures?: Picture[]
  text?: string // with 'copied': none, if there was no text
  folders?: boolean // with 'ready': a Remote Desktop whose folders can be seen
  why?: string // with 'end', and with 'copied' if there is a text that can't come
  code?: number
  detail?: string
  other?: Other // with 'end': nothing was approved
}

/** One line of the list of all running connections. */
export interface Running {
  id: string
  kind: string // 'terminal', 'screen', 'screen-view', 'web', 'desktop', 'vnc' or 'watch'
  name: string
  through?: string
  username: string
  computer: string
  since: number
  watchers: string[]
  gap: boolean
  mine: boolean
  watch: boolean // this person may
  asks?: string[] // each time somebody has to say yes to that, by a rule: one of these. []: nobody is left
}

export interface Recording {
  id: string
  ok: boolean // somebody has confirmed its device
  name: string
  through?: string // this one reaches it and has recorded it
  kind: string
  username: string
  computer: string
  began: number
  until: number
  size: number
  state: 'runs' | 'complete' | 'incomplete' | 'missing' | 'cleared'
  nothing?: string // nobody could see or do anything, and this is why it has ended
}

/** One device's own signed list of its sessions. made: when it has signed it, 0: there is none yet. old: more than a day ago. */
export interface DeviceList { name: string; made: number; old: boolean }

export interface Recordings { recordings: Recording[]; doubtful: string[]; lists: DeviceList[] }

/** A file that was copied, or something that was changed on the device. There are two of each: before it, and when it was over. */
export interface Fact { do: string; path: string; name: string; size: number; over: boolean; came: number; sum: string; why: string; result?: string; word?: string }
/** at: milliseconds since the beginning. */
export interface Mark { at: number; note: string; gap: number; from: number; to: number; file?: Fact }

export interface Opened {
  id: string
  kind: string
  device: string
  through?: string
  username: string
  computer: string
  differs: boolean
  began: number
  until: number
  complete: boolean
  problem: string
  marks: Mark[] // of an incomplete one they come while it plays
  more: number // so many lines are missing there: MoreMarks has them
  why?: string // of a critical device: what the person had said
}

/** gap: something is missing here, so a screen shows nothing until the next whole picture. */
export interface Shown { at: number; output?: string; cols?: number; rows?: number; picture?: Picture; gap?: boolean; mark?: Mark }

/** What somebody runs on a new device: one line for Linux and one for Windows, with the same code. eset: a scanner with ESET beside ClamAV, and
 *  nothing as long as that isn't offered. */
/** needs_permit: there is no line for a computer without a permit, because the server has no local place that answers. */
export interface Line { line: string; windows: string; scanner: string; eset?: string; until: number; local_only?: boolean; needs_permit?: boolean }

interface Service {
  State(): Promise<State>
  ServerCompared(code: string): Promise<void>
  AskPermit(company: string, domain: string): Promise<string>
  OpenPermit(): Promise<boolean>
  SetUp(group: string, oneAdmin: boolean, code: boolean): Promise<void>
  SaveRecoveryFile(): Promise<string>
  Finish(): Promise<void>
  ChooseRecoveryFile(): Promise<string>
  /** true: it lies somewhere else than on this computer now. */
  CopyRecoveryFile(): Promise<boolean>
  KeysThatWork(): Promise<KeyKind[]>
  RegisterComputer(): Promise<void>
  InviteComputer(): Promise<string>
  JoinComputer(typed: string): Promise<void>
  LetComputerIn(list: number): Promise<Draft>
  RemoveComputer(list: number, person: string, id: string): Promise<Draft>
  SetCodes(list: number, on: boolean): Promise<Draft>
  UseCode(code: boolean): Promise<void>
  ConfirmNewPhone(person: string): Promise<void>
  /** keep: IDs of the others who may still confirm. fresh: this person registers a new key, or with byCode this computer. If the file doesn't open the recordings,
   *  it ends with recordings-lost, unless lose says that they may stay closed. false: they do. */
  Recover(code: string, keep: string[], fresh: boolean, byCode: boolean, lose: boolean, oneAdmin: boolean): Promise<boolean>
  Access(): Promise<Access>
  RegisterKey(): Promise<void>
  /** Whatever changes something gives a draft. The page shows it, and Sign asks for the touch, or for the phone: then it gives
   *  back what the phone shows, and PhoneAnswers waits for it. */
  Sign(draft: string, onPhone: boolean): Promise<OnPhone | null>
  ConfirmOwn(list: number): Promise<Draft>
  AskColleague(): Promise<void>
  ForgetNewKey(): Promise<void>
  /** Ends what a security key or, beside the connections, the phone is just asked for. */
  CancelKey(): Promise<void>
  AddPhone(): Promise<OnPhone>
  ConfirmPhone(list: number, shown: NewKey, compared: boolean, give: Rights): Promise<Draft>
  ComparePhone(list: number, person: string, key: string, code: string): Promise<Draft>
  RemovePhone(list: number, person: string, key: string): Promise<Draft>
  PhoneAnswers(): Promise<void>
  PIN(pin: string): Promise<void>
  ConfirmKey(list: number, shown: NewKey, give: Rights): Promise<Draft>
  SetPerson(list: number, id: string, give: Rights): Promise<Draft>
  RemovePerson(list: number, id: string): Promise<Draft>
  RemoveKey(list: number, person: string, key: string): Promise<Draft>
  AnswerChange(list: number, number: number, yes: boolean): Promise<Draft>
  NewRecordingsKey(list: number): Promise<Draft>
  SetQuiet(list: number, quiet: boolean): Promise<Draft>
  SetOneAdmin(list: number, oneAdmin: boolean): Promise<Draft>
  /** The answer to News.advice. It doesn't come again. */
  KeepOneAdmin(): Promise<void>
  SetChecked(list: number, on: boolean): Promise<Draft>
  Scanners(): Promise<Scanner[]>
  SetCritical(list: number, device: string, others: number): Promise<Draft>
  GiveAccess(list: number, id: string): Promise<Draft>
  /** The same without a question. */
  GiveFor(list: number, person: string, device: string, kinds: string[], hours: number): Promise<Draft>
  EndLimited(list: number, person: string, device: string): Promise<Draft>
  /** No touch: a question gives nobody anything, and neither does a no. */
  AskAccess(device: string, kinds: string[], hours: number, why: string): Promise<void>
  RefuseAccess(id: string): Promise<void>
  RefuseConnection(id: string): Promise<void>
  /** One touch, for exactly the connection that was shown. */
  Agree(id: string): Promise<void>
  /** The same on this person's phone: gives back what that shows, and PhoneAnswers waits for it. A no there refuses the connection. */
  AgreeOnPhone(id: string): Promise<OnPhone>
  SeenAlerts(ids: string[]): Promise<void>
  Known(): Promise<Known>
  Invite(id: string): Promise<void>
  SetRole(list: number, shown: Role, groups: Grant[]): Promise<Draft>
  SetGroup(list: number, id: string, name: string, unscanned: boolean): Promise<Draft>
  Devices(): Promise<Devices>
  NewLine(): Promise<Line>
  LetIn(list: number, group: string, ids: string[]): Promise<Draft>
  /** The device with this code takes the place of the one with this ID. */
  ReplaceDevice(list: number, code: string, id: string): Promise<Draft>
  CompareDevice(list: number, id: string, code: string): Promise<Draft>
  Installers(): Promise<Installer[]>
  Outside(): Promise<Outside>
  NewInstaller(group: string, computers: number, days: number, own: boolean, outside: boolean): Promise<Installer>
  LetOutside(): Promise<void>
  StopInstaller(id: string): Promise<void>
  InstallerLines(id: string): Promise<InstallerLines>
  /** The path, or '' if the person has cancelled. */
  SaveInstaller(id: string): Promise<string>
  Updates(): Promise<Updates>
  /** goOn: only after one went back, with test group and hours. Otherwise to all at once. */
  UpdateNow(goOn: boolean): Promise<void>
  SetAddress(list: number, address: string): Promise<Draft>
  OwnComputer(): Promise<Own>
  AddOwn(code: string): Promise<void>
  AddDevice(list: number, code: string, name: string, group: string, newGroup: string): Promise<Draft>
  SetDevice(list: number, id: string, name: string, group: string, newGroup: string): Promise<Draft>
  RemoveDevice(list: number, id: string): Promise<Draft>
  SetTarget(list: number, target: NewTarget): Promise<Draft>
  /** old: the rule whose place it takes, or ''. */
  SetRule(list: number, device: string, old: string, rule: NewRule): Promise<Draft>
  RemoveRule(list: number, id: string): Promise<Draft>
  /** Once it stands in the list, in the app that has put it there (Target.mine). KeepTarget makes fast what was found. */
  LookThere(id: string): Promise<Seen>
  KeepTarget(id: string, old: boolean): Promise<void>
  ChooseKeyFile(): Promise<string>
  Connect(device: string, login: Login): Promise<string>
  Next(session: string): Promise<Step>
  Password(session: string, password: string): Promise<void>
  Input(session: string, keys: string): Promise<void>
  Resize(session: string, cols: number, rows: number): Promise<void>
  /** why, files: as in Login. */
  Screen(device: string, control: boolean, phone: boolean, before: string, why: string, files: boolean): Promise<string>
  /** The web page of a device, in a window of its own. words stand around it. */
  Page(device: string, light: boolean, words: Record<string, string>, phone: boolean, why: string): Promise<string>
  /** The same for VNC. */
  VNC(device: string, light: boolean, words: Record<string, string>, phone: boolean, why: string): Promise<string>
  Front(session: string): Promise<void>
  /** Remote Desktop. The step 'login' asks for LogIn, everything else is as with a screen. */
  Desktop(device: string, phone: boolean, before: string, why: string, files: boolean): Promise<string>
  LogIn(session: string, user: string, password: string, room: Room): Promise<void>
  Act(session: string, acts: Act[]): Promise<void>
  Seen(session: string, picture: number): Promise<void>
  /** Asks for the combinations that this computer keeps for itself, for the next two seconds, or gives them back. They come as Combo. */
  TakeCombos(session: string, on: boolean): Promise<void>
  Close(session: string): Promise<void>
  CloseAll(): Promise<void>
  /** Close, and what is copied there isn't shown any more either. */
  Forget(session: string): Promise<void>
  Folder(session: string, at: At): Promise<Folder>
  NewFolder(session: string, list: number, name: string): Promise<void>
  Rename(session: string, list: number, entry: number, name: string): Promise<void>
  Delete(session: string, list: number, entries: number[], forGood: boolean): Promise<void>
  /** '': it begins. 'none': there are no files. 'there': they lie in the PC's clipboard already. */
  ClipboardNumber(): Promise<number> // of what lies there now. Nobody reads it
  Put(session: string, from: 'dropped' | 'clipboard' | 'files' | 'folder', to: Where): Promise<'' | 'none' | 'there' | 'press'>
  Get(session: string, list: number, entries: number[], clipboard: boolean): Promise<void>
  Take(session: string): Promise<void>
  Drag(session: string, list: number, entries: number[]): Promise<void>
  CopyPassword(copy: string, password: string): Promise<void>
  CopyDo(copy: string, what: 'yes' | 'no' | 'cancel' | 'again' | 'remove' | 'clipboard' | 'show'): Promise<void>
  Place(): Promise<string>
  ChoosePlace(): Promise<string>
  Running(): Promise<Running[]>
  Watch(session: string, phone: boolean, why: string): Promise<string>
  End(session: string): Promise<void>
  Recordings(): Promise<Recordings>
  Open(session: string, reason: string): Promise<Opened>
  Play(player: string, at: number): Promise<void>
  Shown(player: string): Promise<Shown[]>
  /** First with 0, then with next, until that is 0. */
  MoreMarks(player: string, from: number): Promise<{ marks: Mark[]; next: number }>
  ClosePlayer(player: string): Promise<void>
}

/** Not the generated bindings, which would be part of every build. */
export const service = new Proxy({} as Service, {
  get: (_, name) => (...args: unknown[]) => (window as any).go.remote.Service[name](...args),
})

/** A failed call: the code is explained in texts.ts, the detail is for support. */
export interface Problem { code: string; detail: string }

export function problemOf(e: unknown): Problem {
  const [, code, detail] = errorText(e).match(/^([a-z-]+): ?(.*)$/s) ?? [null, 'error', errorText(e)]
  return { code: code ?? 'error', detail: detail ?? '' }
}

export function toBase64(bytes: Uint8Array): string {
  let s = ''
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(s)
}

export function fromBase64(s: string): Uint8Array<ArrayBuffer> {
  const text = atob(s), bytes = new Uint8Array(text.length)
  for (let i = 0; i < bytes.length; i++) bytes[i] = text.charCodeAt(i)
  return bytes
}

/** What a connection needs of others. critical: what that means there, in words. who: one of them has to say yes, by a rule. files: the same for copying, where the
 *  connection itself doesn't need that. []: nobody is left. */
export interface Needs { critical?: string; who?: string[]; files?: string[] }
export function needsOf(d: Device, kind: string): Needs {
  const a = d.approval ?? {}, copies = kind === 'desktop' || !d.target && (kind === 'terminal' || kind === 'screen')
  const more = copies ? ['copy-to', 'copy-from'].filter(k => a[k] && String(a[k]) !== String(a[kind])) : []
  return { who: a[kind], files: more.length ? [...new Set(more.flatMap(k => a[k]))] : undefined }
}

/** With these codes the whole page says something else, or closes: State knows what. */
export const stops = ['off', 'other-key', 'not-compared', 'not-allowed']

/** This person can only let in the second one yet, because the company has chosen two people. */
export const lonely = (a: Access) => !a.two && !a.one_admin
