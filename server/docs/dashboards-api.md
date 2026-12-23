# Dashboards API (apps)

Server branch `feature/dashboards`. Admins build dashboards in the web panel and assign them to
people directly or through roles. Tiles can also belong to a VPN resource or a bundle: people who
reach that resource or bundle see its tiles in a section of their dashboard.

**A person with no dashboard assigned gets an empty list, and the app shows no dashboard at all**
(no tab, no menu entry, nothing).

## `GET /api/v1/dashboards`

Usual device encryption and Bearer token. Refused with `403 setup_required` during account setup,
like other routes.

```json
{
  "dashboards": [
    {
      "id": "uuid", "name": "Company", "description": "optional",
      "items": [ <item>, ... ],
      "sections": [
        { "type": "bundle",   "id": "uuid", "name": "Finance", "items": [ <item>, ... ] },
        { "type": "resource", "id": "uuid", "name": "ERP",     "items": [ <item>, ... ] }
      ]
    }
  ],
  "images":  { "<image id>": "data:image/png;base64,..." },
  "servers": { "<server id>": "Office VPN" },
  "version": "3f2a9c0d1b2e4f56"
}
```

- `dashboards` is ordered as the admin set it. With more than one, show a switcher (tabs, a menu,
  a segmented control); remember the last one chosen.
- `items` are shown in order, then `sections` (each with its name as a heading, bundles first, then
  resources, each alphabetical). A dashboard's `sections` may be empty.
- `version` changes whenever anything in the reply changes: refresh when the dashboard is opened,
  when the app comes to the foreground, and every few minutes while it's visible; skip re-rendering
  if `version` is the same. Cache the last reply to show it offline (marked as possibly out of date).

### Item

```json
{ "id": "uuid", "kind": "link", "title": "Intranet", "description": "optional",
  "url": "https://intranet.example.com", "icon": "globe", "image_id": "uuid", "color": "blue",
  "needs_vpn": true, "server_ids": ["uuid"] }
```

Fields that don't apply are left out.

| kind | shows | on tap |
|---|---|---|
| `heading` | `title` as a section heading inside the item list | nothing |
| `text` | `title` (optional, bold) and `description` as a short note | nothing |
| `link` | a tile: picture, `title`, `description` (one or two lines) | open `url` in the system browser (or mail/phone app for `mailto:`/`tel:`) |
| `launch` | a tile like `link` | desktop: open `url` with the OS (see below); phones: show it as not available on this device (greyed, with a short note) |

- **Picture:** `image_id` -> the data URL in `images` (PNG or JPEG, up to 512x512; show it in the
  tile's icon square, aspect-fit). Otherwise `icon`: a name from the built-in set below, drawn in
  `color`. Neither: a default icon (`link` for links, `monitor` for launchers).
- **Colors:** `blue`, `green`, `amber`, `red`, `violet`, `slate`, `teal`, `pink`, or empty (use the
  app's accent color). Pick shades that work in light and dark themes.
- **Needs VPN:** when `needs_vpn` is true and none of the `server_ids` is connected, tapping the
  tile first asks "Connect to <server name> first?" (`servers[id]` gives the name) and offers to
  connect (with several, let the person pick; with an empty list, say they have no server for it).
  After connecting, open the tile. If one of them is already connected, open it directly. Show a small
  lock/VPN badge on such tiles.
- **Launch targets** (`kind: launch`, desktop only): a network share `\\server\share`, a full path
  to a program or file (`C:\...` or `/Applications/...`), or an app link whose scheme is one of
  `rdp ms-rd ssh sftp vnc smb afp ms-teams msteams zoommtg zoomus webex slack sip sips ms-word
  ms-excel ms-powerpoint onenote` (the server refuses others; apps must refuse others too, e.g.
  `search-ms:`, `ms-msdt:`, `file:`). Open it with the OS default handler only
  (Windows: ShellExecute "open" without arguments; macOS: `open <target>`), never through a shell.
  The first time a person opens a given launch tile, ask them to confirm, showing the exact target
  ("This opens: \\\\files\\public. Continue?"), and remember the answer per item id and target.
  Only admins who may change the server's settings can create launchers.
  Apps check again before opening, with the server's rules:
  - only the plain `\\server\share` form of a share. Any other pair of leading slashes (`//`, `\/`,
    `/\`) and device paths (`\\?\`, `\\.\`) are refused;
  - Windows paths open only on Windows and `/` paths only on macOS/Linux; no `:` after the drive
    (alternate data streams);
  - no scripts, shortcuts or installers: `.hta .js .jse .vbs .vbe .wsf .wsh .wsc .ps1 .psm1 .bat
    .cmd .scr .pif .com .lnk .url .scf .msi .msp .cpl .reg .inf .msc .library-ms
    .searchconnector-ms .settingcontent-ms .appref-ms .application .jar .chm .xll .iqy .slk
    .diagcab .appx .msix .appinstaller .command .tool .workflow .terminal .scpt .scptd
    .applescript .action .fileloc .inetloc .webloc .afploc .ftploc .prefpane .saver .osax
    .mobileconfig .jnlp`, ignoring trailing dots and spaces. The same goes for the decoded path
    of an `smb:` or `afp:` address, which also may not lead to a program (`.app`, `.pkg`, `.exe`
    and so on) and must have the plain form `smb://server/share/folder`, without `?`, `#`, `\`,
    `.` or `..` parts;
  - no control, format (bidi, zero-width) or line-separator characters in any target or link, so
    the confirmation shows exactly what opens.
- `mailto:` links may fill in only `subject`, `body`, `cc` and `bcc`; the server refuses others
  (some mail programs honour `attach=`).
- Links are opened outside the app (system browser), never inside a web view of the app.

### Built-in icons

`globe link mail calendar file-text folder database server monitor terminal shield lock key users
user bar-chart book help-circle settings cloud phone message-square video printer wifi home building
briefcase clipboard credit-card shopping-cart wrench code git-branch hard-drive camera map bell star
headphones`

The names are lucide's (web and desktop use lucide directly). Android: closest Material icon;
iOS: closest SF Symbol. An unknown name falls back to the default icon (newer servers may add icons).

## Layout guidance

- Tiles in a responsive grid (desktop: 3-4 per row; phone: 2 per row, or a list on narrow screens),
  each at least 44pt/48dp tall, with the picture, title and up to two lines of description.
- Headings start a new group; notes span the full width.
- Empty dashboard (no items, no sections): "Nothing here yet."
- Where to put it: desktop, a "Dashboard" entry next to the connections, only when the list isn't
  empty; phones, a tab or a home-screen section, only when the list isn't empty.
