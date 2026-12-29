# Test keys. Not secret, not for releases.

Everything here is public on purpose, also the private halves in `keys.json`. A program accepts these keys only when it was built with the tag `relsigtest`. A release stops if a finished program contains one of them.

| File | Contents |
|---|---|
| `keys.json` | Four pairs: `release`, `offline`, and `next-release` and `next-offline` that replace them |
| `app.txt`, `app.sig` | Text of an app for `windows-amd64`, signed with `release` |
| `server.txt`, `server.sig` | Text of a server package for `linux-amd64`, signed with `release` |
| `server-next.sig` | `server.txt` signed with `next-release`, with list of keys number 1 by `offline`. Good for a program that knows `release` and `offline` |
| `server-withdrawn.sig` | `server.txt` signed with `release`, with the same list. Refused: withdrawn key |
| `server-unknown.sig` | `server.txt` signed with `next-release`, with a list by `next-offline`. Refused: unknown key |
| `server-damaged.sig` | `server-next.sig` with one wrong bit in the ML-DSA signature of the list. A program built with Go before 1.27 can't see that and keeps the list |

The files are made by the test itself, always the same bytes: `RELSIG_WRITE=1 go test -run TestFiles ./relsig` with Go 1.27. Changing them means changing the format that released programs check.
