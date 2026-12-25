# Imported profiles on all of a person's devices

WireGuard profiles that a signed-in person imports are available on all of their devices. All apps follow the same rules, so a profile
imported on a phone opens on a computer and the reverse. Works with every server that has these calls (all released ones).

## Calls

All need a signed-in person. The key and the content are only given to the person's own registered devices.

| Call | Answer |
|---|---|
| `GET /api/v1/user/config-key` | `{"key": "<base64, 32 bytes>"}`, one key per person, made on the first call |
| `GET /api/v1/user/configs` | `[{"id", "name", "created_at"}]` |
| `POST /api/v1/user/configs` with `{"name", "encrypted_content"}` | `{"id"}`. 409 with a text for people: imports are turned off, or the limit is reached (50 profiles, 5 MB). 400: the name is empty or longer than 128 bytes, or the content is larger than 256 KB. At most 30 uploads a minute |
| `GET /api/v1/user/configs/{id}` | `{"id", "name", "encrypted_content"}`, 404 when it no longer exists. Servers up to 0.7.37 also answer 404 when reading failed (rule 18) |
| `DELETE /api/v1/user/configs/{id}` | Deletes it for all devices |

## Format of the content

`encrypted_content` is base64 of: 12 random bytes (nonce), then AES-256-GCM of the UTF-8 text of the profile with the person's key, then the 16-byte tag.
**No additional data.** This is what the desktop apps have always written.

**Old Android format.** Android up to 0.7.33 wrote base64 of the JSON text `{"ct": "<base64 of nonce, ciphertext, tag>"}` and used the phone's device ID as additional
data. Only that phone can open it.

- Whoever reads a profile first checks whether the bytes are a JSON object with exactly the text member `ct`. If not, it is the common format.
- **On the phone that wrote it,** the Android app stores it again: open it, upload it in the common format under the same name, download and open the new copy and compare it,
  and only then delete the old one. If anything fails, the old one stays and it is tried again later.
- **On every other device** the app says that the profile was stored by an older Android app and must be opened once in the updated app on that phone. Never "wrong key" or a technical error.

## Rules for the apps

1. **Importing while signed in:** the person chooses between "On all my devices" (preselected) and "Only on this device". The text says that the copy is stored encrypted on the
   organization's server, and that someone with full system rights on that server could read it, including the private key.
   Without a sign-in, or in the mode without a server, there is no choice: the profile stays on the device.
2. **Server not reachable or it refuses:** nothing is stored silently somewhere else. The app says why and offers "Only on this device" or another try. If imports are turned off by the administrator, there is no
   import at all, as today.
3. **List:** shared and local profiles stand together, and each shows whether it is on all devices or only on this one. The list is read again at sign-in, when the app comes to the front and when the person refreshes it.
4. **Connecting** fetches the content at that moment. It is kept in memory only, never written to disk and never logged.
5. **Sharing later:** a local profile can be shared with "Share with my devices". The local copy is deleted only after the shared one was downloaded, opened and compared. A profile that is in use isn't changed.
6. **Deleting** a shared profile says that it disappears from all devices. If it was deleted on another device, it disappears from the list, and a running connection of it is ended with a message.
7. **Signing out** ends a connection of a shared profile and removes it from the list. Local profiles stay and may go on running.
   When a sign-in only runs out, a running connection stays.
8. **One device at a time:** the same WireGuard key on two devices at once makes both connections drop again and again. The app says this where a profile is shared. It isn't enforced.
9. OpenVPN profiles that a person imports themselves stay on that computer for now.
10. **Checked before it is stored:** an import and a profile that is shared later both pass the same strict check of their text, also when an older version of the app stored the profile without it.
    A profile that fails stays on the device as it is and still connects there. Connecting doesn't use this check: a shared profile that an older app stored connects as before, if the WireGuard library takes it.
    Complete means the same in all apps (desktop: `internal/config/check.go`): `[Interface]` with a valid PrivateKey and at least one valid Address; at least one `[Peer]`, each with a valid PublicKey and at least one valid
    network in AllowedIPs. PresharedKey, Endpoint (host and port), MTU, ListenPort, DNS and PersistentKeepalive may be missing, but must be valid if they are there. The error names the place, never the value. A line that starts with `[` but isn't a section header is refused,
    because the peer that follows it would get lost.
    What is uploaded has only the lines that all apps know: `PostUp`, `Table` and the like are left out, because the library on Android refuses the whole file otherwise.
11. **Success means it can be opened:** after storing, for an import as well as for sharing later, the app fetches the key and the content again, opens it and compares it. Only then it says that the profile is
    on all devices. Reason: servers up to 0.7.37 can replace a person's key when two devices ask for it for the first time at the same moment, or when reading it fails.
    - The copy came back and differs from what was sent in that very upload, or it doesn't open with the fresh key: the app deletes it, because nobody can use it. A copy from an earlier try is never compared with
      a text that the person has changed since.
    - The copy **couldn't be checked** (no network, an error, the sign-in ended, the profile was connected meanwhile): the app **doesn't delete it**. Another device may already have found it, relied on it and deleted
      its own. The app says that a copy may be on the server, and offers "Try again" or "Only on this device".
    - "Try again" and every later sharing first look for a copy with the same name and the same text. If there is one, it is used, and no second one is stored. The apps write a profile in different ways, so "the same
      text" means: the opened copy, read and written again by this app, is equal to what this app would upload. The MTU 1420 and a number 0 count as no line.
    - "Only on this device" is the person's decision: the profile is stored here first, then the app deletes the copy that this import has made
      **of this very profile**: the same page and the same PrivateKey, also
      when the person has corrected the text in between. A copy of another file that was tried on the same page before stays, and the app says that a copy may be on the server. If that fails, it says that a copy is still on the server and is in the list.
12. **A key kept in memory can be out of date.** If a profile doesn't open with it, the app fetches the key again and tries once more. Only when the fresh key fails too, it says that the profile can't be opened.
13. **No answer to an upload** (timeout, lost connection, 5xx) doesn't mean that nothing was stored. The app reads the list again and looks for a new profile with that name and the same text, then goes on as in rule 11.
    If the server can't be asked, that is a copy that couldn't be checked.
14. **While a profile is being shared,** it can't be shared again, deleted or connected. Signing out doesn't wait for it: sharing stops, the local profile stays, and a copy that is already on the server is found
    again by the next sharing.
15. **An older answer never replaces a newer list.** What is missing in a complete list counts as deleted; an error or an unreadable answer doesn't.
16. **Someone else signs in** after a sign-in ran out, or the server's address is changed: a running connection of a shared profile ends and the old list is gone at once, also when the app was already signed out.
    Profiles that are only on this device stay in both cases. Only a reset that the person starts deletes them, and its question says so.
17. **The device was removed on the server:** shared profiles go, as when signing out. Profiles that are only on this device stay: they belong to the person, and there may be no other copy.
18. **404 for a profile that was on the list:** the app reads the list again before it says anything. The profile is only called deleted when a list that was read completely no longer has it. An older Android app may
    have moved it to a new ID meanwhile: if a profile with the same name is there now, the app shows the new list and doesn't say "deleted".
19. **Deleting reaches other devices when their app next asks the server.** While a shared profile is connected, the app reads the list with its regular check. The text for deleting says exactly that, and doesn't promise that a
    lost device disconnects at once: an app in the background may not ask for a long time. To lock out a lost device, its key has to be removed on the WireGuard server.
20. **The name isn't encrypted.** Administrators of the server see the names of stored profiles, the person and the time, never the content. The privacy texts and the README say so; the import page doesn't need to.
