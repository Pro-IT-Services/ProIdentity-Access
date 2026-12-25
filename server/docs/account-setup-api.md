# Account setup API (servers that require 2FA)

Server branch `feature/required-2fa-setup`. When the admin setting `require_2fa` is on, an account
that isn't set up yet may sign in with its password, but that session can do nothing except set
itself up. All paths are under `/api/v1` and use the usual device encryption and Bearer token.

## When setup is needed

- `setup.password`: the password was set by an admin (new account, or an admin reset it). The person
  must choose their own.
- `setup.two_factor`: the account has no 2FA yet. `setup.method` says which kind:
  - `"totp"`: our own authenticator (any authenticator app: Google/Microsoft Authenticator, ...).
  - `"proidentity"`: the server uses ProIdentity sign-in approvals; the authenticator is the one
    in the **ProIdentity app**. No other kind is offered then.
- Accounts that existed before this feature count as set up. Nothing is asked when `require_2fa` is off.

## Sign-in

`POST /auth/login` works as before (password, then code or push when the account already has 2FA).
On success, when setup is pending, the reply also has:

```json
{ "token": "...", "user_id": "...", "username": "...", "is_admin": false, "totp_enabled": false,
  "setup_required": true,
  "setup": { "password": true, "two_factor": true, "method": "totp" } }
```

Keep the token; open the setup wizard instead of the normal app.

## Every other call

Until setup is done, any authenticated route except the ones below answers:

```
403 {"error":"Finish setting up your account first.","code":"setup_required",
     "setup":{"password":false,"two_factor":true,"method":"proidentity"}}
```

Clients should treat this like the sign-in flag: open the wizard (don't sign out). Since 0.7.37
an account that was signed in when the admin switched `require_2fa` on, or whose 2FA or password an
admin reset, gets `401 {"error":"invalid token"}` instead: its sign-ins end, and the wizard follows
the next sign-in.

Allowed during setup: `GET /auth/me`, `GET /auth/setup`, `POST /auth/logout`,
`POST /auth/change-password`, `POST /auth/totp/setup`, `POST /auth/totp/confirm`,
`POST /auth/proidentity/enroll`, `POST /auth/proidentity/confirm`.

## `GET /auth/setup`

```json
{ "required": true, "password": true, "two_factor": true, "method": "proidentity", "email": "a@b.c",
  "require_2fa": true }
```

`method` is the kind of authenticator this server sets up, also when nothing is due.

## Step 1: own password (when `password`)

`POST /auth/change-password` `{"current_password": "<the temporary one>", "new_password": "..."}`
-> `200 {"ok": true, "token": "<new token>"}`. **Replace the stored token**: the old one stops
working. `401` wrong current password, `400` new password shorter than 8 characters or the same
as the temporary one (message to show), `429` too many tries. Ask for at least 8 characters and a
confirmation field; the app can fill `current_password` with what was typed at sign-in.

## Step 2a: authenticator app (`method` = `"totp"`)

1. `POST /auth/totp/setup` `{}` -> `{"secret": "BASE32", "uri": "otpauth://totp/..."}`.
   Show a QR code of `uri` (render it locally; never send it to a QR web service), the `secret` for
   typing in, and on phones an "Open in authenticator app" button that opens `uri`.
2. `POST /auth/totp/confirm` `{"code": "123456"}` -> `{"ok": true, "token": "<new token>"}`
   (replace the stored token). `400 invalid code`.

## Step 2b: ProIdentity app (`method` = `"proidentity"`)

1. Tell the person to install the **ProIdentity** app and sign in to it with their work email
   (`email` from `/auth/setup`).
2. `POST /auth/proidentity/enroll` `{}` ->
   `{"email": "...", "account_created": true, "otpauth_url": "otpauth://...", "qr_data_url": "data:image/png;base64,..."}`.
   `account_created: true` means ProIdentity just created their account: they set up the app with
   that email first. Show the QR image from `qr_data_url` (scanned in the ProIdentity app), and on
   phones an "Open in ProIdentity" button that opens `otpauth_url`.
   Errors: `409` with a message to show as is (no email, account can't be created, already on),
   `502` with a message to show (ProIdentity can't be reached, or refuses this server), `429` when
   ProIdentity has too many requests (with `Retry-After`) or after 5 calls a minute.
3. `POST /auth/proidentity/confirm` `{"code": "123456"}` (code shown in the ProIdentity app) ->
   `{"ok": true, "token": "<new token>"}` (replace the stored token). `400 invalid code`,
   `429` too many tries, or ProIdentity has too many requests, `502` with a message to show: the
   code couldn't be checked, which doesn't count as a wrong one.

After this, sign-ins and connects work as for any account with 2FA: push approval when ProIdentity
is on, or a code. Codes of ProIdentity accounts are checked by ProIdentity, which refuses a code
used before in its 30-second window (so signing in and connecting may need the next code).

When ProIdentity can't check a code or read an approval, `POST /auth/login`, `POST /sessions` and
the other calls that take one answer `503`, or `429` with `Retry-After` when ProIdentity has too many
requests. Both have a message to show. It isn't a wrong code (that stays `401`, or `400` in this
setup): the same code or approval may be sent again. Servers up to 0.7.37 answered `401`.

## Done

When both steps are done, `GET /auth/setup` answers `required: false` and every route works.
Continue into the app normally (load servers etc.) with the latest token.

## Adding 2FA later

The same four calls add 2FA to an account that isn't in this setup (`two_factor` is false). Since
0.7.37 each of them then also needs `"password": "<current password>"`: `400` when it is missing,
`401 invalid password`, `429` too many tries. During setup the password isn't asked for.
