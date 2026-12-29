//go:build remote && trial

// Only for trustOnly: without it Go would go on using the certificates of Windows.
//go:debug x509usefallbackroots=1

package main

// Builds to try things out (internal/remote/build.ps1 and build.sh) set these with -ldflags. No release has the tag trial, and in the others
// they are constants that no switch can change (remote_real.go).

// beside is the name of a folder in APPDATA. If it is set (internal/remote/build.ps1 does it),
// this build runs beside the installed app: with settings, secrets and web view of its own,
// and without the VPN service, whose tunnels belong to the installed app. On a Mac it is a folder
// beside the app's one, and a name in the keychain (internal/remote/build.sh).
var beside string

// trustOnly is the certificate of a test server on port 443, in base64. If it is set, this
// build trusts it and no other one, so nobody has to add it to Windows.
var trustOnly string

// oneKey: somebody who has only one security key tries out what needs several people. It counts only in a build for a
// test server. Every other one refuses a key that somebody else has registered already.
var oneKey string
