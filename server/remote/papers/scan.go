package papers

import (
	"strings"

	"proidentity/remote/text"
)

// The calls about scanners. As in api.go.
//
//	POST /v1/app/sessions/{session}/scan    AskScan -> Granted      whoever has this session, for each copy
//	GET  /v1/app/scanners                   -> []Scanner            manages access
//	POST /v1/agent/scan/report              text.Signed -> 204      a scanner
//	GET  /v1/agent/signatures, .../{name}   -> []SignatureFile, the file   a scanner without internet
//	GET, POST /api/v1/remote/scanner        -> ScannerHere          full admin, POST with 2FA
//
// The ticket has the kind text.SessionScan and goes to app and scanner like any other, only without an approval. A scanner ends up on
// the list like every device: its question says that it wants to be one (text.QuestionJoin.Scanner).

// AskScan is empty the first time. If a scanner has broken off, Not has it, and the server names another one.
type AskScan struct {
	Not []text.ID `json:"not,omitempty"`
}

const CodeNoScanner = "no-scanner" // none is connected and has room. The app goes on asking, and tells the person

// Scanner is one line about a scanner.
type Scanner struct {
	Agent     text.ID      `json:"agent"`
	Device    string       `json:"device"`
	Keys      Bytes        `json:"keys"` // text.KeyAgent. The app compares it with the list
	Connected bool         `json:"connected"`
	Copies    int          `json:"copies"`           // that it checks now
	Report    *text.Signed `json:"report,omitempty"` // text.ScanReport, the newest. Only this counts, and not older than a day
}

// SignatureFile is a file of ClamAV's makers that this server has for scanners without internet: main.cvd, daily.cvd, bytecode.cvd. The server only
// carries it. The scanner gives it to its own freshclam, which checks who has made it, and reads its age in it (scan.Signatures).
type SignatureFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Sum  Bytes  `json:"sum"` // SHA-256, so that the scanner loads only what is new
}

// ScannerHere is the scanner on the same machine as the server.
type ScannerHere struct {
	State  string `json:"state"`            // ScannerNone ...
	Why    string `json:"why,omitempty"`    // with ScannerFailed, in English
	Memory int    `json:"memory"`           // free, in MB
	Docker bool   `json:"docker,omitempty"` // then root types Line instead of the click
	Line   string `json:"line,omitempty"`
}

const (
	ScannerNone    = "none"
	ScannerInstall = "installs"
	ScannerWaits   = "waits" // two people have to let it in, as every other one
	ScannerRuns    = "runs"
	ScannerFailed  = "failed"
)

const (
	AlertThreat  = "scan.threat"  // a scanner has found one in a copied file, which was deleted
	AlertScanner = "scan.trouble" // a scanner doesn't work, has old signatures or an old engine, or says nothing for a day
)

// UnixLineScanner is UnixLine with that word, and shorter: a scanner is always Linux, which has sha256sum.
// With eset the ESET that is on that machine already checks the files, too.
func UnixLineScanner(address, lineCode, sum string, eset bool) (string, error) {
	line, err := UnixLine(address, lineCode, sum)
	word := "scanner"
	if eset {
		word = "scanner-eset"
	}
	line = strings.Replace(line, "(sha256sum || shasum -a 256) 2>/dev/null", "sha256sum", 1)
	return strings.Replace(line, " -; else ", " - "+word+"; else ", 1), err
}

// JoinLineScanner makes a Linux machine a scanner. It is JoinLine with one more word, so all else is the same.
func JoinLineScanner(address, code string, mainKey text.Pair) (string, error) {
	line, err := JoinLine(address, code, mainKey)
	return line + " scanner", err
}
