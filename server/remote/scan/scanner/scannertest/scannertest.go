// Package scannertest has boxes without ClamAV, for tests of the real scanner beside agent and server. They know the test virus, ZIP files and
// the password of scan.Samples, and nothing else.
package scannertest

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"time"

	"proidentity/remote/scan"
	"proidentity/remote/scan/scanner"
)

const virus = "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE"

type box struct{ b bytes.Buffer }

func (b *box) Write(p []byte) (int, error) { return b.b.Write(p) }
func (b *box) Next() error                 { b.b.Reset(); return nil }
func (b *box) Alive() bool                 { return true }
func (b *box) Close()                      {}

func (b *box) Look(secret string, _ time.Duration) (v scan.Verdict, asks bool, err error) {
	v = look(b.b.Bytes(), secret, 0)
	return v, v == scan.Not(scan.WhyPassword), nil
}

func look(body []byte, secret string, depth int) scan.Verdict {
	switch {
	case bytes.Contains(body, []byte(virus)):
		return scan.Verdict{Result: scan.Threat, Word: "Eicar-Test-Signature"}
	case !bytes.HasPrefix(body, []byte("PK")):
		return scan.Verdict{Result: scan.Clean}
	case depth > scan.MaxDepth:
		return scan.Not(scan.WhyTooDeep)
	}
	z, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return scan.Not(scan.WhyDamaged)
	}
	all := scan.Verdict{Result: scan.Clean}
	for _, f := range z.File {
		if f.Flags&1 != 0 {
			if secret != "harmless" {
				return scan.Not(scan.WhyPassword)
			}
			return scan.Verdict{Result: scan.Threat, Word: "Eicar-Test-Signature"}
		}
		r, err := f.Open()
		if err != nil {
			return scan.Not(scan.WhyDamaged)
		}
		part, err := io.ReadAll(r)
		if err != nil {
			return scan.Not(scan.WhyDamaged)
		}
		all = scan.Worst(all, look(part, secret, depth+1))
	}
	return all
}

// New is a scanner with one such box, and with signatures that were made at this time.
func New(made func() time.Time) *scanner.Service {
	return &scanner.Service{Boxes: 1, Engine: func() string { return "1.4.6" },
		Newest: func() (scanner.Signatures, error) {
			at := made()
			if at.IsZero() {
				return scanner.Signatures{}, errors.New("none")
			}
			return scanner.Signatures{Folder: "signatures", Made: at, Name: at.String()}, nil
		},
		Start: func(context.Context, string) (scanner.Box, error) { return &box{}, nil }}
}
