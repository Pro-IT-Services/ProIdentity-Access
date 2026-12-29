package attest

import (
	"fmt"
	"slices"
	"strings"
)

// Kind is one line of the list "Which keys work?". The app, docs/security-keys.md and the section for the website all show this one, and a test finds a
// model in models_yubico.go that isn't in it.
type Kind struct {
	Name       string `json:"name"`
	Connection string `json:"connection"`
	Firmware   string `json:"firmware"` // from this one on
}

// kinds have the beginnings of the names of their models, the more exact ones first.
var kinds = []struct {
	Kind
	models []string
}{
	{Kind{Name: "Security Key NFC, Security Key C NFC by Yubico", Connection: "USB-A, USB-C"}, []string{"Security Key NFC by Yubico"}},
	{Kind{Name: "YubiKey 5 Series: 5 NFC, 5C NFC, 5C, 5 Nano, 5C Nano, 5Ci", Connection: "USB-A, USB-C, 5Ci: USB-C + Lightning"}, []string{"YubiKey 5 Series", "YubiKey 5 CCN Series"}},
	{Kind{Name: "YubiKey 5 FIPS Series", Connection: "USB-A, USB-C, 5Ci: USB-C + Lightning"}, []string{"YubiKey 5 FIPS Series"}},
	{Kind{Name: "YubiKey Bio Series", Connection: "USB-A, USB-C"}, []string{"YubiKey Bio"}},
}

// Works is that list, made of the models that count today, the cheapest first.
func (p Policy) Works() (list []Kind, err error) {
	least := map[int][3]byte{}
	for _, m := range p.Models {
		if m.Old || m.Withdrawn != NotWithdrawn {
			continue
		}
		i := slices.IndexFunc(kinds, func(k struct {
			Kind
			models []string
		}) bool {
			return slices.ContainsFunc(k.models, func(begins string) bool { return strings.HasPrefix(m.Name, begins) })
		})
		if i < 0 {
			return nil, fmt.Errorf("attest: %q isn't in the list of keys that work", m.Name)
		}
		needs := p.least(m)
		if had, ok := least[i]; ok && had != needs {
			return nil, fmt.Errorf("attest: %q needs another firmware than the others in its line", m.Name)
		}
		least[i] = needs
	}
	for i, k := range kinds {
		if needs, ok := least[i]; ok {
			k.Firmware = version(needs)
			list = append(list, k.Kind)
		}
	}
	return list, nil
}

// least is the firmware from which on the proof of a model counts.
func (p Policy) least(m Model) [3]byte {
	if m.MinFirmware != [3]byte{} {
		return m.MinFirmware
	}
	return p.Makers[m.Maker].MinFirmware
}

// version is 5.7 or 5.7.2.
func version(v [3]byte) string { return strings.TrimSuffix(fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]), ".0") }

// OldFirmware is ErrOldFirmware or ErrNoFirmware, with what the person has to know about this key.
type OldFirmware struct {
	Model    string
	Firmware string // "": the certificate doesn't name it
	Needs    string
	err      error
}

func (e *OldFirmware) Error() string {
	return fmt.Sprintf("%v (%s, firmware %q, it needs %s)", e.err, e.Model, e.Firmware, e.Needs)
}
func (e *OldFirmware) Unwrap() error { return e.err }
