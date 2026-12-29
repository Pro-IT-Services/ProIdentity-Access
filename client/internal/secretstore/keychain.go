package secretstore

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// keychain keeps secrets in the macOS login keychain through the security tool.
// It's used from secretstore_darwin.go only; tests replace run.
//
// Secrets go to the tool's standard input ("security -i"), never on its command
// line, which every user of the computer can read. The tool cuts an input line
// off at 4096 bytes, and an OpenVPN profile is longer, so a long secret is kept in
// several items: the one with its name says "parts:<id>:<count>".
type keychain struct {
	run func(stdin string, args ...string) ([]byte, error)
}

// KeychainService is the name of all the app's items.
var KeychainService = "ProIdentity Access"

const (
	notInKeychain = 44 // of the security tool: errSecItemNotFound

	keychainPart = 3000 // characters of a secret in one item, base64
	partsPrefix  = "parts:"
)

func (k keychain) put(name string, value []byte) error {
	encoded := base64.StdEncoding.EncodeToString(value)
	old := k.parts(name)

	var script strings.Builder
	add := func(account, text string) {
		if text == "" {
			text = `""`
		}
		fmt.Fprintf(&script, "add-generic-password -U -s \"%s\" -a %s -w %s\n", KeychainService, account, text)
	}
	if len(encoded) <= keychainPart {
		add(safeName(name), encoded)
	} else {
		// New items each time, with the main one last: until that's written, the
		// earlier secret stays complete.
		random := make([]byte, 8)
		if _, err := rand.Read(random); err != nil {
			return err
		}
		id, n := hex.EncodeToString(random), 0
		for rest := encoded; rest != ""; n++ {
			size := min(len(rest), keychainPart)
			add(partName(name, id, n), rest[:size])
			rest = rest[size:]
		}
		add(safeName(name), partsPrefix+id+":"+strconv.Itoa(n))
	}
	if out, err := k.run(script.String(), "-i"); err != nil {
		return fmt.Errorf("keychain store %s: %w: %s", name, err, bytes.TrimSpace(out))
	}
	// The tool doesn't reliably report a command that failed in this mode.
	if stored, err := k.get(name); err != nil || !bytes.Equal(stored, value) {
		return fmt.Errorf("keychain store %s: the secret wasn't stored", name)
	}
	for _, account := range old {
		k.remove(account)
	}
	return nil
}

func (k keychain) get(name string) ([]byte, error) {
	encoded, err := k.find(safeName(name))
	if x, ok := err.(interface{ ExitCode() int }); err != nil && strings.HasPrefix(name, LocalPrefix) && (!ok || x.ExitCode() != notInKeychain) {
		return nil, fmt.Errorf("keychain read %s: %w", name, err) // a locked keychain, for example. Then nobody shall think that this computer has no secret
	}
	if err != nil {
		return nil, ErrNotFound
	}
	if strings.HasPrefix(encoded, partsPrefix) {
		var all strings.Builder
		for _, account := range partNames(name, encoded) {
			part, err := k.find(account)
			if err != nil {
				return nil, fmt.Errorf("keychain read %s: part of it is missing", name)
			}
			all.WriteString(part)
		}
		encoded = all.String()
	}
	value, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("keychain decode %s: %w", name, err)
	}
	return value, nil
}

func (k keychain) delete(name string) {
	for _, account := range append(k.parts(name), safeName(name)) {
		k.remove(account)
	}
}

func (k keychain) find(account string) (string, error) {
	out, err := k.run("", "find-generic-password", "-a", account, "-s", KeychainService, "-w")
	return strings.TrimSpace(string(out)), err
}

func (k keychain) remove(account string) {
	_, _ = k.run("", "delete-generic-password", "-a", account, "-s", KeychainService)
}

// parts lists the further items a stored secret consists of, if any.
func (k keychain) parts(name string) []string {
	main, err := k.find(safeName(name))
	if err != nil || !strings.HasPrefix(main, partsPrefix) {
		return nil
	}
	return partNames(name, main)
}

func partNames(name, main string) []string {
	id, count, _ := strings.Cut(strings.TrimPrefix(main, partsPrefix), ":")
	n, err := strconv.Atoi(count)
	if err != nil || n < 0 || n > 10000 {
		return nil
	}
	names := make([]string, n)
	for i := range names {
		names[i] = partName(name, id, i)
	}
	return names
}

func partName(name, id string, i int) string {
	return safeName(fmt.Sprintf("%s.%s.%d", name, id, i))
}
