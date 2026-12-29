package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"wg-client/internal/ipc"
)

func TestLangFromLANGID(t *testing.T) {
	cases := map[uint16]string{
		0x041B: langSK, // sk-SK
		0x001B: langSK, // neutral Slovak
		0x0409: langEN, // en-US
		0x0405: langCS, // cs-CZ
		0x0407: langDE, // de-DE
		0x0415: langPL, // pl-PL
		0x040E: langHU, // hu-HU
		0x0410: langIT, // it-IT
		0x040A: langES, // es-ES
		0x0C0A: langES, // es-ES (modern sort)
		0x0000: langEN,
	}
	for id, want := range cases {
		if got := langFromLANGID(id); got != want {
			t.Errorf("langFromLANGID(%#04x) = %q, want %q", id, got, want)
		}
	}
}

func TestLangFromTag(t *testing.T) {
	cases := map[string]string{
		"sk-SK":       langSK,
		"sk":          langSK,
		"SK":          langSK,
		"sk_SK.UTF-8": langSK,
		`"sk-SK"`:     langSK,
		"en-US":       langEN,
		"en":          langEN,
		"de":          langDE,
		"de_DE.UTF-8": langDE,
		"cs-CZ":       langCS,
		"cz":          langCS,
		"pl":          langPL,
		"hu-HU":       langHU,
		"it":          langIT,
		"es-ES":       langES,
		"ca":          langES,
		"sked":        langEN,
		"":            langEN,
		"C":           langEN,
	}
	for tag, want := range cases {
		if got := langFromTag(tag); got != want {
			t.Errorf("langFromTag(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestParseAppleLanguages(t *testing.T) {
	out := "(\n    \"sk-SK\",\n    \"en-SK\"\n)\n"
	if got := parseAppleLanguages(out); got != "sk-SK" {
		t.Fatalf("parseAppleLanguages = %q, want sk-SK", got)
	}
	if got := parseAppleLanguages("(\n    en,\n    sk\n)\n"); got != "en" {
		t.Fatalf("parseAppleLanguages unquoted = %q, want en", got)
	}
	if got := parseAppleLanguages(""); got != "" {
		t.Fatalf("parseAppleLanguages empty = %q, want \"\"", got)
	}
}

func TestLangFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if got := langFromEnv(env(map[string]string{"LANG": "sk_SK.UTF-8"})); got != langSK {
		t.Errorf("LANG=sk_SK → %q", got)
	}
	if got := langFromEnv(env(map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "sk_SK.UTF-8"})); got != langEN {
		t.Errorf("LC_ALL wins → %q", got)
	}
	if got := langFromEnv(env(map[string]string{"LANGUAGE": "sk:en"})); got != langSK {
		t.Errorf("LANGUAGE=sk:en → %q", got)
	}
	if got := langFromEnv(env(nil)); got != langEN {
		t.Errorf("empty env → %q", got)
	}
}

func TestTrIn(t *testing.T) {
	if got := trIn(langSK, "tray.quit"); got != "Ukončiť" {
		t.Errorf("sk tray.quit = %q", got)
	}
	if got := trIn(langEN, "tray.quit"); got != "Quit" {
		t.Errorf("en tray.quit = %q", got)
	}
	if got := trIn(langSK, "missing.key"); got != "missing.key" {
		t.Errorf("unknown key = %q", got)
	}
	if got := trIn(langDE, "tray.quit"); got != "Beenden" {
		t.Errorf("de tray.quit = %q", got)
	}
	// Every shipped language must have a non-empty value for every key.
	for k, m := range goStrings {
		for _, lang := range []string{langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES} {
			if m[lang] == "" {
				t.Errorf("goStrings[%q] missing %s translation", k, lang)
			}
		}
	}
}

// The window says it in most cases, the Go side when there is more to say.
func TestSessionExpiredIsSaidInTheSameWords(t *testing.T) {
	for _, lang := range []string{langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES} {
		src, err := os.ReadFile(filepath.Join("frontend", "src", "i18n", lang+".ts"))
		if want := "'app.sessionExpired': '" + trIn(lang, "err.sessionExpired") + "',"; err != nil || !strings.Contains(string(src), want) {
			t.Errorf("%s.ts doesn't have %s (%v)", lang, want, err)
		}
	}
}

// What the service says is English. Only the texts that people can do something about
// are translated.
func TestUpdateTextsInTheUsersLanguage(t *testing.T) {
	saved := uiLangOverride
	defer func() { uiLangOverride = saved }()
	for text, key := range map[string]string{ipc.UpdateUnknownKey: "err.updateUnknownKey", ipc.UpdateKeysDamaged: "err.updateKeysDamaged"} {
		seen := map[string]string{}
		for _, lang := range []string{langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES} {
			uiLangOverride = lang
			st := inUsersLanguage(&ipc.UpdateState{Error: text, Warning: text})
			if st.Error != trIn(lang, key) || st.Warning != st.Error {
				t.Errorf("%s: %+v", lang, st)
			}
			if other, ok := seen[st.Error]; ok {
				t.Errorf("%s has the text of %s", lang, other)
			}
			seen[st.Error] = lang
			if lang == langEN && st.Error != text {
				t.Errorf("the service says %q, the app %q", text, st.Error)
			}
		}
	}
	if got := updateText("another problem"); got != "another problem" {
		t.Errorf("%q", got)
	}
}
