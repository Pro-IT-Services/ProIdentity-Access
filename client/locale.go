package main

import (
	"strings"
	"sync"
)

// UI language of the GUI process. The app is in Slovak when the user's
// primary OS UI language is Slovak and in English otherwise. Detection runs
// once per process (the OS language rarely changes while the app runs).

const (
	langEN = "en"
	langSK = "sk"
	langCS = "cs"
	langPL = "pl"
	langHU = "hu"
	langDE = "de"
	langIT = "it"
	langES = "es"
)

// supportedLang reports whether code is one of the shipped UI languages.
func supportedLang(code string) bool {
	switch code {
	case langEN, langSK, langCS, langPL, langHU, langDE, langIT, langES:
		return true
	}
	return false
}

var (
	uiLangOnce sync.Once
	uiLang     = langEN

	uiLangMu       sync.Mutex
	uiLangOverride string // set from the frontend when the user picks a language
)

// detectedLanguage returns the OS UI language (one of the supported codes),
// detected once per process.
func detectedLanguage() string {
	uiLangOnce.Do(func() {
		defer func() {
			// Never let language detection take the app down.
			if recover() != nil {
				uiLang = langEN
			}
		}()
		uiLang = detectSystemLanguage()
	})
	return uiLang
}

// currentLanguage returns the language used for GUI-side strings (tray,
// errors): the user's explicit choice when set, otherwise the OS language.
func currentLanguage() string {
	uiLangMu.Lock()
	o := uiLangOverride
	uiLangMu.Unlock()
	if o != "" {
		return o
	}
	return detectedLanguage()
}

// SystemLanguage is bound to the frontend: the detected OS UI language (one of
// the supported codes, else "en"). It ignores the user override so the
// frontend can offer a "follow system" option.
func (a *App) SystemLanguage() string { return detectedLanguage() }

// SetUILanguage is bound to the frontend: override the GUI-side language, or ""
// to follow the OS again.
func (a *App) SetUILanguage(lang string) {
	uiLangMu.Lock()
	defer uiLangMu.Unlock()
	if supportedLang(lang) {
		uiLangOverride = lang
	} else {
		uiLangOverride = ""
	}
}

// langFromLANGID maps a Windows LANGID to a supported code by its primary
// language (the low 10 bits), else "en".
func langFromLANGID(id uint16) string {
	switch id & 0x3FF {
	case 0x1B:
		return langSK
	case 0x05:
		return langCS
	case 0x15:
		return langPL
	case 0x0E:
		return langHU
	case 0x07:
		return langDE
	case 0x10:
		return langIT
	case 0x0A:
		return langES
	}
	return langEN
}

// langFromTag maps a BCP 47 / POSIX locale tag ("sk-SK", "de_DE.UTF-8", "pl",
// "en-US") to a supported code by its primary subtag, else "en".
func langFromTag(tag string) string {
	tag = strings.TrimSpace(strings.Trim(strings.TrimSpace(tag), `"'`))
	if i := strings.IndexAny(tag, "-_.@"); i >= 0 {
		tag = tag[:i]
	}
	tag = strings.ToLower(tag)
	switch tag {
	case "sk":
		return langSK
	case "cs", "cz":
		return langCS
	case "pl":
		return langPL
	case "hu":
		return langHU
	case "de":
		return langDE
	case "it":
		return langIT
	case "es", "ca", "gl":
		return langES
	}
	return langEN
}

// parseAppleLanguages returns the first entry of `defaults read -g
// AppleLanguages` output, which looks like:
//
//	(
//	    "sk-SK",
//	    "en-US"
//	)
func parseAppleLanguages(out string) string {
	for _, line := range strings.Split(out, "\n") {
		s := strings.TrimSpace(line)
		s = strings.TrimSuffix(s, ",")
		s = strings.Trim(strings.TrimSpace(s), `"`)
		if s == "" || s == "(" || s == ")" {
			continue
		}
		return s
	}
	return ""
}

// langFromEnv follows the POSIX precedence LC_ALL > LC_MESSAGES > LANG, with
// LANGUAGE (a colon-separated preference list) first when set.
func langFromEnv(getenv func(string) string) string {
	if v := getenv("LANGUAGE"); v != "" {
		return langFromTag(strings.SplitN(v, ":", 2)[0])
	}
	for _, k := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := getenv(k); v != "" {
			return langFromTag(v)
		}
	}
	return langEN
}

// ── GUI-side strings (tray menu, a few errors from App methods) ──────────────

var goStrings = map[string]map[string]string{ // key → {lang → text}
	"tray.tooltip.connected": {
		langEN: "ProIdentity VPN — Connected", langSK: "ProIdentity VPN — Pripojené",
		langCS: "ProIdentity VPN — Připojeno", langPL: "ProIdentity VPN — Połączono",
		langHU: "ProIdentity VPN — Csatlakoztatva", langDE: "ProIdentity VPN — Verbunden",
		langIT: "ProIdentity VPN — Connesso", langES: "ProIdentity VPN — Conectado",
	},
	"tray.tooltip.connecting": {
		langEN: "ProIdentity VPN — Connecting…", langSK: "ProIdentity VPN — Pripája sa…",
		langCS: "ProIdentity VPN — Připojování…", langPL: "ProIdentity VPN — Łączenie…",
		langHU: "ProIdentity VPN — Csatlakozás…", langDE: "ProIdentity VPN — Verbinden…",
		langIT: "ProIdentity VPN — Connessione…", langES: "ProIdentity VPN — Conectando…",
	},
	"tray.noTunnels": {
		langEN: "No tunnels", langSK: "Žiadne tunely", langCS: "Žádné tunely", langPL: "Brak tuneli",
		langHU: "Nincsenek alagutak", langDE: "Keine Tunnel", langIT: "Nessun tunnel", langES: "Sin túneles",
	},
	"tray.show": {
		langEN: "Show", langSK: "Zobraziť", langCS: "Zobrazit", langPL: "Pokaż",
		langHU: "Megjelenítés", langDE: "Anzeigen", langIT: "Mostra", langES: "Mostrar",
	},
	"tray.showWindow": {
		langEN: "Show window", langSK: "Zobraziť okno", langCS: "Zobrazit okno", langPL: "Pokaż okno",
		langHU: "Ablak megjelenítése", langDE: "Fenster anzeigen", langIT: "Mostra finestra", langES: "Mostrar ventana",
	},
	"tray.quit": {
		langEN: "Quit", langSK: "Ukončiť", langCS: "Ukončit", langPL: "Zakończ",
		langHU: "Kilépés", langDE: "Beenden", langIT: "Esci", langES: "Salir",
	},
	"tray.quitApp": {
		langEN: "Quit ProIdentity", langSK: "Ukončiť ProIdentity", langCS: "Ukončit ProIdentity", langPL: "Zakończ ProIdentity",
		langHU: "Kilépés a ProIdentity-ből", langDE: "ProIdentity beenden", langIT: "Esci da ProIdentity", langES: "Salir de ProIdentity",
	},
	"err.serviceNotRunning": {
		langEN: "the ProIdentity service is not running", langSK: "služba ProIdentity nie je spustená",
		langCS: "služba ProIdentity není spuštěná", langPL: "usługa ProIdentity nie jest uruchomiona",
		langHU: "a ProIdentity szolgáltatás nem fut", langDE: "der ProIdentity-Dienst läuft nicht",
		langIT: "il servizio ProIdentity non è in esecuzione", langES: "el servicio ProIdentity no se está ejecutando",
	},
	"err.noManagementServer": {
		langEN: "no management server is configured", langSK: "nie je nastavený žiadny server správy",
		langCS: "není nastaven žádný server pro správu", langPL: "nie skonfigurowano serwera zarządzania",
		langHU: "nincs beállítva felügyeleti szerver", langDE: "es ist kein Verwaltungsserver konfiguriert",
		langIT: "nessun server di gestione configurato", langES: "no hay ningún servidor de gestión configurado",
	},
	"err.nameConfigRequired": {
		langEN: "name and config are required", langSK: "zadajte názov aj konfiguráciu",
		langCS: "zadejte název i konfiguraci", langPL: "wymagane są nazwa i konfiguracja",
		langHU: "a név és a konfiguráció megadása kötelező", langDE: "Name und Konfiguration sind erforderlich",
		langIT: "nome e configurazione sono obbligatori", langES: "se requieren el nombre y la configuración",
	},
	"err.profileNotFound": {
		langEN: "profile not found", langSK: "profil sa nenašiel", langCS: "profil nebyl nalezen", langPL: "nie znaleziono profilu",
		langHU: "a profil nem található", langDE: "Profil nicht gefunden", langIT: "profilo non trovato", langES: "perfil no encontrado",
	},
	"err.wgProfileInUse": {
		langEN: "in use by {name} on {device}", langSK: "používa {name} na zariadení {device}",
		langCS: "používá {name} na zařízení {device}", langPL: "używa {name} na urządzeniu {device}",
		langHU: "{name} használja ezen az eszközön: {device}", langDE: "wird von {name} auf {device} verwendet",
		langIT: "in uso da {name} su {device}", langES: "en uso por {name} en {device}",
	},
	"err.wgProfileInUseYou": {
		langEN: "you are using it on {device}", langSK: "používate ho na zariadení {device}",
		langCS: "používáte ho na zařízení {device}", langPL: "używasz go na urządzeniu {device}",
		langHU: "Ön használja ezen az eszközön: {device}", langDE: "Sie verwenden es auf {device}",
		langIT: "lo sta usando su {device}", langES: "lo está usando en {device}",
	},
	"err.connectInProgress": {
		langEN: "This connection is still being established. Please wait a moment.",
		langSK: "Toto pripojenie sa ešte nadväzuje. Počkajte chvíľu.",
		langCS: "Toto připojení se ještě navazuje. Počkejte chvíli.",
		langPL: "To połączenie jest jeszcze nawiązywane. Proszę chwilę poczekać.",
		langHU: "Ez a kapcsolat még létrejön. Kérjük, várjon egy kicsit.",
		langDE: "Diese Verbindung wird noch aufgebaut. Bitte warten Sie einen Moment.",
		langIT: "Questa connessione è ancora in fase di avvio. Attenda un momento.",
		langES: "Esta conexión aún se está estableciendo. Espere un momento.",
	},
	"err.serverUnreachable": {
		langEN: "Can't reach {host}. Check your internet connection; the server may also be down.",
		langSK: "Nedá sa spojiť so serverom {host}. Skontrolujte pripojenie na internet; server môže byť aj mimo prevádzky.",
		langCS: "Nelze se spojit se serverem {host}. Zkontrolujte připojení k internetu; server může být také mimo provoz.",
		langPL: "Nie można połączyć się z {host}. Proszę sprawdzić połączenie z internetem; serwer może być też niedostępny.",
		langHU: "A(z) {host} nem érhető el. Ellenőrizze az internetkapcsolatot; a kiszolgáló is leállhatott.",
		langDE: "{host} ist nicht erreichbar. Prüfen Sie Ihre Internetverbindung; möglicherweise ist auch der Server ausgefallen.",
		langIT: "Impossibile raggiungere {host}. Controlli la connessione a Internet; anche il server potrebbe non essere disponibile.",
		langES: "No se puede conectar con {host}. Compruebe su conexión a Internet; es posible que el servidor tampoco esté disponible.",
	},
	"err.serverProblem": {
		langEN: "{host} has a problem right now (HTTP {status}). Try again in a moment.",
		langSK: "Server {host} má momentálne problém (HTTP {status}). Skúste to znova o chvíľu.",
		langCS: "Server {host} má momentálně problém (HTTP {status}). Zkuste to znovu za chvíli.",
		langPL: "Serwer {host} ma teraz problem (HTTP {status}). Proszę spróbować ponownie za chwilę.",
		langHU: "A(z) {host} kiszolgálónál most hiba van (HTTP {status}). Próbálja újra kicsit később.",
		langDE: "{host} hat gerade ein Problem (HTTP {status}). Versuchen Sie es gleich noch einmal.",
		langIT: "{host} ha un problema in questo momento (HTTP {status}). Riprovi tra poco.",
		langES: "{host} tiene un problema en este momento (HTTP {status}). Inténtelo de nuevo en un momento.",
	},
	"err.wgProfileRemoved": {
		langEN: "the profile is no longer assigned to you", langSK: "profil vám už nie je pridelený",
		langCS: "profil vám už není přidělen", langPL: "profil nie jest już do Ciebie przypisany",
		langHU: "a profil már nincs Önhöz rendelve", langDE: "das Profil ist Ihnen nicht mehr zugewiesen",
		langIT: "il profilo non le è più assegnato", langES: "el perfil ya no está asignado a usted",
	},
	"err.wgProfileReleased": {
		langEN: "an administrator disconnected this profile", langSK: "správca odpojil tento profil",
		langCS: "správce odpojil tento profil", langPL: "administrator rozłączył ten profil",
		langHU: "a rendszergazda bontotta a profil kapcsolatát", langDE: "ein Administrator hat dieses Profil getrennt",
		langIT: "un amministratore ha disconnesso questo profilo", langES: "un administrador desconectó este perfil",
	},
	"err.wgProfileNoDelete": {
		langEN: "profiles assigned by your organization can't be deleted", langSK: "profily pridelené vašou organizáciou sa nedajú odstrániť",
		langCS: "profily přidělené vaší organizací nelze odstranit", langPL: "profili przypisanych przez organizację nie można usunąć",
		langHU: "a szervezete által kiosztott profilok nem törölhetők", langDE: "von Ihrer Organisation zugewiesene Profile können nicht gelöscht werden",
		langIT: "i profili assegnati dalla sua organizzazione non si possono eliminare", langES: "los perfiles asignados por su organización no se pueden eliminar",
	},
	"err.uninstallCancelled": {
		langEN: "The uninstall was cancelled. Nothing was removed.",
		langSK: "Odinštalovanie bolo zrušené. Nič sa neodstránilo.",
		langCS: "Odinstalace byla zrušena. Nic se neodstranilo.",
		langPL: "Odinstalowanie zostało anulowane. Niczego nie usunięto.",
		langHU: "Az eltávolítás megszakadt. Semmi sem törlődött.",
		langDE: "Die Deinstallation wurde abgebrochen. Es wurde nichts entfernt.",
		langIT: "La disinstallazione è stata annullata. Non è stato rimosso nulla.",
		langES: "La desinstalación se ha cancelado. No se ha eliminado nada.",
	},
	"err.uninstallFailed": {
		langEN: "ProIdentity Access could not be uninstalled completely.",
		langSK: "ProIdentity Access sa nepodarilo úplne odinštalovať.",
		langCS: "ProIdentity Access se nepodařilo úplně odinstalovat.",
		langPL: "Nie udało się całkowicie odinstalować ProIdentity Access.",
		langHU: "A ProIdentity Access teljes eltávolítása nem sikerült.",
		langDE: "ProIdentity Access konnte nicht vollständig deinstalliert werden.",
		langIT: "Non è stato possibile disinstallare completamente ProIdentity Access.",
		langES: "No se ha podido desinstalar por completo ProIdentity Access.",
	},
	"err.uninstallInWindows": {
		langEN: "To uninstall ProIdentity Access, open Windows Settings and choose Apps.",
		langSK: "Ak chcete odinštalovať ProIdentity Access, otvorte Nastavenia systému Windows a vyberte Aplikácie.",
		langCS: "Chcete-li odinstalovat ProIdentity Access, otevřete Nastavení systému Windows a vyberte Aplikace.",
		langPL: "Aby odinstalować ProIdentity Access, należy otworzyć Ustawienia systemu Windows i wybrać Aplikacje.",
		langHU: "A ProIdentity Access eltávolításához nyissa meg a Windows Gépházat, és válassza az Alkalmazások lehetőséget.",
		langDE: "Um ProIdentity Access zu deinstallieren, öffnen Sie die Windows-Einstellungen und wählen Sie „Apps“.",
		langIT: "Per disinstallare ProIdentity Access, apra le Impostazioni di Windows e scelga App.",
		langES: "Para desinstalar ProIdentity Access, abra Configuración de Windows y elija Aplicaciones.",
	},
}

// tr returns the GUI string for key in the user's language (the key itself
// if unknown, so a typo is visible rather than blank).
func tr(key string) string {
	return trIn(currentLanguage(), key)
}

func trIn(lang, key string) string {
	m, ok := goStrings[key]
	if !ok {
		return key
	}
	if s, ok := m[lang]; ok {
		return s
	}
	return m[langEN]
}
