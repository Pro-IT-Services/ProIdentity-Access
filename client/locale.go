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
	"err.importsOff": {
		langEN: "Your administrator has turned off importing your own profiles.",
		langSK: "Váš správca vypol import vlastných profilov.",
		langCS: "Váš správce vypnul import vlastních profilů.",
		langPL: "Administrator wyłączył importowanie własnych profili.",
		langHU: "A rendszergazda kikapcsolta a saját profilok importálását.",
		langDE: "Ihr Administrator hat den Import eigener Profile ausgeschaltet.",
		langIT: "L'amministratore ha disattivato l'importazione di profili propri.",
		langES: "Su administrador ha desactivado la importación de perfiles propios.",
	},
	"err.profileOldAndroid": {
		langEN: "An older version of the Android app stored this profile. Open it once in the updated app on that phone, and it will work on all your devices.",
		langSK: "Tento profil uložila staršia verzia aplikácie pre Android. Otvorte ho raz v aktualizovanej aplikácii na danom telefóne a bude fungovať na všetkých vašich zariadeniach.",
		langCS: "Tento profil uložila starší verze aplikace pro Android. Otevřete ho jednou v aktualizované aplikaci na daném telefonu a bude fungovat na všech vašich zařízeních.",
		langPL: "Ten profil zapisała starsza wersja aplikacji na Androida. Proszę otworzyć go raz w zaktualizowanej aplikacji na tamtym telefonie, a będzie działać na wszystkich Twoich urządzeniach.",
		langHU: "Ezt a profilt az androidos alkalmazás egy régebbi verziója tárolta. Nyissa meg egyszer a frissített alkalmazásban azon a telefonon, és minden eszközén működni fog.",
		langDE: "Dieses Profil wurde von einer älteren Version der Android-App gespeichert. Öffnen Sie es einmal in der aktualisierten App auf dem betreffenden Telefon, dann funktioniert es auf allen Ihren Geräten.",
		langIT: "Questo profilo è stato salvato da una versione precedente dell'app per Android. Lo apra una volta nell'app aggiornata su quel telefono e funzionerà su tutti i suoi dispositivi.",
		langES: "Este perfil lo guardó una versión anterior de la aplicación para Android. Ábralo una vez en la aplicación actualizada en ese teléfono y funcionará en todos sus dispositivos.",
	},
	"err.profileUnreadable": {
		langEN: "This profile can't be opened. Delete it and import it again.",
		langSK: "Tento profil sa nedá otvoriť. Vymažte ho a importujte znova.",
		langCS: "Tento profil nelze otevřít. Smažte ho a importujte znovu.",
		langPL: "Nie można otworzyć tego profilu. Proszę go usunąć i zaimportować ponownie.",
		langHU: "Ez a profil nem nyitható meg. Törölje, majd importálja újra.",
		langDE: "Dieses Profil lässt sich nicht öffnen. Löschen Sie es und importieren Sie es erneut.",
		langIT: "Impossibile aprire questo profilo. Lo elimini e lo importi di nuovo.",
		langES: "No se puede abrir este perfil. Elimínelo y vuelva a importarlo.",
	},
	"err.profileIncomplete": {
		langEN: "This doesn't look like a complete WireGuard configuration. It needs an [Interface] section with a PrivateKey and an Address, and a [Peer] section with a PublicKey and AllowedIPs.",
		langSK: "Toto nevyzerá ako úplná konfigurácia WireGuard. Musí obsahovať sekciu [Interface] s položkami PrivateKey a Address a sekciu [Peer] s položkami PublicKey a AllowedIPs.",
		langCS: "Toto nevypadá jako úplná konfigurace WireGuard. Musí obsahovat sekci [Interface] s položkami PrivateKey a Address a sekci [Peer] s položkami PublicKey a AllowedIPs.",
		langPL: "To nie wygląda na pełną konfigurację WireGuard. Wymaga sekcji [Interface] z polami PrivateKey i Address oraz sekcji [Peer] z polami PublicKey i AllowedIPs.",
		langHU: "Ez nem tűnik teljes WireGuard-konfigurációnak. Szükség van egy [Interface] szakaszra PrivateKey és Address értékkel, és egy [Peer] szakaszra PublicKey és AllowedIPs értékkel.",
		langDE: "Dies scheint keine vollständige WireGuard-Konfiguration zu sein. Sie benötigt einen [Interface]-Abschnitt mit PrivateKey und Address und einen [Peer]-Abschnitt mit PublicKey und AllowedIPs.",
		langIT: "Questa non sembra una configurazione WireGuard completa. Richiede una sezione [Interface] con PrivateKey e Address e una sezione [Peer] con PublicKey e AllowedIPs.",
		langES: "Esto no parece una configuración completa de WireGuard. Necesita una sección [Interface] con PrivateKey y Address y una sección [Peer] con PublicKey y AllowedIPs.",
	},
	"err.profileLine": {
		langEN: "line {n}", langSK: "riadok {n}", langCS: "řádek {n}", langPL: "wiersz {n}", langHU: "{n}. sor", langDE: "Zeile {n}", langIT: "riga {n}", langES: "línea {n}",
	},
	"err.profileNotShareable": {
		langEN: "This profile can't be shared, because it isn't a complete WireGuard configuration that every app can open. It stays only on this device and works here as before.",
		langSK: "Tento profil sa nedá zdieľať, pretože to nie je úplná konfigurácia WireGuard, ktorú by otvorila každá aplikácia. Zostáva iba na tomto zariadení a funguje tu ako doteraz.",
		langCS: "Tento profil nelze sdílet, protože to není úplná konfigurace WireGuard, kterou by otevřela každá aplikace. Zůstává jen na tomto zařízení a funguje tu jako dosud.",
		langPL: "Tego profilu nie można udostępnić, ponieważ nie jest to pełna konfiguracja WireGuard, którą otworzy każda aplikacja. Pozostaje tylko na tym urządzeniu i działa tu jak dotychczas.",
		langHU: "Ez a profil nem osztható meg, mert nem olyan teljes WireGuard-konfiguráció, amelyet minden alkalmazás meg tud nyitni. Csak ezen az eszközön marad, és itt ugyanúgy működik, mint eddig.",
		langDE: "Dieses Profil kann nicht geteilt werden, weil es keine vollständige WireGuard-Konfiguration ist, die jede App öffnen kann. Es bleibt nur auf diesem Gerät und funktioniert hier wie bisher.",
		langIT: "Questo profilo non si può condividere, perché non è una configurazione WireGuard completa che ogni app può aprire. Resta solo su questo dispositivo e qui funziona come prima.",
		langES: "Este perfil no se puede compartir, porque no es una configuración completa de WireGuard que todas las aplicaciones puedan abrir. Sigue solo en este dispositivo y aquí funciona como antes.",
	},
	"err.profileInUse": {
		langEN: "This profile is in use. Disconnect it first.",
		langSK: "Tento profil sa práve používa. Najprv ho odpojte.",
		langCS: "Tento profil se právě používá. Nejprve ho odpojte.",
		langPL: "Ten profil jest w użyciu. Proszę go najpierw rozłączyć.",
		langHU: "Ez a profil használatban van. Előbb bontsa a kapcsolatot.",
		langDE: "Dieses Profil wird gerade verwendet. Trennen Sie es zuerst.",
		langIT: "Questo profilo è in uso. Prima lo disconnetta.",
		langES: "Este perfil está en uso. Desconéctelo primero.",
	},
	"err.profileSharing": {
		langEN: "This profile is being shared with your devices. Please wait a moment.",
		langSK: "Tento profil sa práve zdieľa s vašimi zariadeniami. Počkajte chvíľu.",
		langCS: "Tento profil se právě sdílí s vašimi zařízeními. Počkejte chvíli.",
		langPL: "Ten profil jest właśnie udostępniany Twoim urządzeniom. Proszę chwilę poczekać.",
		langHU: "Ennek a profilnak a megosztása az eszközeivel még folyamatban van. Kérjük, várjon egy kicsit.",
		langDE: "Dieses Profil wird gerade mit Ihren Geräten geteilt. Bitte warten Sie einen Moment.",
		langIT: "Questo profilo è in fase di condivisione con i suoi dispositivi. Attenda un momento.",
		langES: "Este perfil se está compartiendo con sus dispositivos. Espere un momento.",
	},
	"err.profileNotShared": {
		langEN: "The profile couldn't be shared. It is still only on this device.",
		langSK: "Profil sa nepodarilo zdieľať. Zostáva iba na tomto zariadení.",
		langCS: "Profil se nepodařilo sdílet. Zůstává jen na tomto zařízení.",
		langPL: "Nie udało się udostępnić profilu. Pozostaje tylko na tym urządzeniu.",
		langHU: "A profilt nem sikerült megosztani. Továbbra is csak ezen az eszközön van.",
		langDE: "Das Profil konnte nicht geteilt werden. Es ist weiterhin nur auf diesem Gerät.",
		langIT: "Non è stato possibile condividere il profilo. Resta solo su questo dispositivo.",
		langES: "No se ha podido compartir el perfil. Sigue solo en este dispositivo.",
	},
	"err.profileNotStored": {
		langEN: "The profile couldn't be stored for all your devices. Try again, or keep it only on this device.",
		langSK: "Profil sa nepodarilo uložiť pre všetky vaše zariadenia. Skúste to znova alebo ho nechajte iba na tomto zariadení.",
		langCS: "Profil se nepodařilo uložit pro všechna vaše zařízení. Zkuste to znovu, nebo ho nechte jen na tomto zařízení.",
		langPL: "Nie udało się zapisać profilu dla wszystkich Twoich urządzeń. Proszę spróbować ponownie albo zachować go tylko na tym urządzeniu.",
		langHU: "A profilt nem sikerült minden eszközéhez eltárolni. Próbálja újra, vagy tartsa meg csak ezen az eszközön.",
		langDE: "Das Profil konnte nicht für alle Ihre Geräte gespeichert werden. Versuchen Sie es erneut oder behalten Sie es nur auf diesem Gerät.",
		langIT: "Non è stato possibile salvare il profilo per tutti i suoi dispositivi. Riprovi oppure lo tenga solo su questo dispositivo.",
		langES: "No se ha podido guardar el perfil para todos sus dispositivos. Inténtelo de nuevo o guárdelo solo en este dispositivo.",
	},
	"err.profileNotSaved": {
		langEN: "The profile couldn't be saved on this device, so it wasn't imported. Check that there is enough free disk space, then try again.",
		langSK: "Profil sa nepodarilo uložiť na tomto zariadení, preto sa neimportoval. Skontrolujte, či je na disku dosť voľného miesta, a skúste to znova.",
		langCS: "Profil se nepodařilo uložit na tomto zařízení, proto se neimportoval. Zkontrolujte, zda je na disku dost volného místa, a zkuste to znovu.",
		langPL: "Nie udało się zapisać profilu na tym urządzeniu, dlatego nie został zaimportowany. Proszę sprawdzić, czy na dysku jest wystarczająco dużo wolnego miejsca, i spróbować ponownie.",
		langHU: "A profilt nem sikerült menteni ezen az eszközön, ezért az importálás nem történt meg. Ellenőrizze, hogy van-e elég szabad hely a lemezen, majd próbálja újra.",
		langDE: "Das Profil konnte auf diesem Gerät nicht gespeichert werden und wurde daher nicht importiert. Prüfen Sie, ob genügend Speicherplatz frei ist, und versuchen Sie es erneut.",
		langIT: "Non è stato possibile salvare il profilo su questo dispositivo, quindi non è stato importato. Controlli che ci sia abbastanza spazio libero sul disco e riprovi.",
		langES: "No se ha podido guardar el perfil en este dispositivo, por lo que no se ha importado. Compruebe que haya suficiente espacio libre en el disco e inténtelo de nuevo.",
	},
	"err.profileNotDeleted": {
		langEN: "The profile couldn't be deleted from this device, so it is still in the list. Another program may be using its file. Try again in a moment.",
		langSK: "Profil sa nepodarilo vymazať z tohto zariadenia, preto je stále v zozname. Jeho súbor možno používa iný program. Skúste to znova o chvíľu.",
		langCS: "Profil se nepodařilo smazat z tohoto zařízení, proto je stále v seznamu. Jeho soubor možná používá jiný program. Zkuste to znovu za chvíli.",
		langPL: "Nie udało się usunąć profilu z tego urządzenia, dlatego nadal jest na liście. Być może jego pliku używa inny program. Proszę spróbować ponownie za chwilę.",
		langHU: "A profilt nem sikerült törölni erről az eszközről, ezért továbbra is a listában van. Lehet, hogy a fájlját egy másik program használja. Próbálja újra kicsit később.",
		langDE: "Das Profil konnte nicht von diesem Gerät gelöscht werden und ist deshalb noch in der Liste. Möglicherweise verwendet ein anderes Programm seine Datei. Versuchen Sie es gleich noch einmal.",
		langIT: "Non è stato possibile eliminare il profilo da questo dispositivo, quindi è ancora nell'elenco. È possibile che un altro programma stia usando il suo file. Riprovi tra poco.",
		langES: "No se ha podido eliminar el perfil de este dispositivo, por lo que sigue en la lista. Es posible que otro programa esté usando su archivo. Inténtelo de nuevo en un momento.",
	},
	"err.profileCopyMayStay": {
		langEN: "A copy may already be on the server. If it appears in the list, you can delete it there.",
		langSK: "Kópia už môže byť na serveri. Ak sa objaví v zozname, môžete ju tam vymazať.",
		langCS: "Kopie už může být na serveru. Pokud se objeví v seznamu, můžete ji tam smazat.",
		langPL: "Kopia może już być na serwerze. Jeśli pojawi się na liście, można ją tam usunąć.",
		langHU: "Lehet, hogy egy másolat már a kiszolgálón van. Ha megjelenik a listában, ott törölheti.",
		langDE: "Möglicherweise ist bereits eine Kopie auf dem Server. Wenn sie in der Liste erscheint, können Sie sie dort löschen.",
		langIT: "È possibile che una copia sia già sul server. Se compare nell'elenco, può eliminarla lì.",
		langES: "Es posible que ya haya una copia en el servidor. Si aparece en la lista, puede eliminarla allí.",
	},
	"err.profileCopyLeft": {
		langEN: "A copy of the profile is still on the server and in the list, where you can delete it.",
		langSK: "Kópia profilu je stále na serveri aj v zozname, kde ju môžete vymazať.",
		langCS: "Kopie profilu je stále na serveru i v seznamu, kde ji můžete smazat.",
		langPL: "Kopia profilu nadal jest na serwerze i na liście, gdzie można ją usunąć.",
		langHU: "A profil egy másolata továbbra is a kiszolgálón és a listában van, ahol törölheti.",
		langDE: "Eine Kopie des Profils ist noch auf dem Server und in der Liste, wo Sie sie löschen können.",
		langIT: "Una copia del profilo è ancora sul server e nell'elenco, dove può eliminarla.",
		langES: "Una copia del perfil sigue en el servidor y en la lista, donde puede eliminarla.",
	},
	"err.profileChanged": {
		langEN: "“{name}” has changed on the server. Connect it again from the list.",
		langSK: "Profil „{name}“ sa na serveri zmenil. Pripojte ho znova zo zoznamu.",
		langCS: "Profil „{name}“ se na serveru změnil. Připojte ho znovu ze seznamu.",
		langPL: "Profil „{name}” zmienił się na serwerze. Proszę połączyć go ponownie z listy.",
		langHU: "A(z) „{name}” profil megváltozott a kiszolgálón. Csatlakozzon vele újra a listából.",
		langDE: "Das Profil „{name}“ hat sich auf dem Server geändert. Verbinden Sie es erneut über die Liste.",
		langIT: "Il profilo «{name}» è cambiato sul server. Lo connetta di nuovo dall'elenco.",
		langES: "El perfil «{name}» ha cambiado en el servidor. Conéctelo de nuevo desde la lista.",
	},
	"err.sessionExpired": {
		langEN: "Your session expired. Please sign in again.",
		langSK: "Vaša relácia vypršala. Prihláste sa znova.",
		langCS: "Vaše relace vypršela. Přihlaste se znovu.",
		langPL: "Twoja sesja wygasła. Zaloguj się ponownie.",
		langHU: "A munkamenete lejárt. Jelentkezzen be újra.",
		langDE: "Ihre Sitzung ist abgelaufen. Bitte melden Sie sich erneut an.",
		langIT: "La sua sessione è scaduta. Acceda di nuovo.",
		langES: "Su sesión ha caducado. Inicie sesión de nuevo.",
	},
	"err.profileDeleted": {
		langEN: "This profile was deleted and is no longer on any of your devices.",
		langSK: "Tento profil bol vymazaný a už nie je na žiadnom z vašich zariadení.",
		langCS: "Tento profil byl smazán a už není na žádném z vašich zařízení.",
		langPL: "Ten profil został usunięty i nie ma go już na żadnym z Twoich urządzeń.",
		langHU: "Ezt a profilt törölték, és már egyik eszközén sincs meg.",
		langDE: "Dieses Profil wurde gelöscht und ist auf keinem Ihrer Geräte mehr vorhanden.",
		langIT: "Questo profilo è stato eliminato e non è più su nessuno dei suoi dispositivi.",
		langES: "Este perfil se ha eliminado y ya no está en ninguno de sus dispositivos.",
	},
	"err.profileDeletedInUse": {
		langEN: "the profile was deleted, so the connection was ended",
		langSK: "profil bol vymazaný, preto sa pripojenie ukončilo",
		langCS: "profil byl smazán, proto bylo připojení ukončeno",
		langPL: "profil został usunięty, dlatego połączenie zostało zakończone",
		langHU: "a profilt törölték, ezért a kapcsolat megszűnt",
		langDE: "das Profil wurde gelöscht, daher wurde die Verbindung beendet",
		langIT: "il profilo è stato eliminato, quindi la connessione è stata chiusa",
		langES: "el perfil se ha eliminado, por lo que se ha cerrado la conexión",
	},
	"err.updateUnknownKey": {
		langEN: "This update is signed with a key this app doesn't know. Ask your administrator.",
		langSK: "Táto aktualizácia je podpísaná kľúčom, ktorý táto aplikácia nepozná. Obráťte sa na správcu.",
		langCS: "Tato aktualizace je podepsaná klíčem, který tato aplikace nezná. Obraťte se na správce.",
		langPL: "Ta aktualizacja jest podpisana kluczem, którego ta aplikacja nie zna. Proszę skontaktować się z administratorem.",
		langHU: "Ezt a frissítést olyan kulccsal írták alá, amelyet ez az alkalmazás nem ismer. Forduljon a rendszergazdához.",
		langDE: "Dieses Update ist mit einem Schlüssel signiert, den diese App nicht kennt. Wenden Sie sich an Ihren Administrator.",
		langIT: "Questo aggiornamento è firmato con una chiave che questa app non conosce. Si rivolga al suo amministratore.",
		langES: "Esta actualización está firmada con una clave que esta aplicación no conoce. Póngase en contacto con su administrador.",
	},
	"err.updateKeysDamaged": {
		langEN: "The list of release keys on this computer is damaged. Updates wait until the server sends it again. Ask your administrator.",
		langSK: "Zoznam kľúčov vydavateľa v tomto počítači je poškodený. Aktualizácie počkajú, kým ho server pošle znova. Obráťte sa na správcu.",
		langCS: "Seznam klíčů vydavatele v tomto počítači je poškozený. Aktualizace počkají, dokud ho server nepošle znovu. Obraťte se na správce.",
		langPL: "Lista kluczy wydawcy na tym komputerze jest uszkodzona. Aktualizacje poczekają, aż serwer wyśle ją ponownie. Proszę skontaktować się z administratorem.",
		langHU: "A kiadói kulcsok listája megsérült ezen a számítógépen. A frissítések várnak, amíg a kiszolgáló újra el nem küldi. Forduljon a rendszergazdához.",
		langDE: "Die Liste der Herausgeberschlüssel auf diesem Computer ist beschädigt. Updates warten, bis der Server sie erneut sendet. Wenden Sie sich an Ihren Administrator.",
		langIT: "L’elenco delle chiavi dell’editore su questo computer è danneggiato. Gli aggiornamenti attendono che il server lo invii di nuovo. Si rivolga al suo amministratore.",
		langES: "La lista de claves del editor en este equipo está dañada. Las actualizaciones esperan hasta que el servidor la envíe de nuevo. Póngase en contacto con su administrador.",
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
	"err.uninstallUpdating": {
		langEN: "An update is being installed. Please uninstall once it has finished.",
		langSK: "Práve sa inštaluje aktualizácia. Aplikáciu odinštalujte, keď sa dokončí.",
		langCS: "Právě se instaluje aktualizace. Aplikaci odinstalujte, až se dokončí.",
		langPL: "Trwa instalowanie aktualizacji. Proszę odinstalować aplikację, gdy się zakończy.",
		langHU: "Éppen egy frissítés települ. Az alkalmazást a telepítés befejezése után távolítsa el.",
		langDE: "Gerade wird ein Update installiert. Bitte deinstallieren Sie die App, sobald es fertig ist.",
		langIT: "È in corso l'installazione di un aggiornamento. Disinstalli l'app quando sarà terminata.",
		langES: "Se está instalando una actualización. Desinstale la aplicación cuando haya terminado.",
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
