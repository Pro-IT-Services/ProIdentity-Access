package remote

/*
#cgo CFLAGS: -mmacosx-version-min=13.0 -Wall
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework Carbon
#include <Carbon/Carbon.h>

// macOS answers this only on the main thread. Without an answer it is as if nobody knew the keyboard. A late one
// lands in here and disturbs nobody.
static struct { char name[128], language[16]; bool iso; } now;

static bool keyboard(char *name, char *language, bool *iso) {
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	dispatch_async(dispatch_get_main_queue(), ^{
		TISInputSourceRef s = TISCopyCurrentKeyboardLayoutInputSource();
		CFStringRef id = s ? TISGetInputSourceProperty(s, kTISPropertyInputSourceID) : NULL;
		CFArrayRef all = s ? TISGetInputSourceProperty(s, kTISPropertyInputSourceLanguages) : NULL;
		if (!id || !CFStringGetCString(id, now.name, sizeof(now.name), kCFStringEncodingUTF8)) *now.name = 0;
		if (!all || !CFArrayGetCount(all) || !CFStringGetCString(CFArrayGetValueAtIndex(all, 0), now.language, sizeof(now.language), kCFStringEncodingUTF8)) *now.language = 0;
		if (s) CFRelease(s);
		now.iso = KBGetLayoutType(LMGetKbdType()) == kKeyboardISO;
		dispatch_semaphore_signal(done);
	});
	if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC))) return false;
	strlcpy(name, now.name, sizeof(now.name));
	strlcpy(language, now.language, sizeof(now.language));
	*iso = now.iso;
	return true;
}
*/
import "C"

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"proidentity/remote/rdphelper"
)

// StartDesktop starts the RDP helper in its box. rdphelper lies beside this program.
func StartDesktop() (*DesktopHelper, error) {
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return startHelper(filepath.Join(filepath.Dir(program), "rdphelper"))
}

// openHeld is only for Windows: here the program comes with the signed app.
func openHeld(path string) (*os.File, error) { return os.Open(path) }

func startHelper(program string) (*DesktopHelper, error) {
	p, err := rdphelper.Start(program)
	if err != nil {
		return nil, err
	}
	memory, done, err := rdphelper.View(p.Memory)
	if err != nil {
		p.Close()
		return nil, err
	}
	layout, swap := keyboardLayout()
	return &DesktopHelper{Helper: rdphelper.New(p.In, p.Out, memory), Socket: p.Socket, Layout: layout, Swap: swap, End: p.Close, Forget: done}, nil
}

var keyboards sync.Mutex

// keyboardLayout is the one with which the person types now, as Windows numbers it. swap: see DesktopHelper.
func keyboardLayout() (layout uint32, swap bool) {
	keyboards.Lock()
	defer keyboards.Unlock()
	var name [128]C.char
	var language [16]C.char
	var iso C.bool
	C.keyboard(&name[0], &language[0], &iso)
	return layoutOf(C.GoString(&name[0]), C.GoString(&language[0])), bool(iso)
}

// layoutOf is Windows' keyboard that is most like this one: signs that are typed with Option may lie elsewhere.
func layoutOf(name, language string) uint32 {
	if n, ok := layouts[strings.TrimPrefix(name, "com.apple.keylayout.")]; ok {
		return n
	}
	language, _, _ = strings.Cut(language, "-")
	if n, ok := languages[language]; ok {
		return n
	}
	return 0x409 // US
}

var (
	// Those that aren't the usual one of their language.
	layouts = map[string]uint32{
		"British": 0x809, "British-PC": 0x809, "Irish": 0x1809, "Slovak-QWERTY": 0x1041b, "Czech-QWERTY": 0x10405, "SwissGerman": 0x807, "SwissFrench": 0x100c, "Belgian": 0x80c,
		"Canadian-CSA": 0x11009, "LatinAmerican": 0x80a, "Brazilian": 0x416, "Brazilian-Pro": 0x416, "Brazilian-ABNT2": 0x416, "Polish": 0x10415, "Dvorak": 0x10409,
	}
	languages = map[string]uint32{
		"bg": 0x402, "cs": 0x405, "da": 0x406, "de": 0x407, "el": 0x408, "en": 0x409, "es": 0x40a, "et": 0x425, "fi": 0x40b, "fr": 0x40c, "hr": 0x41a, "hu": 0x40e, "is": 0x40f, "it": 0x410,
		"lt": 0x427, "lv": 0x426, "nb": 0x414, "nl": 0x413, "no": 0x414, "pl": 0x415, "pt": 0x816, "ro": 0x418, "ru": 0x419, "sk": 0x41b, "sl": 0x424, "sr": 0xc1a, "sv": 0x41d, "tr": 0x41f, "uk": 0x422,
	}
)
