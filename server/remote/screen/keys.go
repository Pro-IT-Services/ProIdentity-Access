package screen

import "strings"

// keys are Windows' numbers by the names that a browser gives its keys (KeyboardEvent.key). A
// number means the same on every keyboard layout, so Ctrl+Z is the same key for both sides.
// Letters and digits have the number of their character.
var keys = map[string]uint32{
	"Backspace": 0x08, "Tab": 0x09, "Enter": 0x0D, "Shift": 0x10, "Control": 0x11, "Alt": 0x12, "Pause": 0x13, "CapsLock": 0x14, "Escape": 0x1B, " ": 0x20,
	"PageUp": 0x21, "PageDown": 0x22, "End": 0x23, "Home": 0x24, "ArrowLeft": 0x25, "ArrowUp": 0x26, "ArrowRight": 0x27, "ArrowDown": 0x28,
	"PrintScreen": 0x2C, "Insert": 0x2D, "Delete": 0x2E, "Meta": 0x5B, "ContextMenu": 0x5D, "AltGraph": 0xA5, "NumLock": 0x90, "ScrollLock": 0x91,
	"F1": 0x70, "F2": 0x71, "F3": 0x72, "F4": 0x73, "F5": 0x74, "F6": 0x75, "F7": 0x76, "F8": 0x77, "F9": 0x78, "F10": 0x79, "F11": 0x7A, "F12": 0x7B,
	"+": 0xBB, "-": 0xBD, ",": 0xBC, ".": 0xBE,
}

// Key gives the number for KeyEvent. A key that writes a character goes as CharEvent, unless
// Ctrl, Alt or the Windows key is held.
func Key(name string) (code uint32, ok bool) {
	if len(name) == 1 {
		if c := strings.ToUpper(name)[0]; c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			return uint32(c), true
		}
	}
	code, ok = keys[name]
	return code, ok
}

func knownKey(code uint32) bool {
	if code >= 'A' && code <= 'Z' || code >= '0' && code <= '9' {
		return true
	}
	for _, k := range keys {
		if k == code {
			return true
		}
	}
	return false
}
