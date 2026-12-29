// Package fakefinder does what other programs do with a clipboard, for tests only.
package fakefinder

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=13.0 -Wall
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework AppKit
#import <AppKit/AppKit.h>

static void pi_link(const char *board, const char *address) {
	@autoreleasepool {
		NSPasteboard *b = [NSPasteboard pasteboardWithName:@(board)];
		[b clearContents];
		[b writeObjects:@[[NSURL URLWithString:@(address)]]];
	}
}

static void forget(const char *board) { @autoreleasepool { [[NSPasteboard pasteboardWithName:@(board)] releaseGlobally]; } }
*/
import "C"

import "unsafe"

// Link puts the address of a web page into a clipboard, as when somebody drags a link out of Safari.
func Link(board, address string) {
	b, a := C.CString(board), C.CString(address)
	defer C.free(unsafe.Pointer(b))
	defer C.free(unsafe.Pointer(a))
	C.pi_link(b, a)
}

// Forget removes a clipboard.
func Forget(board string) {
	b := C.CString(board)
	defer C.free(unsafe.Pointer(b))
	C.forget(b)
}
