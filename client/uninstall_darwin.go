//go:build darwin

package main

/*
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>

// The names of a service's items in the keychain, one per line. Only names are
// read, no secrets, so macOS doesn't ask the user.
static char *keychainNames(const char *service) {
	@autoreleasepool {
		NSDictionary *query = @{
			(id)kSecClass: (id)kSecClassGenericPassword,
			(id)kSecAttrService: @(service),
			(id)kSecMatchLimit: (id)kSecMatchLimitAll,
			(id)kSecReturnAttributes: @YES,
		};
		CFTypeRef items = NULL;
		if (SecItemCopyMatching((CFDictionaryRef)query, &items) != errSecSuccess) return NULL;
		NSArray *names = [(NSArray *)items valueForKey:(id)kSecAttrAccount];
		char *joined = strdup([[names componentsJoinedByString:@"\n"] UTF8String]);
		CFRelease(items);
		return joined;
	}
}
*/
import "C"

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"wg-client/internal/secretstore"
)

// UninstallApp removes the app from this Mac: the service and the apps with the
// administrator's password, then what the app keeps for this user. The app quits
// on success, and its login item goes last. keepData keeps imported tunnels.
func (a *App) UninstallApp(keepData bool) error {
	cmd := exec.Command("/usr/bin/osascript", "-e", uninstallAppleScript(keepData))
	cmd.SysProcAttr = ownProcessGroup()
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("uninstall: %v: %s", err, out)
		return uninstallError(string(out))
	}

	forget := func() {
		if err := removeUserData(keepData, keychainAccounts(secretstore.KeychainService)); err != nil {
			log.Printf("uninstall: remove the user's data: %v", err)
		}
	}
	forget()
	a.mMu.Lock()
	a.atExit = func() {
		forget() // again: a request still running may have saved something
		stopLoginItem()
	}
	a.mMu.Unlock()
	runtime.Quit(a.ctx)
	return nil
}

// ownProcessGroup keeps a command running when the app ends: if macOS started the
// app at sign-in, it ends everything in the app's process group with it.
func ownProcessGroup() *syscall.SysProcAttr { return &syscall.SysProcAttr{Setpgid: true} }

// stopLoginItem removes the app's login item from the running session; its file is
// gone already. That ends the app if macOS started it, so it isn't waited for.
func stopLoginItem() {
	cmd := exec.Command("/bin/launchctl", "bootout", fmt.Sprintf("gui/%d/com.proitservices.proidentity.access.ui", os.Getuid()))
	cmd.SysProcAttr = ownProcessGroup()
	if err := cmd.Start(); err != nil {
		log.Printf("uninstall: stop the login item: %v", err)
	}
}

// keychainAccounts returns the names of a service's items in the keychain.
func keychainAccounts(service string) []string {
	name := C.CString(service)
	defer C.free(unsafe.Pointer(name))
	names := C.keychainNames(name)
	if names == nil {
		return nil
	}
	defer C.free(unsafe.Pointer(names))
	return strings.Split(C.GoString(names), "\n")
}

// ranForUninstaller does the user's part for the uninstallers outside the app: as
// the user, they run "ProIdentity Access --remove-user-data [--keep-tunnels]"
// before they delete it.
func ranForUninstaller(args []string) bool {
	if len(args) == 0 || args[0] != "--remove-user-data" {
		return false
	}
	if err := removeUserData(slices.Contains(args, "--keep-tunnels"), keychainAccounts(secretstore.KeychainService)); err != nil {
		log.Print(err)
	}
	return true
}
