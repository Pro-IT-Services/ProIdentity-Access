//go:build darwin

package secretstore

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation -framework Security
#import <Foundation/Foundation.h>
#import <Security/Security.h>

// The names of a service's items in the keychain, one per line; NULL if that can't
// be told. Only names are read, no secrets, so macOS doesn't ask the user.
static char *keychainNames(const char *service) {
	@autoreleasepool {
		NSDictionary *query = @{
			(id)kSecClass: (id)kSecClassGenericPassword,
			(id)kSecAttrService: @(service),
			(id)kSecMatchLimit: (id)kSecMatchLimitAll,
			(id)kSecReturnAttributes: @YES,
		};
		CFTypeRef items = NULL;
		OSStatus status = SecItemCopyMatching((CFDictionaryRef)query, &items);
		if (status == errSecItemNotFound) return strdup("");
		if (status != errSecSuccess) return NULL;
		NSArray *names = [(NSArray *)items valueForKey:(id)kSecAttrAccount];
		char *joined = strdup([[names componentsJoinedByString:@"\n"] UTF8String]);
		CFRelease(items);
		return joined;
	}
}
*/
import "C"

import (
	"errors"
	"strings"
	"unsafe"
)

func names() ([]string, error) { return keychainAccounts(KeychainService) }

// keychainAccounts returns the names of a service's items in the keychain.
func keychainAccounts(service string) ([]string, error) {
	name := C.CString(service)
	defer C.free(unsafe.Pointer(name))
	names := C.keychainNames(name)
	if names == nil {
		return nil, errors.New("the keychain can't be read")
	}
	defer C.free(unsafe.Pointer(names))
	return strings.Fields(C.GoString(names)), nil // safeName leaves no spaces in them
}
