package remote

/*
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=13.0
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework Foundation
#import <Foundation/Foundation.h>

static void *awake(void) {
	@autoreleasepool {
		return (void *)CFBridgingRetain([NSProcessInfo.processInfo beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep reason:@"a connection runs"]);
	}
}
static void rest(void *activity) { @autoreleasepool { [NSProcessInfo.processInfo endActivity:CFBridgingRelease(activity)]; } }
*/
import "C"

// awake keeps macOS from slowing this app down while a connection runs and the window is hidden: both sides wait only
// a few seconds for each other. The Mac itself may sleep. The result ends it.
func awake() func() {
	a := C.awake()
	return func() { C.rest(a) }
}
