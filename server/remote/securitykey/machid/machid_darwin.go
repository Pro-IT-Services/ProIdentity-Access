// Package machid is the USB connection to a security key on the Mac, through
// Apple's IOKit. It needs no admin rights. It opens only the security-key part of a
// device (usage page 0xF1D0), never a keyboard, so macOS doesn't ask for "Input
// Monitoring".
package machid

/*
#cgo CFLAGS: -mmacosx-version-min=13.0 -Wall -Werror
#cgo LDFLAGS: -mmacosx-version-min=13.0 -framework CoreFoundation -framework IOKit
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/hid/IOHIDManager.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#define SLOTS 256

typedef struct {
	uint64_t id;
	int32_t vendor, product;
	char name[128];
} pi_info;

typedef struct {
	IOHIDDeviceRef dev;
	CFRunLoopRef loop;
	pthread_t thread;
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int running, stop, gone;
	uint8_t buf[64];
	uint8_t ring[SLOTS][64];
	unsigned head, tail;
} pi_hid;

static int32_t pi_num(IOHIDDeviceRef d, CFStringRef key) {
	int32_t v = 0;
	CFTypeRef r = IOHIDDeviceGetProperty(d, key);
	if (r && CFGetTypeID(r) == CFNumberGetTypeID()) CFNumberGetValue(r, kCFNumberSInt32Type, &v);
	return v;
}

// pi_list only reads the list of devices. It opens none of them.
static int pi_list(pi_info *out, int cap) {
	IOHIDManagerRef m = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDManagerOptionNone);
	if (!m) return -1;
	int32_t page = 0xf1d0, usage = 1;
	CFNumberRef p = CFNumberCreate(NULL, kCFNumberSInt32Type, &page), u = CFNumberCreate(NULL, kCFNumberSInt32Type, &usage);
	const void *k[] = {CFSTR(kIOHIDDeviceUsagePageKey), CFSTR(kIOHIDDeviceUsageKey)}, *v[] = {p, u};
	CFDictionaryRef match = CFDictionaryCreate(NULL, k, v, 2, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	IOHIDManagerSetDeviceMatching(m, match);
	CFSetRef set = IOHIDManagerCopyDevices(m);
	int n = 0;
	if (set) {
		CFIndex count = CFSetGetCount(set);
		const void **d = calloc(count ? count : 1, sizeof(*d));
		CFSetGetValues(set, d);
		for (CFIndex i = 0; i < count && n < cap; i++) {
			IOHIDDeviceRef dev = (IOHIDDeviceRef)d[i];
			memset(&out[n], 0, sizeof(out[n]));
			if (IORegistryEntryGetRegistryEntryID(IOHIDDeviceGetService(dev), &out[n].id) != KERN_SUCCESS) continue;
			out[n].vendor = pi_num(dev, CFSTR(kIOHIDVendorIDKey));
			out[n].product = pi_num(dev, CFSTR(kIOHIDProductIDKey));
			CFTypeRef name = IOHIDDeviceGetProperty(dev, CFSTR(kIOHIDProductKey));
			if (name && CFGetTypeID(name) == CFStringGetTypeID())
				CFStringGetCString(name, out[n].name, sizeof(out[n].name), kCFStringEncodingUTF8);
			n++;
		}
		free(d);
		CFRelease(set);
	}
	CFRelease(match); CFRelease(p); CFRelease(u); CFRelease(m);
	return n;
}

static void pi_report(void *ctx, IOReturn r, void *sender, IOHIDReportType t, uint32_t id, uint8_t *data, CFIndex len) {
	pi_hid *h = ctx;
	if (r != kIOReturnSuccess || len != 64) return;
	pthread_mutex_lock(&h->mu);
	if (h->tail - h->head < SLOTS) memcpy(h->ring[h->tail++ % SLOTS], data, 64);
	pthread_cond_signal(&h->cv);
	pthread_mutex_unlock(&h->mu);
}

static void pi_removed(void *ctx, IOReturn r, void *sender) {
	pi_hid *h = ctx;
	pthread_mutex_lock(&h->mu);
	h->gone = 1;
	pthread_cond_signal(&h->cv);
	pthread_mutex_unlock(&h->mu);
}

// One thread per key receives its packets for as long as the key is open. So no
// packet is lost between two reads.
static void *pi_thread(void *arg) {
	pi_hid *h = arg;
	IOHIDDeviceScheduleWithRunLoop(h->dev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	pthread_mutex_lock(&h->mu);
	// This thread may be over before pi_close, when the key is taken out. The loop has to stay until then.
	h->loop = (CFRunLoopRef)CFRetain(CFRunLoopGetCurrent());
	h->running = 1;
	pthread_cond_signal(&h->cv);
	pthread_mutex_unlock(&h->mu);
	for (;;) {
		pthread_mutex_lock(&h->mu);
		int end = h->stop || h->gone;
		pthread_mutex_unlock(&h->mu);
		if (end) break;
		CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0.5, true);
	}
	IOHIDDeviceUnscheduleFromRunLoop(h->dev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
	return NULL;
}

static pi_hid *pi_open(uint64_t id, int *err) {
	io_service_t s = IOServiceGetMatchingService(kIOMainPortDefault, IORegistryEntryIDMatching(id));
	if (!s) { *err = -1; return NULL; }
	IOHIDDeviceRef dev = IOHIDDeviceCreate(kCFAllocatorDefault, s);
	IOObjectRelease(s);
	if (!dev) { *err = -2; return NULL; }
	if (pi_num(dev, CFSTR(kIOHIDPrimaryUsagePageKey)) != 0xf1d0 ||
	    pi_num(dev, CFSTR(kIOHIDMaxInputReportSizeKey)) != 64 || pi_num(dev, CFSTR(kIOHIDMaxOutputReportSizeKey)) != 64) {
		CFRelease(dev); *err = -3; return NULL;
	}
	// "Seize": while we talk to the key, no other program reads along.
	IOReturn r = IOHIDDeviceOpen(dev, kIOHIDOptionsTypeSeizeDevice);
	if (r != kIOReturnSuccess) { CFRelease(dev); *err = r; return NULL; }
	pi_hid *h = calloc(1, sizeof(*h));
	h->dev = dev;
	pthread_mutex_init(&h->mu, NULL);
	pthread_cond_init(&h->cv, NULL);
	IOHIDDeviceRegisterInputReportCallback(dev, h->buf, sizeof(h->buf), pi_report, h);
	IOHIDDeviceRegisterRemovalCallback(dev, pi_removed, h);
	pthread_create(&h->thread, NULL, pi_thread, h);
	pthread_mutex_lock(&h->mu);
	while (!h->running) pthread_cond_wait(&h->cv, &h->mu);
	pthread_mutex_unlock(&h->mu);
	return h;
}

static int pi_write(pi_hid *h, const uint8_t *p) {
	return IOHIDDeviceSetReport(h->dev, kIOHIDReportTypeOutput, 0, p, 64);
}

// pi_read returns 1 with a packet, 0 if none came in time, -1 if the key is gone.
static int pi_read(pi_hid *h, uint8_t *out, int ms) {
	struct timeval now; gettimeofday(&now, NULL);
	struct timespec end = {now.tv_sec + ms / 1000, now.tv_usec * 1000 + (long)(ms % 1000) * 1000000};
	if (end.tv_nsec >= 1000000000) { end.tv_sec++; end.tv_nsec -= 1000000000; }
	int r = 0;
	pthread_mutex_lock(&h->mu);
	while (h->head == h->tail && !h->gone && !h->stop)
		if (pthread_cond_timedwait(&h->cv, &h->mu, &end)) break;
	if (h->head != h->tail) { memcpy(out, h->ring[h->head++ % SLOTS], 64); r = 1; }
	else if (h->gone || h->stop) r = -1;
	pthread_mutex_unlock(&h->mu);
	return r;
}

static void pi_close(pi_hid *h) {
	pthread_mutex_lock(&h->mu);
	h->stop = 1;
	CFRunLoopRef loop = h->loop;
	pthread_cond_signal(&h->cv);
	pthread_mutex_unlock(&h->mu);
	CFRunLoopStop(loop);
	pthread_join(h->thread, NULL);
	CFRelease(loop);
	IOHIDDeviceClose(h->dev, kIOHIDOptionsTypeSeizeDevice);
	CFRelease(h->dev);
	memset(h->ring, 0, sizeof(h->ring)); // answers may hold encrypted secrets
	pthread_cond_destroy(&h->cv);
	pthread_mutex_destroy(&h->mu);
	free(h);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"
)

// Device is a plugged-in security key.
type Device struct {
	ID              uint64
	Vendor, Product int
	Name            string
}

// List shows all security keys. It opens none of them.
func List() ([]Device, error) {
	var buf [16]C.pi_info
	n := C.pi_list(&buf[0], C.int(len(buf)))
	if n < 0 {
		return nil, errors.New("macOS gave no list of USB devices")
	}
	var out []Device
	for _, d := range buf[:n] {
		out = append(out, Device{uint64(d.id), int(d.vendor), int(d.product), C.GoString(&d.name[0])})
	}
	return out, nil
}

// Conn is an open key. It fits ctap.Packets.
type Conn struct {
	mu sync.RWMutex // Close waits until nobody reads or writes any more
	h  *C.pi_hid
}

var errGone = errors.New("the key was taken out")

func Open(id uint64) (*Conn, error) {
	var code C.int
	h := C.pi_open(C.uint64_t(id), &code)
	if h == nil {
		return nil, fmt.Errorf("macOS doesn't open the key (error %#x); is another program using it?", uint32(code))
	}
	return &Conn{h: h}, nil
}

func (c *Conn) Write(p []byte) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.h == nil {
		return errGone
	}
	if len(p) != 64 {
		return errors.New("a packet has 64 bytes")
	}
	if r := C.pi_write(c.h, (*C.uint8_t)(unsafe.Pointer(&p[0]))); r != 0 {
		return fmt.Errorf("writing to the key failed (error %#x)", uint32(r))
	}
	return nil
}

func (c *Conn) Read(timeout time.Duration) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.h == nil {
		return nil, errGone
	}
	p := make([]byte, 64)
	ms := max(1, min(timeout.Milliseconds(), 60_000))
	switch C.pi_read(c.h, (*C.uint8_t)(unsafe.Pointer(&p[0])), C.int(ms)) {
	case 1:
		return p, nil
	case 0:
		return nil, nil
	}
	return nil, errGone
}

func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h != nil {
		C.pi_close(c.h)
		c.h = nil
	}
	return nil
}
