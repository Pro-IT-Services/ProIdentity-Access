#import <AppKit/AppKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include "explorer_darwin.h"
#include "_cgo_export.h"

static NSPasteboard *named(const char *board) { return *board ? [NSPasteboard pasteboardWithName:@(board)] : NSPasteboard.generalPasteboard; }

static NSArray<NSURL *> *urls(const char *paths) {
	NSMutableArray *all = [NSMutableArray new];
	for (; *paths; paths += strlen(paths) + 1) [all addObject:[NSURL fileURLWithFileSystemRepresentation:paths isDirectory:paths[strlen(paths) - 1] == '/' relativeToURL:nil]];
	return all;
}

// Only files. Of a link to a web page, macOS would otherwise give the file of this Mac that has the same path.
static char *files_on(NSPasteboard *b) {
	NSMutableData *all = [NSMutableData new];
	for (NSURL *u in [b readObjectsForClasses:@[NSURL.class] options:@{NSPasteboardURLReadingFileURLsOnlyKey: @YES}]) {
		const char *p = u.filePathURL.fileSystemRepresentation;
		if (p && *p) [all appendBytes:p length:strlen(p) + 1];
	}
	[all appendBytes:"" length:1];
	char *out = malloc(all.length);
	memcpy(out, all.bytes, all.length);
	return out;
}

long pi_number(const char *board) { @autoreleasepool { return named(board).changeCount; } }
char *pi_files(const char *board) { @autoreleasepool { return files_on(named(board)); } }
char *pi_dropped(void) { @autoreleasepool { return files_on([NSPasteboard pasteboardWithName:NSPasteboardNameDrag]); } }

long pi_set_files(const char *board, const char *paths) {
	@autoreleasepool {
		NSPasteboard *b = named(board);
		[b clearContents];
		return [b writeObjects:urls(paths)] ? b.changeCount : 0;
	}
}

bool pi_show_folder(const char *path) {
	@autoreleasepool {
		NSURL *u = [NSURL fileURLWithFileSystemRepresentation:path isDirectory:YES relativeToURL:nil];
		if (![u checkResourceIsReachableAndReturnError:nil]) return false;
		dispatch_async(dispatch_get_main_queue(), ^{ [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[u]]; });
		return true;
	}
}

// One dragging. The files needn't be there when it begins: they are promised, and Finder asks for each when it was
// dropped, and says where it belongs.
@interface PiDrag : NSObject <NSFilePromiseProviderDelegate, NSDraggingSource>
@property uintptr_t drag;
@property NSOperationQueue *queue;
@property(weak) NSWindow *from;
@property id keep; // nobody else holds on to this object until the end
@end

@implementation PiDrag
- (NSOperationQueue *)operationQueueForFilePromiseProvider:(NSFilePromiseProvider *)p { return self.queue; }
- (NSString *)filePromiseProvider:(NSFilePromiseProvider *)p fileNameForType:(NSString *)type { return [p.userInfo lastPathComponent]; }

- (void)filePromiseProvider:(NSFilePromiseProvider *)p writePromiseToURL:(NSURL *)to completionHandler:(void (^)(NSError *))done {
	NSURL *from = p.userInfo;
	NSError *e = nil;
	if (!piFetch(self.drag)) e = [NSError errorWithDomain:NSCocoaErrorDomain code:NSUserCancelledError userInfo:nil];
	else [NSFileManager.defaultManager moveItemAtURL:from toURL:to error:&e]; // never over one that is there. The mark goes along
	piWritten(self.drag, (char *)e.localizedDescription.UTF8String, e.code == NSUserCancelledError);
	done(e);
}

// Not in our own window: there they would only come back.
- (NSDragOperation)draggingSession:(NSDraggingSession *)s sourceOperationMaskForDraggingContext:(NSDraggingContext)c {
	return c == NSDraggingContextOutsideApplication ? NSDragOperationCopy : NSDragOperationNone;
}
- (void)draggingSession:(NSDraggingSession *)s endedAtPoint:(NSPoint)at operation:(NSDragOperation)what {
	// The page hasn't seen that the button was let go. Beside the window, so nothing is clicked.
	NSWindow *w = self.from;
	[w sendEvent:[NSEvent mouseEventWithType:NSEventTypeLeftMouseUp location:NSMakePoint(-10, -10) modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
								windowNumber:w.windowNumber context:nil eventNumber:0 clickCount:1 pressure:0]];
	piLetGo(self.drag, what != NSDragOperationNone);
	self.keep = nil;
}
@end

static NSArray<NSFilePromiseProvider *> *promise(PiDrag *d, const char *paths) {
	NSMutableArray *all = [NSMutableArray new];
	for (NSURL *u in urls(paths)) {
		UTType *type = u.hasDirectoryPath ? UTTypeFolder : u.pathExtension.length ? [UTType typeWithFilenameExtension:u.pathExtension] : nil;
		NSFilePromiseProvider *p = [[NSFilePromiseProvider alloc] initWithFileType:(type ?: UTTypeData).identifier delegate:d];
		p.userInfo = u;
		[all addObject:p];
	}
	return all;
}

static PiDrag *dragging(uintptr_t drag) {
	PiDrag *d = [PiDrag new];
	d.drag = drag;
	d.queue = [NSOperationQueue new];
	d.queue.maxConcurrentOperationCount = 1;
	return d;
}

static bool begin(uintptr_t drag, const char *paths) {
	NSWindow *w = [NSApp windowWithWindowNumber:[NSWindow windowNumberAtPoint:NSEvent.mouseLocation belowWindowWithWindowNumber:0]];
	if (!w.contentView || !(NSEvent.pressedMouseButtons & 1)) return false;
	PiDrag *d = dragging(drag);
	d.from = w;
	NSPoint at = w.mouseLocationOutsideOfEventStream;
	NSEvent *e = [NSEvent mouseEventWithType:NSEventTypeLeftMouseDragged location:at modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
								windowNumber:w.windowNumber context:nil eventNumber:0 clickCount:1 pressure:1];
	NSMutableArray *items = [NSMutableArray new];
	NSPoint in = [w.contentView convertPoint:at fromView:nil];
	for (NSFilePromiseProvider *p in promise(d, paths)) {
		NSDraggingItem *i = [[NSDraggingItem alloc] initWithPasteboardWriter:p];
		[i setDraggingFrame:NSMakeRect(in.x - 16, in.y - 16, 32, 32) contents:[NSWorkspace.sharedWorkspace iconForContentType:[UTType typeWithIdentifier:p.fileType] ?: UTTypeData]];
		[items addObject:i];
	}
	d.keep = d;
	[w.contentView beginDraggingSessionWithItems:items event:e source:d];
	return true;
}

bool pi_drag(uintptr_t drag, const char *paths) {
	__block bool ok;
	dispatch_sync(dispatch_get_main_queue(), ^{ @autoreleasepool { ok = begin(drag, paths); } });
	return ok;
}

void pi_give(uintptr_t drag, const char *paths, const char *folder) {
	@autoreleasepool {
		PiDrag *d = dragging(drag);
		for (NSFilePromiseProvider *p in promise(d, paths)) {
			NSURL *to = [[NSURL fileURLWithPath:@(folder)] URLByAppendingPathComponent:[d filePromiseProvider:p fileNameForType:p.fileType]];
			[d.queue addOperationWithBlock:^{ [d filePromiseProvider:p writePromiseToURL:to completionHandler:^(NSError *e) {}]; }];
		}
	}
}
