#import <Cocoa/Cocoa.h>
#import <Network/Network.h>
#import <WebKit/WebKit.h>
#include <libproc.h>
#include "window_darwin.h"
#include "_cgo_export.h"

@interface WKWebView (Dragging) <NSDraggingSource>
@end
@interface PiPage : WKWebView
@end
@interface PiTab : NSObject <WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate>
@property int number;
@property PiPage *page;
@property bool leaves; // it is on its way to another address, and still shows the old one
@end
@interface PiWindow : NSObject <NSApplicationDelegate, NSWindowDelegate, WKScriptMessageHandler>
@end

static NSDictionary *settings;
static NSDictionary<NSString *, NSString *> *words;
static NSData *certificate;
static PiWindow *me;
static NSWindow *window;
static WKWebView *bar;
static WKWebViewConfiguration *pages; // of every page
static NSMutableDictionary<NSNumber *, PiTab *> *tabs;
static NSMapTable<WKDownload *, NSNumber *> *downloads;
static bool asks; // one question at a time where something belongs

static bool quiet(void) { return [settings[@"quiet"] boolValue]; } // for tests: nobody sees the window, and nobody is asked

static char *text(NSString *s) { return (char *)(s ?: @"").UTF8String; }
static NSString *word(NSString *k) { return words[k] ?: k; } // in the person's language
static bool own(NSURL *u) { return piOwn(text(u.absoluteString)); }

// What a test answers instead of a person. NULL: there is no test.
static NSString *answer(NSString *question) {
	char *a = piAnswer(text(question));
	NSString *s = a ? @(a) : nil;
	free(a);
	return s;
}

static void ask(NSString *title, NSString *message, NSString *yes, bool may_say_no, NSView *fields, void (^done)(bool)) {
	NSAlert *a = [NSAlert new];
	a.messageText = title;
	a.informativeText = message.length > 2000 ? [message substringToIndex:2000] : message ?: @"";
	[a addButtonWithTitle:yes];
	if (may_say_no) [a addButtonWithTitle:word(@"cancel")];
	a.accessoryView = fields;
	[a layout];
	if (fields) a.window.initialFirstResponder = fields.subviews.firstObject;
	[a beginSheetModalForWindow:window completionHandler:^(NSModalResponse r) { done(r == NSAlertFirstButtonReturn); }];
}

@implementation PiPage
// These belong to the window. Everything else goes to the page first, as in a browser.
- (BOOL)performKeyEquivalent:(NSEvent *)e {
	bool ours = (e.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask & ~NSEventModifierFlagCapsLock) == NSEventModifierFlagCommand &&
				[@[@"q", @"w", @"h", @"m"] containsObject:e.charactersIgnoringModifiers.lowercaseString];
	return ours ? NO : [super performKeyEquivalent:e];
}
// Of the browser's own menu only what stays in this window. The rest would search the web, share or translate, or load
// a link past the list.
- (void)willOpenMenu:(NSMenu *)menu withEvent:(NSEvent *)event {
	NSArray *stay = @[@"GoBack", @"GoForward", @"Reload", @"Stop", @"Copy", @"CopyLink", @"CopyImage", @"Cut", @"Paste", @"OpenLinkInNewWindow"];
	for (NSMenuItem *i in menu.itemArray.copy)
		if (![stay containsObject:[i.identifier ?: @"" stringByReplacingOccurrencesOfString:@"WKMenuItemIdentifier" withString:@""]]) [menu removeItem:i];
	[super willOpenMenu:menu withEvent:event];
}
// Nothing is dragged out of the window: a picture would become a file without the question, the mark and the recording.
- (NSDragOperation)draggingSession:(NSDraggingSession *)s sourceOperationMaskForDraggingContext:(NSDraggingContext)c {
	return c == NSDraggingContextWithinApplication ? [super draggingSession:s sourceOperationMaskForDraggingContext:c] : NSDragOperationNone;
}
@end

@implementation PiTab
- (instancetype)initWith:(WKWebViewConfiguration *)c {
	static int last;
	self = [super init];
	self.number = ++last;
	self.page = [[PiPage alloc] initWithFrame:NSMakeRect(0, 0, 800, 600) configuration:c];
	self.page.navigationDelegate = self;
	self.page.UIDelegate = self;
	self.page.allowsLinkPreview = NO;
	self.page.hidden = YES;
	for (NSString *k in @[@"title", @"URL", @"canGoBack"]) [self.page addObserver:self forKeyPath:k options:0 context:NULL];
	tabs[@(self.number)] = self;
	[window.contentView addSubview:self.page];
	return self;
}

- (void)shut {
	for (NSString *k in @[@"title", @"URL", @"canGoBack"]) [self.page removeObserver:self forKeyPath:k];
	[self.page stopLoading];
	[self.page removeFromSuperview];
	self.page.navigationDelegate = nil;
	self.page.UIDelegate = nil;
	[tabs removeObjectForKey:@(self.number)];
}

- (void)observeValueForKeyPath:(NSString *)k ofObject:(id)o change:(NSDictionary *)c context:(void *)x {
	if ([k isEqual:@"title"]) piTitle(self.number, text(self.page.title));
	else dispatch_async(dispatch_get_main_queue(), ^{ // only then it is clear whether it leaves
		if (!self.leaves) piMoved(self.number, text(self.page.URL.absoluteString));
	});
}

// Where it may go: only to the device.
- (void)webView:(WKWebView *)w decidePolicyForNavigationAction:(WKNavigationAction *)a decisionHandler:(void (^)(WKNavigationActionPolicy))decide {
	NSURL *u = a.request.URL;
	bool within = a.targetFrame && !a.targetFrame.mainFrame, web = [@[@"http", @"https"] containsObject:u.scheme.lowercaseString ?: @""];
	if (own(u) || (within && !a.shouldPerformDownload && ([u.scheme isEqual:@"about"] || [u.scheme isEqual:@"data"]))) {
		decide(a.shouldPerformDownload ? WKNavigationActionPolicyDownload : WKNavigationActionPolicyAllow);
		return;
	}
	if (!within || !web) piLeads(); // a frame stays empty
	decide(WKNavigationActionPolicyCancel);
}
- (void)webView:(WKWebView *)w decidePolicyForNavigationResponse:(WKNavigationResponse *)r decisionHandler:(void (^)(WKNavigationResponsePolicy))decide {
	NSString *how = [r.response isKindOfClass:NSHTTPURLResponse.class] ? [(NSHTTPURLResponse *)r.response valueForHTTPHeaderField:@"Content-Disposition"] : nil;
	decide(!r.canShowMIMEType || [how.lowercaseString hasPrefix:@"attachment"] ? WKNavigationResponsePolicyDownload : WKNavigationResponsePolicyAllow);
}
- (void)webView:(WKWebView *)w didStartProvisionalNavigation:(WKNavigation *)n { self.leaves = true; }
- (void)webView:(WKWebView *)w didCommitNavigation:(WKNavigation *)n {
	self.leaves = false;
	piLoads(self.number);
	piMoved(self.number, text(self.page.URL.absoluteString));
}
- (void)webView:(WKWebView *)w didFailProvisionalNavigation:(WKNavigation *)n withError:(NSError *)e { self.leaves = false; }
- (void)webView:(WKWebView *)w didFinishNavigation:(WKNavigation *)n {
	if (![w.URL.absoluteString isEqual:@"about:blank"]) return;
	[w evaluateJavaScript:@"typeof RTCPeerConnection + typeof webkitRTCPeerConnection" completionHandler:^(id said, NSError *e) { piEmpty(self.number, [said isEqual:@"undefinedundefined"]); }];
}
- (void)webViewWebContentProcessDidTerminate:(WKWebView *)w {
	self.leaves = false;
	piCrashed(self.number);
}

// Only our own certificate. A login that the device asks for is the person's, and macOS' own ones are never tried.
- (void)webView:(WKWebView *)w didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)c completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))done {
	NSURLProtectionSpace *s = c.protectionSpace;
	if ([s.authenticationMethod isEqual:NSURLAuthenticationMethodServerTrust]) {
		NSArray *chain = CFBridgingRelease(SecTrustCopyCertificateChain(s.serverTrust));
		NSData *shown = chain.count ? CFBridgingRelease(SecCertificateCopyData((__bridge SecCertificateRef)chain[0])) : nil;
		if ([shown isEqual:certificate]) done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialForTrust:s.serverTrust]);
		else done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
		return;
	}
	if (s.isProxy || ![@[NSURLAuthenticationMethodHTTPBasic, NSURLAuthenticationMethodHTTPDigest] containsObject:s.authenticationMethod]) {
		done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
		return;
	}
	void (^with)(NSString *, NSString *) = ^(NSString *user, NSString *password) {
		done(NSURLSessionAuthChallengeUseCredential, [NSURLCredential credentialWithUser:user password:password persistence:NSURLCredentialPersistenceForSession]);
	};
	NSString *test = answer(@"login");
	if (test) {
		with(@"admin", test);
		return;
	}
	NSTextField *user = [NSTextField new], *password = [NSSecureTextField new];
	user.placeholderString = word(@"user");
	password.placeholderString = word(@"password");
	NSView *fields = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 240, 56)];
	user.frame = NSMakeRect(0, 32, 240, 24);
	password.frame = NSMakeRect(0, 0, 240, 24);
	user.nextKeyView = password;
	fields.subviews = @[user, password];
	ask(word(@"logInTo"), settings[@"unsafe"], word(@"logIn"), true, fields, ^(bool yes) {
		if (yes) with(user.stringValue, password.stringValue);
		else done(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
	});
}

// A page that wants another window gets a tab. macOS lets it ask only after a click.
- (WKWebView *)webView:(WKWebView *)w createWebViewWithConfiguration:(WKWebViewConfiguration *)c forNavigationAction:(WKNavigationAction *)a windowFeatures:(WKWindowFeatures *)f {
	if (a.request.URL.absoluteString.length && !own(a.request.URL)) {
		piLeads();
		return nil;
	}
	PiTab *t = [[PiTab alloc] initWith:c];
	piOpened(t.number);
	return t.page;
}
- (void)webViewDidClose:(WKWebView *)w { piClosed(self.number); }

- (void)webView:(WKWebView *)w requestMediaCapturePermissionForOrigin:(WKSecurityOrigin *)o initiatedByFrame:(WKFrameInfo *)f type:(WKMediaCaptureType)t decisionHandler:(void (^)(WKPermissionDecision))decide {
	decide(WKPermissionDecisionDeny);
}
- (void)_webView:(WKWebView *)w requestGeolocationPermissionForOrigin:(WKSecurityOrigin *)o initiatedByFrame:(WKFrameInfo *)f decisionHandler:(void (^)(WKPermissionDecision))decide {
	decide(WKPermissionDecisionDeny);
}

// Questions of the page. Above them stands the name of the device, and never one that the page chooses.
- (void)webView:(WKWebView *)w runJavaScriptAlertPanelWithMessage:(NSString *)m initiatedByFrame:(WKFrameInfo *)f completionHandler:(void (^)(void))done {
	static NSMutableArray *waiting;
	if (quiet()) { // it waits for ever
		waiting = waiting ?: [NSMutableArray new];
		[waiting addObject:done];
		return;
	}
	ask(settings[@"name"], m, @"OK", false, nil, ^(bool yes) { done(); });
}
- (void)webView:(WKWebView *)w runJavaScriptConfirmPanelWithMessage:(NSString *)m initiatedByFrame:(WKFrameInfo *)f completionHandler:(void (^)(BOOL))done {
	if (quiet()) done(YES);
	else ask(settings[@"name"], m, @"OK", true, nil, ^(bool yes) { done(yes); });
}
- (void)webView:(WKWebView *)w runJavaScriptTextInputPanelWithPrompt:(NSString *)m defaultText:(NSString *)first initiatedByFrame:(WKFrameInfo *)f completionHandler:(void (^)(NSString *))done {
	if (quiet()) {
		done(nil);
		return;
	}
	NSTextField *field = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 240, 24)];
	field.stringValue = first ?: @"";
	NSView *fields = [[NSView alloc] initWithFrame:field.frame];
	fields.subviews = @[field];
	ask(settings[@"name"], m, @"OK", true, fields, ^(bool yes) { done(yes ? field.stringValue : nil); });
}

// A file for the page: only one that the person has chosen in macOS' own dialog.
- (void)webView:(WKWebView *)w runOpenPanelWithParameters:(WKOpenPanelParameters *)p initiatedByFrame:(WKFrameInfo *)f completionHandler:(void (^)(NSArray<NSURL *> *))done {
	if (quiet() || asks) {
		done(nil);
		return;
	}
	asks = true;
	NSOpenPanel *panel = [NSOpenPanel openPanel];
	panel.allowsMultipleSelection = p.allowsMultipleSelection;
	panel.canChooseDirectories = p.allowsDirectories;
	[panel beginSheetModalForWindow:window completionHandler:^(NSModalResponse r) {
		asks = false;
		done(r == NSModalResponseOK ? panel.URLs : nil);
	}];
}

// Saving. The browser writes into the folder of this window, and Go brings the file to where the person wants it.
- (void)webView:(WKWebView *)w navigationAction:(WKNavigationAction *)a didBecomeDownload:(WKDownload *)d { d.delegate = self; }
- (void)webView:(WKWebView *)w navigationResponse:(WKNavigationResponse *)r didBecomeDownload:(WKDownload *)d { d.delegate = self; }
- (void)download:(WKDownload *)d willPerformHTTPRedirection:(NSHTTPURLResponse *)r newRequest:(NSURLRequest *)q decisionHandler:(void (^)(WKDownloadRedirectPolicy))decide {
	decide(own(q.URL) ? WKDownloadRedirectPolicyAllow : WKDownloadRedirectPolicyCancel);
}
- (void)download:(WKDownload *)d didReceiveAuthenticationChallenge:(NSURLAuthenticationChallenge *)c completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition, NSURLCredential *))done {
	[self webView:self.page didReceiveAuthenticationChallenge:c completionHandler:done];
}
- (void)download:(WKDownload *)d decideDestinationUsingResponse:(NSURLResponse *)r suggestedFilename:(NSString *)name completionHandler:(void (^)(NSURL *))done {
	static int last;
	if (asks) {
		done(nil);
		return;
	}
	char *p = piProposed(text(name));
	NSString *proposed = @(p);
	free(p);
	void (^chosen)(NSString *) = ^(NSString *path) {
		asks = false;
		char *part = path.length ? piSave(++last, text(path)) : NULL;
		if (part) [downloads setObject:@(last) forKey:d];
		done(part ? [NSURL fileURLWithPath:@(part)] : nil);
		free(part);
	};
	NSString *test = answer([@"save " stringByAppendingString:proposed]);
	if (test) {
		chosen(test);
		return;
	}
	asks = true;
	NSSavePanel *panel = [NSSavePanel savePanel];
	panel.nameFieldStringValue = proposed;
	panel.extensionHidden = NO;
	panel.canCreateDirectories = YES;
	panel.directoryURL = [NSFileManager.defaultManager URLsForDirectory:NSDownloadsDirectory inDomains:NSUserDomainMask].firstObject;
	[panel beginSheetModalForWindow:window completionHandler:^(NSModalResponse r) { chosen(r == NSModalResponseOK ? panel.URL.path : nil); }];
}
- (void)download:(WKDownload *)d over:(bool)whole {
	NSNumber *n = [downloads objectForKey:d];
	[downloads removeObjectForKey:d];
	if (n) piSaved(n.intValue, whole);
}
- (void)downloadDidFinish:(WKDownload *)d { [self download:d over:true]; }
- (void)download:(WKDownload *)d didFailWithError:(NSError *)e resumeData:(NSData *)r { [self download:d over:false]; }
@end

static NSColor *colour(int rgb) { return [NSColor colorWithSRGBRed:(rgb >> 16) / 255.0 green:(rgb >> 8 & 255) / 255.0 blue:(rgb & 255) / 255.0 alpha:1]; }

static void menu(NSMenu *all, NSString *title, NSArray<NSArray *> *items) {
	NSMenuItem *top = [all addItemWithTitle:title action:nil keyEquivalent:@""];
	top.submenu = [[NSMenu alloc] initWithTitle:title];
	for (NSArray *i in items) {
		NSMenuItem *m = [top.submenu addItemWithTitle:word(i[0]) action:NSSelectorFromString(i[1]) keyEquivalent:i[2]];
		if ([i[1] hasPrefix:@"pi"]) m.target = me;
	}
}

@implementation PiWindow
- (void)piBack:(id)x { piPressed("back"); }
- (void)piReload:(id)x { piPressed("reload"); }
- (void)piCloseTab:(id)x { piCloseFront(); }
- (void)piEnd:(id)x { piPressed("end"); }

- (void)userContentController:(WKUserContentController *)c didReceiveScriptMessage:(WKScriptMessage *)m {
	if ([m.body isKindOfClass:NSString.class]) piPressed(text(m.body));
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)a {
	piPressed("end"); // this process ends in it
	return NSTerminateCancel;
}
- (BOOL)windowShouldClose:(NSWindow *)w {
	piPressed("end");
	return NO;
}
- (void)windowDidResize:(NSNotification *)n { piLayout(); }
- (void)windowDidChangeBackingProperties:(NSNotification *)n { piLayout(); }

- (void)show {
	const bool light = [settings[@"light"] boolValue];
	NSRect screen = NSScreen.mainScreen.visibleFrame, at = NSMakeRect(0, 0, MIN(1280, screen.size.width), MIN(860, screen.size.height));
	at.origin = NSMakePoint(NSMidX(screen) - at.size.width / 2, NSMidY(screen) - at.size.height / 2);
	if (quiet()) at = NSMakeRect(-20000, -20000, 1000, 700);
	window = [[NSWindow alloc] initWithContentRect:at
										 styleMask:quiet() ? NSWindowStyleMaskBorderless : NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable
										   backing:NSBackingStoreBuffered defer:NO];
	window.delegate = self;
	window.releasedWhenClosed = NO;
	window.restorable = NO; // macOS keeps no picture of it
	window.tabbingMode = NSWindowTabbingModeDisallowed;
	window.title = settings[@"name"];
	window.contentMinSize = NSMakeSize(480, 320);
	window.appearance = [NSAppearance appearanceNamed:light ? NSAppearanceNameAqua : NSAppearanceNameDarkAqua];
	window.titlebarAppearsTransparent = YES;
	window.backgroundColor = colour(light ? 0xffffff : 0x15181d); // of the bar

	WKWebViewConfiguration *c = pages.copy; // nothing leads out of the bar either
	c.userContentController = [WKUserContentController new];
	[c.userContentController addScriptMessageHandler:self name:@"bar"];
	c.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
	bar = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, at.size.width, 49) configuration:c];
	[window.contentView addSubview:bar];
	[bar loadHTMLString:settings[@"bar"] baseURL:nil];
	if (quiet()) {
		[window orderBack:nil];
		return;
	}
	[window makeKeyAndOrderFront:nil];
	[NSApp activateIgnoringOtherApps:YES];
}
@end

// Switches of WebKit that aren't official, so it looks whether they are off then.
@interface WKPreferences (Switches)
+ (NSArray *)_features;
- (void)_setEnabled:(BOOL)on forFeature:(id)f;
- (BOOL)_isEnabledForFeature:(id)f;
@end

static bool switch_off(WKPreferences *p, NSArray<NSString *> *names) {
	NSUInteger off = 0;
	if (![WKPreferences respondsToSelector:@selector(_features)] || ![p respondsToSelector:@selector(_setEnabled:forFeature:)] || ![p respondsToSelector:@selector(_isEnabledForFeature:)]) return false;
	for (id f in [WKPreferences _features])
		if ([names containsObject:[f valueForKey:@"key"]]) {
			[p _setEnabled:NO forFeature:f];
			off += ![p _isEnabledForFeature:f];
		}
	return off == names.count;
}

// Everything that closes a page in, before there is one. If a part can't be made, there is no window.
static void begin(void) {
	if (@available(macOS 14.0, *)) {
		pages = [WKWebViewConfiguration new];
		// 1. Everything goes to our proxy, and nothing is kept.
		nw_proxy_config_t proxy = nw_proxy_config_create_http_connect(nw_endpoint_create_host("127.0.0.1", text(settings[@"port"])), NULL);
		nw_proxy_config_set_username_and_password(proxy, text(settings[@"user"]), text(settings[@"password"]));
		pages.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore;
		pages.websiteDataStore.proxyConfigurations = @[proxy];

		// 3. No WebRTC, and no connection in advance when somebody clicks a link: they would go past the proxy and past
		// the list. piEmpty hears whether WebRTC is really gone. (2 is the list below, and 4 the certificate above.)
		// And no way for a file but saving it: WebKit's own view of a PDF hands it to other programs, and a page could
		// open macOS' window for sharing. What a page draws with WebGPU was black in one of two recordings.
		WKPreferences *p = pages.preferences;
		if (!switch_off(p, @[@"PeerConnectionEnabled", @"LinkPreconnect", @"PDFPluginEnabled", @"UnifiedPDFEnabled", @"WebShareEnabled", @"WebGPUEnabled"])) {
			piFail("WebKit can't be closed off");
			return;
		}

		p.javaScriptCanOpenWindowsAutomatically = NO;
		p.fraudulentWebsiteWarningEnabled = NO; // it asks others about each address
		pages.allowsAirPlayForMediaPlayback = NO;
		pages.upgradeKnownHostsToHTTPS = NO;
		pages.mediaTypesRequiringUserActionForPlayback = WKAudiovisualMediaTypeAll;
		pages.applicationNameForUserAgent = @"Version/26.0 Safari/605.1.15"; // old devices ask which browser it is
		if (@available(macOS 26.4, *)) {
			if (![settings[@"ours"] boolValue]) pages.defaultWebpagePreferences.securityRestrictionMode = WKSecurityRestrictionModeMaximizeCompatibility; // without the compiler for scripts
		}
		[pages.userContentController addUserScript:[[WKUserScript alloc] initWithSource:settings[@"script"] injectionTime:WKUserScriptInjectionTimeAtDocumentStart forMainFrameOnly:NO]];

		// 2. Only the device, also for what WebKit doesn't bring to the proxy: every address of this Mac itself.
		static WKContentRuleListStore *store;
		store = [WKContentRuleListStore storeWithURL:[NSURL fileURLWithPath:[settings[@"folder"] stringByAppendingPathComponent:@"rules"]]];
		[store compileContentRuleListForIdentifier:@"device" encodedContentRuleList:settings[@"rules"] completionHandler:^(WKContentRuleList *list, NSError *e) {
			if (!list) {
				piFail(text([@"the list of what is allowed: " stringByAppendingString:e.description ?: @"none"]));
				return;
			}
			[pages.userContentController addContentRuleList:list];
			[me show];
		}];
		return;
	}
	piFail("this needs macOS 14");
}

void pi_run(const char *json) {
	@autoreleasepool {
		settings = [NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:json length:strlen(json)] options:0 error:nil];
		words = settings[@"words"];
		certificate = [[NSData alloc] initWithBase64EncodedString:settings[@"certificate"] options:0];
		tabs = [NSMutableDictionary new];
		downloads = [NSMapTable strongToStrongObjectsMapTable];
		me = [PiWindow new];
		// What somebody types into a device stays as it is typed.
		[NSUserDefaults.standardUserDefaults setVolatileDomain:@{@"WebAutomaticQuoteSubstitutionEnabled": @NO, @"WebAutomaticDashSubstitutionEnabled": @NO, @"WebAutomaticTextReplacementEnabled": @NO,
			@"WebAutomaticSpellingCorrectionEnabled": @NO, @"WebContinuousSpellCheckingEnabled": @NO} forName:NSArgumentDomain];
		// Also behind other windows: what is recorded has to go on.
		static id awake __attribute__((unused));
		awake = [NSProcessInfo.processInfo beginActivityWithOptions:NSActivityUserInitiatedAllowingIdleSystemSleep reason:@"recording"];

		NSApplication *app = NSApplication.sharedApplication;
		app.activationPolicy = quiet() ? NSApplicationActivationPolicyAccessory : NSApplicationActivationPolicyRegular;
		app.delegate = me;
		NSMenu *all = [NSMenu new];
		menu(all, @"", @[@[@"hide", @"hide:", @"h"], @[@"endAll", @"piEnd:", @"q"]]);
		menu(all, word(@"edit"), @[@[@"undo", @"undo:", @"z"], @[@"redo", @"redo:", @"Z"], @[@"cut", @"cut:", @"x"], @[@"copy", @"copy:", @"c"], @[@"paste", @"paste:", @"v"], @[@"selectAll", @"selectAll:", @"a"]]);
		if (![settings[@"ours"] boolValue]) menu(all, word(@"page"), @[@[@"back", @"piBack:", @"["], @[@"reload", @"piReload:", @"r"]]);
		menu(all, word(@"window"), @[@[@"minimise", @"performMiniaturize:", @"m"], @[@"closeTab", @"piCloseTab:", @"w"]]);
		app.mainMenu = all;

		begin();
		[NSRunLoop.mainRunLoop addTimer:[NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *t) { piTick(); }] forMode:NSRunLoopCommonModes];
		[app run];
	}
}

void pi_later(void) { dispatch_async(dispatch_get_main_queue(), ^{ piDo(); }); }

void pi_bar(const char *state) {
	[bar callAsyncJavaScript:@"show(JSON.parse(state))" arguments:@{@"state": @(state)} inFrame:nil inContentWorld:WKContentWorld.pageWorld completionHandler:nil];
}

static CGFloat below; // the bar

void pi_layout(int points, int front) {
	NSSize s = window.contentView.bounds.size;
	below = MIN(ceil(points / window.backingScaleFactor), s.height);
	bar.frame = NSMakeRect(0, s.height - below, s.width, below);
	tabs[@(front)].page.frame = NSMakeRect(0, 0, s.width, s.height - below);
}

void pi_area(int *wide, int *high) {
	NSSize s = window.contentView.bounds.size;
	*wide = MAX(s.width, 1);
	*high = MAX(s.height - below, 1);
}

bool pi_hidden(void) { return window.miniaturized || NSApp.hidden; }

void pi_front(void) {
	if (quiet()) return;
	[window deminiaturize:nil];
	[window makeKeyAndOrderFront:nil];
	[NSApp activateIgnoringOtherApps:YES];
}

int pi_tab(void) {
	PiTab *t = [[PiTab alloc] initWith:pages];
	[t.page loadHTMLString:@"" baseURL:nil];
	return t.number;
}

void pi_open(int n, const char *address) { [tabs[@(n)].page loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@(address)]]]; }
void pi_show(int n, bool on) {
	PiPage *p = tabs[@(n)].page;
	p.hidden = !on;
	if (on) [window makeFirstResponder:p];
}
void pi_back(int n) { [tabs[@(n)].page goBack]; }
bool pi_may_go_back(int n) { return tabs[@(n)].page.canGoBack; }
void pi_again(int n) { [tabs[@(n)].page reload]; }
void pi_shut(int n) { [tabs[@(n)] shut]; }

// Each point of the window is one of the picture, also on a screen with more of them. That is enough to read
// everything, and a quarter of what would go to the recording.
void pi_photo(int n, int photo) {
	WKWebView *p = n ? tabs[@(n)].page : bar;
	const size_t wide = MAX(p.bounds.size.width, 1), high = MAX(p.bounds.size.height, 1);
	WKSnapshotConfiguration *c = [WKSnapshotConfiguration new];
	c.snapshotWidth = @(wide / window.backingScaleFactor);
	[p takeSnapshotWithConfiguration:c completionHandler:^(NSImage *i, NSError *e) {
		CGImageRef m = [i CGImageForProposedRect:NULL context:nil hints:nil];
		CGColorSpaceRef s = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
		CGContextRef to = m ? CGBitmapContextCreate(NULL, wide, high, 8, wide * 4, s, kCGImageAlphaNoneSkipFirst | kCGBitmapByteOrder32Little) : NULL;
		CGColorSpaceRelease(s);
		if (to) CGContextDrawImage(to, CGRectMake(0, 0, wide, high), m);
		piPhoto(photo, to ? CGBitmapContextGetData(to) : NULL, (int)wide, (int)high);
		CGContextRelease(to);
	}];
}

static pid_t process(int n) {
	PiPage *p = tabs[@(n)].page;
	return [p respondsToSelector:NSSelectorFromString(@"_webProcessIdentifier")] ? [[p valueForKey:@"_webProcessIdentifier"] intValue] : 0;
}
uint64_t pi_memory(int n) {
	struct rusage_info_v0 u;
	const pid_t p = process(n);
	return p > 0 && !proc_pid_rusage(p, RUSAGE_INFO_V0, (rusage_info_t *)&u) ? u.ri_phys_footprint : 0;
}
void pi_kill(int n) {
	const pid_t p = process(n);
	if (p > 0) kill(p, SIGKILL);
}

int pi_may_drag(int n, bool out) {
	NSDraggingSession *none = nil;
	return (int)[tabs[@(n)].page draggingSession:none sourceOperationMaskForDraggingContext:out ? NSDraggingContextOutsideApplication : NSDraggingContextWithinApplication];
}
void pi_click(int n, const char *script) { [tabs[@(n)].page evaluateJavaScript:@(script) completionHandler:nil]; }
