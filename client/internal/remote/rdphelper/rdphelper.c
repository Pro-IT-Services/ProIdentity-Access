/* rdphelper.exe, on a Mac rdphelper: FreeRDP in a closed process of its own. It is the only program that reads what
 * an RDP server sends, so it gets as little as possible: one connected socket, the memory for the picture, and lines
 * on standard input and output. They are described in server/remote/rdphelper/rdphelper.go, and whoever starts it
 * takes every right from it (start_windows.go and start_darwin.go there). It never asks anything, and writes nothing
 * anywhere.
 *   argv: <socket> <memory>, both the numbers of inherited handles, on a Mac of open files */
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#else
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>
#endif
#include <stdint.h>
#include <stdio.h>

#include <freerdp/addin.h>
#include <freerdp/channels/channels.h>
#include <freerdp/channels/cliprdr.h>
#include <freerdp/channels/disp.h>
#include <freerdp/client.h>
#include <freerdp/client/channels.h>
#include <freerdp/client/cliprdr.h>
#include <freerdp/client/cmdline.h>
#include <freerdp/client/disp.h>
#include <freerdp/codec/color.h>
#include <freerdp/crypto/crypto.h>
#include <freerdp/freerdp.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/input.h>
#include <freerdp/streamdump.h>
#include <freerdp/transport_io.h>
#include <winpr/crt.h>
#include <winpr/interlocked.h>
#include <winpr/string.h>
#include <winpr/synch.h>
#include <winpr/sysinfo.h>
#include <winpr/thread.h>
#include <winpr/user.h>
#include <winpr/wlog.h>

#ifndef _WIN32
/* What Windows brings and FreeRDP's own library for other systems doesn't. */
typedef struct { LONG left, top, right, bottom; } RECT;
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define ExitProcess _exit
/* The other side gets to know this name. It isn't told what this Mac is really called, and the box wouldn't tell. */
int gethostname(char* name, size_t n) { return strlcpy(name, "Mac", n) < n ? 0 : -1; }
#endif

/* The numbers of rdphelper.go and screen.go. */
enum { SIDE = 200, WIDTH = 3840, HEIGHT = 2160, STRIDE = WIDTH * 4, TEXT = 256 << 10, LINE = 8 << 20, PACKET = 1 << 16 };
/* Our own numbers for what is offered to Windows beside text: a list of files, and that they come from the internet.
 * The agent knows them, too (server/remote/agent/rdp/files.go). */
enum { LIST = 0xC001, ZONE = 0xC002, INTERNET = 3, MOST = 4 + 10000 * 592 /* bytes of a list */ };
/* So long Windows may take for the desktop after its first packet, in milliseconds. FreeRDP has one number for that
 * and for a line that takes nothing: 9 seconds, too short for a slow server. The agent ends it after 2 minutes, and
 * knows why, so ours is a little longer. */
enum { OPENING = 125000, STUCK = 9000 };

typedef struct
{
	uint8_t head[16];
	volatile LONG number; /* odd while the picture changes */
	uint8_t rest[44];
	uint8_t points[];
} memory;

static memory* g_memory;
static uintptr_t g_socket;
static rdpContext* g_rdp;
static CRITICAL_SECTION g_lock; /* for all below, because FreeRDP draws and hears in several threads */

static BOOL g_there;                                    /* there is a picture, of this size */
static uint32_t g_w, g_h;
static uint32_t g_want_w, g_want_h, g_scale = 100;      /* what the window has */
static ULONGLONG g_sent;                                /* when Windows was asked for it, and how often */
static int g_tries;
static DispClientContext* g_disp;                       /* not before Windows takes sizes */
static CliprdrClientContext* g_clip;
static BOOL g_to, g_from;                               /* files may be copied there, and from there */
static struct { BYTE* data; size_t n; UINT32 kind; } g_mine; /* what was pasted here: a text or a list of files */
static unsigned g_lists, g_answers, g_offer;            /* of the clipboard: sent, answered, and which one was the paste */
static UINT32 g_news, g_files;                          /* there is a text there, or files: Windows' numbers for them */
static struct { UINT32 kind[8]; unsigned asked, came; } g_asks; /* what somebody wants of it, in this order */
static struct { UINT32 number; BOOL on; } g_holds, g_read; /* the files there that Windows keeps for us, and our list that it has read and still needs */
static UINT32 g_offered;                                /* Windows' number for what was offered last */
static struct { uint8_t* points; int w, h, hot_x, hot_y, x, y; BOOL known; RECT shown; } g_pointer; /* Windows leaves drawing it to us. known: where it is */

static void say(const char* what, const char* more)
{
	EnterCriticalSection(&g_lock);
	printf(more ? "%s %s\n" : "%s\n", what, more);
	fflush(stdout);
	LeaveCriticalSection(&g_lock);
}

static void say_numbers(const char* format, unsigned a, unsigned b)
{
	char s[64];
	snprintf(s, sizeof(s), format, a, b);
	say(s, NULL);
}

static DECLSPEC_NORETURN void end(unsigned why)
{
	say_numbers("ended %u", why, 0);
	ExitProcess(0); /* nothing is tidied up: other threads may still use it, and the system keeps nothing of a process */
}

/* ---- The picture */

static BOOL fits(uint32_t w, uint32_t h) { return w >= SIDE && h >= SIDE && w <= WIDTH && h <= HEIGHT; }

static RECT inside(int x, int y, int w, int h)
{
	RECT r = { max(x, 0), max(y, 0), min(x + w, (int)g_w), min(y + h, (int)g_h) };
	return r;
}

static void copy(RECT r)
{
	const rdpGdi* g = g_rdp->gdi;
	for (LONG y = r.top; y < r.bottom && r.left < r.right; y++)
		memcpy(g_memory->points + (size_t)y * STRIDE + (size_t)r.left * 4, g->primary_buffer + (size_t)y * g->stride + (size_t)r.left * 4, (size_t)(r.right - r.left) * 4);
}

/* Shows what has changed, with the mouse pointer above it, and says so. "moved" means that it was only the pointer:
 * whoever records must know whether Windows still draws. The caller has the lock. */
static void show(const RECT* changed, int n, const char* word)
{
	if (!g_there)
		return;
	InterlockedIncrement(&g_memory->number);
	for (int i = 0; i < n; i++)
		copy(changed[i]);
	copy(g_pointer.shown);
	const RECT p = g_pointer.shown = g_pointer.points && g_pointer.known ? inside(g_pointer.x - g_pointer.hot_x, g_pointer.y - g_pointer.hot_y, g_pointer.w, g_pointer.h) : (RECT){ 0 };
	for (LONG y = p.top; y < p.bottom; y++)
		for (LONG x = p.left; x < p.right; x++)
		{
			const uint8_t* from = g_pointer.points + 4 * ((size_t)(y - g_pointer.y + g_pointer.hot_y) * g_pointer.w + (x - g_pointer.x + g_pointer.hot_x));
			uint8_t* to = g_memory->points + (size_t)y * STRIDE + (size_t)x * 4;
			for (int c = 0; c < 3; c++)
				to[c] = (uint8_t)((from[c] * from[3] + to[c] * (255 - from[3])) / 255);
		}
	InterlockedIncrement(&g_memory->number);
	say(word, NULL);
}

static BOOL begin_paint(rdpContext* c)
{
	HGDI_WND w = c->gdi->primary->hdc->hwnd;
	w->invalid->null = TRUE;
	w->ninvalid = 0;
	return TRUE;
}

static BOOL end_paint(rdpContext* c)
{
	HGDI_WND w = c->gdi->primary->hdc->hwnd;
	if (w->invalid->null || w->ninvalid < 1)
		return TRUE;
	EnterCriticalSection(&g_lock);
	RECT all[32];
	int n = 0;
	if (w->ninvalid > 32)
		all[n++] = inside(0, 0, WIDTH, HEIGHT);
	else
		for (; n < w->ninvalid; n++)
			all[n] = inside(w->cinvalid[n].x, w->cinvalid[n].y, w->cinvalid[n].w, w->cinvalid[n].h);
	show(all, n, "drawn");
	LeaveCriticalSection(&g_lock);
	return TRUE;
}

/* Now the desktop has the size that stands in the settings. It is empty, and that isn't "drawn": Windows may still
 * take long for the first picture. */
static BOOL sized(rdpContext* c)
{
	const UINT32 w = freerdp_settings_get_uint32(c->settings, FreeRDP_DesktopWidth), h = freerdp_settings_get_uint32(c->settings, FreeRDP_DesktopHeight);
	if (!fits(w, h) || c->gdi->width != (INT32)w || c->gdi->height != (INT32)h || c->gdi->stride < w * 4)
		return FALSE;
	EnterCriticalSection(&g_lock);
	g_w = w, g_h = h, g_there = TRUE, g_pointer.shown = (RECT){ 0 };
	say_numbers("size %u %u", w, h);
	const RECT all = inside(0, 0, WIDTH, HEIGHT);
	show(&all, 1, "moved");
	LeaveCriticalSection(&g_lock);
	return TRUE;
}

static BOOL resize(rdpContext* c)
{
	const UINT32 w = freerdp_settings_get_uint32(c->settings, FreeRDP_DesktopWidth), h = freerdp_settings_get_uint32(c->settings, FreeRDP_DesktopHeight);
	EnterCriticalSection(&g_lock);
	g_there = FALSE; /* the old picture goes away, and other threads may just want to read it */
	LeaveCriticalSection(&g_lock);
	if (!fits(w, h) || !gdi_resize(c->gdi, w, h) || !sized(c))
		end(0); /* nobody could see this desktop any more */
	return TRUE;
}

/* The pointer is the one of this struct or, without one, none. FreeRDP has checked its size. */
static BOOL pointer_new(rdpContext* c, rdpPointer* p)
{
	(void)c;
	return p->width <= 384 && p->height <= 384;
}
static void pointer_free(rdpContext* c, rdpPointer* p) { (void)c, (void)p; }

static BOOL pointer_set(rdpContext* c, rdpPointer* p)
{
	uint8_t* points = p ? calloc((size_t)p->width * p->height + 1, 4) : NULL;
	if (points && !freerdp_image_copy_from_pointer_data(points, PIXEL_FORMAT_BGRA32, p->width * 4, 0, 0, p->width, p->height, p->xorMaskData, p->lengthXorMask, p->andMaskData,
	                                                    p->lengthAndMask, p->xorBpp, &c->gdi->palette))
	{
		free(points);
		points = NULL;
	}
	EnterCriticalSection(&g_lock);
	free(g_pointer.points);
	g_pointer.points = points;
	if (points)
		g_pointer.w = (int)p->width, g_pointer.h = (int)p->height, g_pointer.hot_x = (int)p->xPos, g_pointer.hot_y = (int)p->yPos;
	show(NULL, 0, "moved");
	LeaveCriticalSection(&g_lock);
	return TRUE;
}
static BOOL pointer_none(rdpContext* c) { return pointer_set(c, NULL); }

/* An arrow, for when Windows wants its own one. */
static BOOL pointer_arrow(rdpContext* c)
{
	static const char* const lines[] = { "#", "##", "#.#", "#..#", "#...#", "#....#", "#.....#", "#......#", "#.......#", "#........#", "#.........#", "#......#####", "#...#..#", "#..##..#", "#.#  #..#", "##   #..#", "#     #..#", "      #..#", "       ##" };
	(void)c;
	uint8_t* points = calloc(12 * 19, 4);
	for (int y = 0; points && y < 19; y++)
		for (int x = 0; lines[y][x]; x++)
			memset(points + 4 * (y * 12 + x), lines[y][x] == '.' ? 255 : 0, 3), points[4 * (y * 12 + x) + 3] = lines[y][x] == ' ' ? 0 : 255;
	EnterCriticalSection(&g_lock);
	free(g_pointer.points);
	g_pointer.points = points, g_pointer.w = 12, g_pointer.h = 19, g_pointer.hot_x = g_pointer.hot_y = 0;
	show(NULL, 0, "moved");
	LeaveCriticalSection(&g_lock);
	return TRUE;
}

static BOOL pointer_at(rdpContext* c, UINT32 x, UINT32 y)
{
	(void)c;
	EnterCriticalSection(&g_lock);
	if (x < WIDTH && y < HEIGHT && (!g_pointer.known || (int)x != g_pointer.x || (int)y != g_pointer.y))
	{
		g_pointer.x = (int)x, g_pointer.y = (int)y, g_pointer.known = TRUE;
		if (g_pointer.points)
			show(NULL, 0, "moved");
	}
	LeaveCriticalSection(&g_lock);
	return TRUE;
}

/* ---- The size of the window */

/* Windows sometimes loses this in the first seconds, or takes it two seconds later. So it is asked again. */
static void ask_size(BOOL again)
{
	EnterCriticalSection(&g_lock);
	const BOOL late = g_tries > 0 && g_tries < 10 && GetTickCount64() - g_sent > 3000;
	DispClientContext* d = g_disp;
	DISPLAY_CONTROL_MONITOR_LAYOUT m = { .Flags = DISPLAY_CONTROL_MONITOR_PRIMARY, .Width = g_want_w, .Height = g_want_h, .DesktopScaleFactor = g_scale, .DeviceScaleFactor = 100 };
	const BOOL now = d && (g_want_w != g_w || g_want_h != g_h) && (late || !again);
	if (now)
		g_tries = again ? g_tries + 1 : 1, g_sent = GetTickCount64();
	LeaveCriticalSection(&g_lock);
	if (now)
		(void)d->SendMonitorLayout(d, 1, &m);
}

static UINT disp_takes(DispClientContext* d, UINT32 monitors, UINT32 a, UINT32 b)
{
	(void)monitors, (void)a, (void)b;
	EnterCriticalSection(&g_lock);
	g_disp = d;
	LeaveCriticalSection(&g_lock);
	ask_size(FALSE); /* the window may have changed since the login */
	return CHANNEL_RC_OK;
}

/* ---- The clipboard: only text and files, and only when the app has asked for it. What a file is called and what is
 * in it only goes through here. The app gives and takes it, and looks at it */

static UINT clip_offer(BOOL paste)
{
	CLIPRDR_FORMAT f[] = { { CF_UNICODETEXT, NULL }, { LIST, "FileGroupDescriptorW" }, { ZONE, "ZoneIdentifier" } };
	EnterCriticalSection(&g_lock);
	CliprdrClientContext* c = g_clip;
	CLIPRDR_FORMAT_LIST l = { .common = { .msgType = CB_FORMAT_LIST }, .numFormats = !g_mine.data ? 0 : g_mine.kind == LIST ? 2 : 1, .formats = g_mine.kind == LIST ? f + 1 : f };
	if (c)
	{
		g_lists++;
		if (paste)
			g_offer = g_lists;
	}
	LeaveCriticalSection(&g_lock);
	return c ? c->ClientFormatList(c, &l) : CHANNEL_RC_OK;
}

/* Offers something else from now on, or nothing. */
static void clip_mine(UINT32 kind, BYTE* data, size_t n)
{
	EnterCriticalSection(&g_lock);
	free(g_mine.data);
	g_mine.data = data, g_mine.n = n, g_mine.kind = kind;
	LeaveCriticalSection(&g_lock);
	clip_offer(data != NULL);
}

static UINT clip_ready(CliprdrClientContext* c, const CLIPRDR_MONITOR_READY* r)
{
	(void)r;
	/* Without files Windows hears that there are none. A lock keeps what is just being copied when there is something new. */
	const UINT32 files = CB_USE_LONG_FORMAT_NAMES | CB_STREAM_FILECLIP_ENABLED | CB_FILECLIP_NO_FILE_PATHS | CB_CAN_LOCK_CLIPDATA | CB_HUGE_FILE_SUPPORT_ENABLED;
	CLIPRDR_GENERAL_CAPABILITY_SET g = { CB_CAPSTYPE_GENERAL, 12, CB_CAPS_VERSION_2, g_to || g_from ? files : 0 };
	const CLIPRDR_CAPABILITIES caps = { .cCapabilitiesSets = 1, .capabilitySets = (CLIPRDR_CAPABILITY_SET*)&g };
	const UINT rc = c->ClientCapabilities(c, &caps);
	EnterCriticalSection(&g_lock);
	g_clip = c;
	const BOOL paste = g_mine.data != NULL;
	LeaveCriticalSection(&g_lock);
	return rc ? rc : clip_offer(paste);
}

static UINT clip_answered(CliprdrClientContext* c, const CLIPRDR_FORMAT_LIST_RESPONSE* r)
{
	(void)c;
	EnterCriticalSection(&g_lock);
	if (++g_answers == g_offer && r->common.msgFlags == CB_RESPONSE_OK)
		say("offered", NULL);
	LeaveCriticalSection(&g_lock);
	return CHANNEL_RC_OK;
}

static UINT clip_news(CliprdrClientContext* c, const CLIPRDR_FORMAT_LIST* l)
{
	UINT32 text = 0, files = 0;
	for (UINT32 i = 0; i < l->numFormats; i++)
	{
		const CLIPRDR_FORMAT* f = &l->formats[i];
		if (f->formatId == CF_UNICODETEXT)
			text = f->formatId;
		else if (f->formatName && !strcmp(f->formatName, "FileGroupDescriptorW"))
			files = f->formatId;
	}
	EnterCriticalSection(&g_lock);
	g_news = text, g_files = files;
	LeaveCriticalSection(&g_lock);
	const CLIPRDR_FORMAT_LIST_RESPONSE r = { .common = { .msgType = CB_FORMAT_LIST_RESPONSE, .msgFlags = CB_RESPONSE_OK } };
	const UINT rc = c->ClientFormatListResponse(c, &r);
	if (text)
		say("news", NULL);
	else if (files)
		say("files", NULL);
	return rc;
}

static UINT clip_wanted(CliprdrClientContext* c, const CLIPRDR_FORMAT_DATA_REQUEST* q)
{
	static const BYTE zone[] = { INTERNET, 0, 0, 0 };
	BYTE* copy = NULL;
	size_t n = 0;
	BOOL list = FALSE;
	EnterCriticalSection(&g_lock);
	if (g_mine.data && q->requestedFormatId == g_mine.kind && g_mine.kind == CF_UNICODETEXT)
	{
		copy = (BYTE*)ConvertUtf8ToWCharAlloc((const char*)g_mine.data, &n);
		n = (n + 1) * 2;
	}
	else if (g_mine.data && q->requestedFormatId == g_mine.kind)
	{
		copy = g_mine.data, n = g_mine.n, g_mine.data = NULL; /* Windows reads a list once, and then the offer is over */
		g_read.number = g_offered, g_read.on = list = TRUE;
	}
	else if (q->requestedFormatId == ZONE && (copy = malloc(n = sizeof(zone)))) /* also when something else is offered already: Explorer asks after each file */
		memcpy(copy, zone, n);
	LeaveCriticalSection(&g_lock);
	const CLIPRDR_FORMAT_DATA_RESPONSE r = { .common = { .msgType = CB_FORMAT_DATA_RESPONSE, .msgFlags = copy ? CB_RESPONSE_OK : CB_RESPONSE_FAIL, .dataLen = copy ? (UINT32)n : 0 },
		                                     .requestedFormatData = copy };
	UINT rc = c->ClientFormatDataResponse(c, &r);
	free(copy);
	if (list)
	{
		say("taken", NULL);
		rc = rc ? rc : clip_offer(FALSE);
	}
	return rc;
}

/* Windows keeps what we have offered, and later it needs that no more. */
static UINT clip_kept(CliprdrClientContext* c, const CLIPRDR_LOCK_CLIPBOARD_DATA* l)
{
	(void)c;
	g_offered = l->clipDataId;
	return CHANNEL_RC_OK;
}

static UINT clip_left(CliprdrClientContext* c, const CLIPRDR_UNLOCK_CLIPBOARD_DATA* l)
{
	(void)c;
	if (g_read.on && g_read.number == l->clipDataId)
	{
		g_read.on = FALSE;
		say("over", NULL);
	}
	return CHANNEL_RC_OK;
}

/* Windows keeps the files there of which the app gets the list, also when somebody copies something else there. FALSE:
 * nobody needs them any more. */
static void clip_hold(BOOL on)
{
	EnterCriticalSection(&g_lock);
	CliprdrClientContext* c = g_clip;
	const CLIPRDR_UNLOCK_CLIPBOARD_DATA old = { .common = { .msgType = CB_UNLOCK_CLIPDATA }, .clipDataId = g_holds.number };
	const BOOL held = g_holds.on;
	g_holds.on = on;
	const CLIPRDR_LOCK_CLIPBOARD_DATA next = { .common = { .msgType = CB_LOCK_CLIPDATA }, .clipDataId = on ? ++g_holds.number : 0 };
	LeaveCriticalSection(&g_lock);
	if (c && held)
		c->ClientUnlockClipboardData(c, &old);
	if (c && on)
		c->ClientLockClipboardData(c, &next);
}

/* Asks for the text there, or for the list of files. Without one the answer is empty. */
static void clip_ask(UINT32 kind, const char* answer)
{
	EnterCriticalSection(&g_lock);
	CliprdrClientContext* c = kind && g_asks.asked - g_asks.came < 8 ? g_clip : NULL;
	if (c)
		g_asks.kind[g_asks.asked++ % 8] = kind;
	LeaveCriticalSection(&g_lock);
	const CLIPRDR_FORMAT_DATA_REQUEST q = { .common = { .msgType = CB_FORMAT_DATA_REQUEST, .dataLen = 4 }, .requestedFormatId = kind };
	if (c)
		c->ClientFormatDataRequest(c, &q);
	else
		say(answer, "");
}

/* Says something with data behind it. */
static void say_data(const char* what, const BYTE* data, size_t n)
{
	char* b = data && n ? crypto_base64_encode(data, n) : NULL;
	say(what, b ? b : "");
	free(b);
}

static UINT clip_came(CliprdrClientContext* c, const CLIPRDR_FORMAT_DATA_RESPONSE* r)
{
	(void)c;
	EnterCriticalSection(&g_lock);
	const UINT32 asked = g_asks.asked == g_asks.came ? 0 : g_asks.kind[g_asks.came++ % 8];
	LeaveCriticalSection(&g_lock);
	const size_t n = r->common.msgFlags == CB_RESPONSE_OK && r->requestedFormatData ? r->common.dataLen : 0;
	if (asked == CF_UNICODETEXT)
	{
		const WCHAR* w = (const WCHAR*)r->requestedFormatData;
		const size_t len = n ? _wcsnlen(w, n / 2) : 0;
		size_t bytes = 0;
		char* u = len > TEXT ? NULL : ConvertWCharNToUtf8Alloc(w, len, &bytes);
		if (len > TEXT || (u && bytes > TEXT))
			say("long", NULL);
		else
			say_data("text", (BYTE*)u, len ? bytes : 0);
		free(u);
	}
	else if (asked && n > MOST)
		say("many", NULL);
	else if (asked)
		say_data("list", r->requestedFormatData, n);
	return CHANNEL_RC_OK;
}

/* Gives Windows a part of a file. Without one it hears that it doesn't get it. */
static void give(unsigned number, const BYTE* data, size_t n)
{
	EnterCriticalSection(&g_lock);
	CliprdrClientContext* c = g_clip;
	LeaveCriticalSection(&g_lock);
	const CLIPRDR_FILE_CONTENTS_RESPONSE r = { .common = { .msgType = CB_FILECONTENTS_RESPONSE, .msgFlags = data ? CB_RESPONSE_OK : CB_RESPONSE_FAIL }, .streamId = number, .cbRequested = (UINT32)n, .requestedData = data };
	if (c)
		c->ClientFileContentsResponse(c, &r);
}

/* Windows wants a part of a file, or only how large it is. */
static UINT clip_reads(CliprdrClientContext* c, const CLIPRDR_FILE_CONTENTS_REQUEST* q)
{
	(void)c;
	char s[100];
	if (!q->haveClipDataId || !g_read.on || q->clipDataId != g_read.number)
		return give(q->streamId, NULL, 0), CHANNEL_RC_OK; /* of a list that it has had before. Only the last one counts */
	if (q->dwFlags == FILECONTENTS_SIZE)
		snprintf(s, sizeof(s), "large %u %u", q->streamId, q->listIndex);
	else
		snprintf(s, sizeof(s), "want %u %u %llu %u", q->streamId, q->listIndex, (unsigned long long)q->nPositionHigh << 32 | q->nPositionLow, q->cbRequested);
	say(s, NULL);
	return CHANNEL_RC_OK;
}

static UINT clip_read(CliprdrClientContext* c, const CLIPRDR_FILE_CONTENTS_RESPONSE* r)
{
	(void)c;
	char s[40];
	const BOOL ok = r->common.msgFlags == CB_RESPONSE_OK;
	snprintf(s, sizeof(s), ok ? "bytes %u" : "refuse %u", r->streamId);
	if (ok)
		say_data(s, r->requestedData, r->cbRequested);
	else
		say(s, NULL);
	return CHANNEL_RC_OK;
}


/* ---- FreeRDP */

static void on_channel(void* ctx, const ChannelConnectedEventArgs* e)
{
	if (!strcmp(e->name, DISP_DVC_CHANNEL_NAME))
		((DispClientContext*)e->pInterface)->DisplayControlCaps = disp_takes;
	else if (!strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME))
	{
		CliprdrClientContext* c = e->pInterface;
		c->MonitorReady = clip_ready;
		c->ServerFormatList = clip_news;
		c->ServerFormatListResponse = clip_answered;
		c->ServerFormatDataRequest = clip_wanted;
		c->ServerFormatDataResponse = clip_came;
		c->ServerLockClipboardData = clip_kept;
		c->ServerUnlockClipboardData = clip_left;
		c->ServerFileContentsRequest = clip_reads;
		c->ServerFileContentsResponse = clip_read;
	}
	else
		freerdp_client_OnChannelConnectedEventHandler(ctx, e);
}

static void off_channel(void* ctx, const ChannelDisconnectedEventArgs* e)
{
	EnterCriticalSection(&g_lock);
	if (!strcmp(e->name, DISP_DVC_CHANNEL_NAME))
		g_disp = NULL;
	else if (!strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME))
		g_clip = NULL;
	LeaveCriticalSection(&g_lock);
	freerdp_client_OnChannelDisconnectedEventHandler(ctx, e);
}

static BOOL pre_connect(freerdp* f)
{
	return PubSub_SubscribeChannelConnected(f->context->pubSub, on_channel) >= 0 && PubSub_SubscribeChannelDisconnected(f->context->pubSub, off_channel) >= 0;
}

static BOOL post_connect(freerdp* f)
{
	if (!gdi_init(f, PIXEL_FORMAT_BGRX32))
		return FALSE;
	rdpUpdate* u = f->context->update;
	u->BeginPaint = begin_paint;
	u->EndPaint = end_paint;
	u->DesktopResize = resize;
	const rdpPointer p = { .size = sizeof(rdpPointer), .New = pointer_new, .Free = pointer_free, .Set = pointer_set, .SetNull = pointer_none, .SetDefault = pointer_arrow, .SetPosition = pointer_at };
	graphics_register_pointer(f->context->graphics, &p);
	if (!sized(f->context))
		return FALSE;
	say("open", NULL);
	return TRUE;
}

/* Exactly these channels. FreeRDP's own list would add others by itself, for example sound and drives. */
static BOOL load_channels(freerdp* f)
{
	rdpSettings* s = f->context->settings;
	const char* const gfx[] = { "rdpgfx" };
	const char* const disp[] = { "disp" };
	if (!freerdp_client_add_dynamic_channel(s, 1, gfx) || !freerdp_client_add_dynamic_channel(s, 1, disp) || !freerdp_settings_set_bool(s, FreeRDP_SupportDynamicChannels, TRUE))
		return FALSE;
	const char* const names[] = { "cliprdr", "drdynvc" };
	for (int i = 0; i < 2; i++)
	{
		PVIRTUALCHANNELENTRYEX e = WINPR_FUNC_PTR_CAST(freerdp_load_channel_addin_entry(names[i], NULL, NULL, FREERDP_ADDIN_CHANNEL_STATIC | FREERDP_ADDIN_CHANNEL_ENTRYEX), PVIRTUALCHANNELENTRYEX);
		if (!e || freerdp_channels_client_load_ex(f->context->channels, s, e, s) != 0)
			return FALSE;
	}
	return TRUE;
}

/* FreeRDP's own functions ask on standard input. Here that is the channel for commands, so a "y" in it would
 * count as "trust this certificate". This program never asks: only the certificate that was named counts. */
static int no_certificate(freerdp* f, const BYTE* pem, size_t n, const char* host, UINT16 port, DWORD flags)
{
	(void)pem, (void)n, (void)host, (void)port, (void)flags;
	freerdp_set_last_error(f->context, FREERDP_ERROR_CONNECT_CANCELLED); /* reach.WhyOf: changed */
	return -1;
}

static BOOL no_question(freerdp* f, char** user, char** password, char** domain, rdp_auth_reason why)
{
	(void)f, (void)user, (void)password, (void)domain, (void)why;
	return FALSE;
}

static BOOL client_new(freerdp* f, rdpContext* c)
{
	(void)c;
	f->PreConnect = pre_connect;
	f->PostConnect = post_connect;
	return TRUE;
}
static void client_free(freerdp* f, rdpContext* c) { (void)f, (void)c; }

/* "feed": the socket brings what Windows has sent to somebody else's window, and between it where the pointer is.
 * Nothing is ever sent back. */
static BOOL take(void* p, size_t n)
{
	for (char* b = p; n > 0;)
	{
		const int r = (int)recv(g_socket, b, (int)n, 0);
		if (r <= 0)
			return FALSE;
		b += r;
		n -= (size_t)r;
	}
	return TRUE;
}

static int feed_read(rdpTransport* t, wStream* s)
{
	(void)t;
	UINT32 n = 0, at[2];
	while (take(&n, 4) && n == 0)
	{
		if (!take(at, sizeof(at)))
			return -1;
		pointer_at(g_rdp, at[0], at[1]);
	}
	if (n < 2 || n > PACKET || !Stream_EnsureRemainingCapacity(s, n) || !take(Stream_Pointer(s), n))
		return -1;
	Stream_Seek(s, n);
	Stream_SealLength(s);
	Stream_ResetPosition(s);
	return 1;
}

static BOOL feed(void)
{
	rdpSettings* s = g_rdp->settings;
	if (!freerdp_settings_set_string(s, FreeRDP_TransportDumpFile, "none") || !freerdp_settings_set_bool(s, FreeRDP_TransportDumpReplay, TRUE) ||
	    !freerdp_settings_set_bool(s, FreeRDP_TransportDumpReplayNodelay, TRUE) || !stream_dump_register_handlers(g_rdp, CONNECTION_STATE_MCS_CREATE_REQUEST, FALSE))
		return FALSE;
	rdpTransportIo io = *freerdp_get_io_callbacks(g_rdp);
	io.ReadPdu = feed_read;
	return freerdp_set_io_callbacks(g_rdp, &io);
}

/* ---- The commands */

static char g_line[LINE];

static char* read_line(void)
{
	if (!fgets(g_line, sizeof(g_line), stdin) || !strchr(g_line, '\n'))
		ExitProcess(0); /* the app has gone */
	g_line[strcspn(g_line, "\n")] = 0;
	return g_line;
}

/* What stands behind the command, which is base64, with a zero behind it. NULL: it isn't there. */
static char* data_of(const char* line, const char* command, size_t* size)
{
	const size_t k = strlen(command);
	if (strncmp(line, command, k) || line[k] != ' ')
		return NULL;
	size_t n = 0;
	BYTE* t = NULL;
	if (line[k + 1])
		crypto_base64_decode(line + k + 1, strlen(line + k + 1), &t, &n);
	char* out = calloc(1, n + 1);
	if (out && t)
		memcpy(out, t, n);
	if (t)
		SecureZeroMemory(t, n);
	free(t);
	if (size)
		*size = n;
	return out;
}
static char* text_of(const char* line, const char* command) { return data_of(line, command, NULL); }

static BOOL is_window(const char* line)
{
	unsigned a, b;
	char rest;
	if (sscanf(line, "size %u %u%c", &a, &b, &rest) == 2 && fits(a, b))
		g_want_w = a & ~1u, g_want_h = b;
	else if (sscanf(line, "scale %u%c", &a, &rest) == 1 && a >= 100 && a <= 500)
		g_scale = a;
	else
		return FALSE;
	return TRUE;
}

/* Everything until "go" or "feed". */
static BOOL settings(BOOL* feeds)
{
	rdpSettings* s = g_rdp->settings;
	for (;;)
	{
		static const struct { const char* command; FreeRDP_Settings_Keys_String key; } texts[] = { { "user", FreeRDP_Username }, { "domain", FreeRDP_Domain }, { "password", FreeRDP_Password }, { "name", FreeRDP_ClientHostname } };
		const char* l = read_line();
		char sum[65], rest, *v;
		unsigned a, b;
		BOOL ok = FALSE;
		if (!strcmp(l, "go"))
			return TRUE;
		if (!strcmp(l, "feed"))
			return *feeds = TRUE, feed();
		for (size_t i = 0; i < ARRAYSIZE(texts) && !ok; i++)
			if ((v = text_of(l, texts[i].command)))
			{
				ok = freerdp_settings_set_string(s, texts[i].key, v);
				SecureZeroMemory(v, strlen(v));
				free(v);
			}
		if (!ok && sscanf(l, "certificate %64[0-9a-f]%c", sum, &rest) == 1 && strlen(sum) == 64)
		{
			char named[80];
			snprintf(named, sizeof(named), "sha256:%s", sum);
			ok = freerdp_settings_set_string(s, FreeRDP_CertificateAcceptedFingerprints, named);
		}
		else if (!ok && sscanf(l, "files %u %u%c", &a, &b, &rest) == 2)
			g_to = a != 0, g_from = b != 0, ok = TRUE;
		else if (!ok && sscanf(l, "layout %x%c", &a, &rest) == 1)
			ok = freerdp_settings_set_uint32(s, FreeRDP_KeyboardLayout, a);
		else if (!ok)
			ok = is_window(l);
		SecureZeroMemory(g_line, sizeof(g_line));
		if (!ok)
			return FALSE;
	}
}

/* Windows takes at most 255 at once. */
static void wheel(int d, unsigned flags, unsigned x, unsigned y)
{
	for (int one; d; d -= one)
	{
		one = max(min(d, 240), -240);
		freerdp_input_send_mouse_event(g_rdp->input, (UINT16)(flags | (one < 0 ? PTR_FLAGS_WHEEL_NEGATIVE | (0x100 + one) : one)), (UINT16)x, (UINT16)y);
	}
}

static void want(unsigned number, unsigned file, unsigned long long at, unsigned n)
{
	EnterCriticalSection(&g_lock);
	CliprdrClientContext* c = g_clip;
	LeaveCriticalSection(&g_lock);
	const CLIPRDR_FILE_CONTENTS_REQUEST q = { .common = { .msgType = CB_FILECONTENTS_REQUEST }, .streamId = number, .listIndex = file, .dwFlags = FILECONTENTS_RANGE, .nPositionLow = (UINT32)at, .nPositionHigh = (UINT32)(at >> 32), .cbRequested = n, .haveClipDataId = TRUE, .clipDataId = g_holds.number };
	char no[40];
	snprintf(no, sizeof(no), "refuse %u", number);
	if (!c || c->ClientFileContentsRequest(c, &q))
		say(no, NULL);
}

/* With "feed" there are none, and it ends with standard input. */
static DWORD WINAPI commands(void* feeds)
{
	static const UINT16 buttons[] = { 0, PTR_FLAGS_BUTTON1, PTR_FLAGS_BUTTON2, PTR_FLAGS_BUTTON3, PTR_XFLAGS_BUTTON1, PTR_XFLAGS_BUTTON2 };
	rdpInput* in = g_rdp->input;
	for (;;)
	{
		const char* l = read_line();
		unsigned a, b, x, y;
		unsigned long long at;
		size_t n;
		int d;
		char rest, *v, *end_of;
		if (feeds)
			end(0);
		else if (sscanf(l, "mouse %u %u%c", &x, &y, &rest) == 2)
		{
			freerdp_input_send_mouse_event(in, PTR_FLAGS_MOVE, (UINT16)x, (UINT16)y);
			pointer_at(g_rdp, x, y);
		}
		else if (sscanf(l, "key %u %u%c", &a, &b, &rest) == 2)
			freerdp_input_send_keyboard_event_ex(in, b != 0, FALSE, a);
		else if (sscanf(l, "locks %u%c", &a, &rest) == 1)
			freerdp_input_send_synchronize_event(in, a & (KBD_SYNC_SCROLL_LOCK | KBD_SYNC_NUM_LOCK | KBD_SYNC_CAPS_LOCK));
		else if (sscanf(l, "button %u %u %u %u%c", &a, &b, &x, &y, &rest) == 4 && a >= 1 && a <= 5)
		{
			if (a > 3)
				freerdp_input_send_extended_mouse_event(in, (UINT16)((b ? PTR_XFLAGS_DOWN : 0) | buttons[a]), (UINT16)x, (UINT16)y);
			else
				freerdp_input_send_mouse_event(in, (UINT16)((b ? PTR_FLAGS_DOWN : 0) | buttons[a]), (UINT16)x, (UINT16)y);
			pointer_at(g_rdp, x, y);
		}
		else if (sscanf(l, "wheel %d %u %u%c", &d, &x, &y, &rest) == 3)
			wheel(d, PTR_FLAGS_WHEEL, x, y);
		else if (sscanf(l, "across %d %u %u%c", &d, &x, &y, &rest) == 3)
			wheel(d, PTR_FLAGS_HWHEEL, x, y);
		else if (!strncmp(l, "size ", 5))
		{
			EnterCriticalSection(&g_lock);
			const BOOL ok = is_window(l);
			LeaveCriticalSection(&g_lock);
			if (!ok)
				end(0);
			ask_size(FALSE);
		}
		else if ((v = text_of(l, "paste")))
			clip_mine(CF_UNICODETEXT, (BYTE*)v, 0);
		else if (!strcmp(l, "copy"))
			clip_ask(g_news, "text");
		else if (g_to && (v = data_of(l, "offer", &n)))
			clip_mine(LIST, (BYTE*)v, n);
		else if (!strcmp(l, "nothing"))
			clip_mine(0, NULL, 0);
		else if (g_to && !strncmp(l, "bytes ", 6) && (a = strtoul(l + 6, &end_of, 10), *end_of == ' ') && (v = data_of(end_of, "", &n)))
		{
			give(a, (BYTE*)v, n);
			free(v);
		}
		else if (g_to && sscanf(l, "refuse %u%c", &a, &rest) == 1)
			give(a, NULL, 0);
		else if (g_from && !strcmp(l, "list"))
		{
			clip_hold(TRUE);
			clip_ask(g_files, "list");
		}
		else if (g_from && !strcmp(l, "enough"))
			clip_hold(FALSE);
		else if (g_from && sscanf(l, "want %u %u %llu %u%c", &a, &b, &at, &x, &rest) == 4)
			want(a, b, at, x);
		else
			end(0);
	}
}

/* No report of a crash, which could have the password in it. */
#ifdef _WIN32
static memory* begin(uintptr_t handle)
{
	WSADATA wsa;
	SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
	return WSAStartup(MAKEWORD(2, 2), &wsa) ? NULL : MapViewOfFile((HANDLE)handle, FILE_MAP_WRITE, 0, 0, sizeof(memory) + (size_t)STRIDE * HEIGHT);
}
#else
static memory* begin(uintptr_t file)
{
	static const int crashes[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT, SIGTRAP, SIGSYS };
	for (size_t i = 0; i < ARRAYSIZE(crashes); i++)
		(void)signal(crashes[i], _exit);
	(void)signal(SIGPIPE, SIG_IGN);
	(void)setenv("HOME", "/", 1); /* FreeRDP doesn't begin without one. In the box it finds nothing there */
	void* m = mmap(NULL, sizeof(memory) + (size_t)STRIDE * HEIGHT, PROT_READ | PROT_WRITE, MAP_SHARED, (int)file, 0);
	return m == MAP_FAILED ? NULL : m;
}
#endif

int main(int argc, char** argv)
{
	if (argc != 3)
		return 2;
	InitializeCriticalSection(&g_lock);
	g_socket = strtoull(argv[1], NULL, 10);
	g_memory = begin(strtoull(argv[2], NULL, 10));
	RDP_CLIENT_ENTRY_POINTS e = { .Version = RDP_CLIENT_INTERFACE_VERSION, .Size = sizeof(RDP_CLIENT_ENTRY_POINTS_V1), .ContextSize = sizeof(rdpClientContext), .ClientNew = client_new, .ClientFree = client_free };
	if (!g_memory || !WLog_SetLogLevel(WLog_GetRoot(), WLOG_OFF) || !(g_rdp = freerdp_client_context_new(&e)))
		return 2;

	freerdp* f = g_rdp->instance;
	rdpSettings* s = g_rdp->settings;
	f->LoadChannels = load_channels;
	f->VerifyX509Certificate = no_certificate;
	f->VerifyCertificateEx = NULL;
	f->VerifyChangedCertificateEx = NULL;
	f->AuthenticateEx = no_question;
	f->PresentGatewayMessage = NULL;
	f->GetAccessToken = NULL;
	BOOL feeds = FALSE;
	const struct { FreeRDP_Settings_Keys_Bool key; BOOL is; } fixed[] = {
		{ FreeRDP_ExternalCertificateManagement, TRUE }, /* only the certificate that was named */
		{ FreeRDP_NlaSecurity, TRUE }, { FreeRDP_TlsSecurity, FALSE }, { FreeRDP_RdpSecurity, FALSE },
		{ FreeRDP_AutoReconnectionEnabled, FALSE },   /* a new connection needs a new approval */
		{ FreeRDP_CompressionEnabled, FALSE },        /* the agent must be able to read it */
		{ FreeRDP_SuppressOutput, FALSE },            /* never ask to stop drawing: then nothing would be recorded */
		{ FreeRDP_SupportMultitransport, FALSE },     /* only this one stream */
		{ FreeRDP_BitmapCachePersistEnabled, FALSE }, /* no pictures on disk */
		{ FreeRDP_SupportGraphicsPipeline, TRUE }, { FreeRDP_GfxH264, FALSE }, { FreeRDP_HasHorizontalWheel, TRUE },
		{ FreeRDP_RedirectClipboard, TRUE }, { FreeRDP_DynamicResolutionUpdate, TRUE }, { FreeRDP_SupportDisplayControl, TRUE },
		{ FreeRDP_RedirectDrives, FALSE }, { FreeRDP_RedirectSmartCards, FALSE }, { FreeRDP_AudioPlayback, FALSE }, { FreeRDP_AudioCapture, FALSE },
	};
	BOOL ok = settings(&feeds);
	for (size_t i = 0; i < ARRAYSIZE(fixed); i++)
		ok = ok && freerdp_settings_set_bool(s, fixed[i].key, fixed[i].is);
	ok = ok && fits(g_want_w, g_want_h) && freerdp_settings_set_string(s, FreeRDP_ConfigPath, "none") &&
	     freerdp_settings_set_string(s, FreeRDP_ServerHostname, "|") && freerdp_settings_set_uint32(s, FreeRDP_ServerPort, feeds ? 3389 : (UINT32)g_socket) && /* "|": the port is an open socket */
	     freerdp_settings_set_uint32(s, FreeRDP_DesktopWidth, g_want_w) && freerdp_settings_set_uint32(s, FreeRDP_DesktopHeight, g_want_h) &&
	     freerdp_settings_set_uint32(s, FreeRDP_DesktopScaleFactor, g_scale) && freerdp_settings_set_uint32(s, FreeRDP_DeviceScaleFactor, 100) &&
	     freerdp_settings_set_uint32(s, FreeRDP_TcpAckTimeout, OPENING) &&
	     freerdp_settings_set_uint32(s, FreeRDP_ColorDepth, 32) && freerdp_settings_set_uint32(s, FreeRDP_MultitransportFlags, 0) &&
	     freerdp_settings_set_uint32(s, FreeRDP_GfxCapsFilter, 1 << 3) && /* 10.1 always means H.264 */
	     freerdp_settings_set_uint32(s, FreeRDP_ClipboardFeatureMask, CLIPRDR_FLAG_LOCAL_TO_REMOTE | CLIPRDR_FLAG_REMOTE_TO_LOCAL |
	                                 (g_to ? CLIPRDR_FLAG_LOCAL_TO_REMOTE_FILES : 0) | (g_from ? CLIPRDR_FLAG_REMOTE_TO_LOCAL_FILES : 0));
	if (!ok || !freerdp_connect(f))
		end(ok ? freerdp_get_last_error(g_rdp) : 0);
	(void)freerdp_settings_set_string(s, FreeRDP_Password, NULL); /* the login is over */
	(void)freerdp_settings_set_uint32(s, FreeRDP_TcpAckTimeout, STUCK);
	pointer_arrow(g_rdp);
	if (!CreateThread(NULL, 0, commands, feeds ? &feeds : NULL, 0, NULL))
		end(0);
	while (!freerdp_shall_disconnect_context(g_rdp))
	{
		HANDLE h[MAXIMUM_WAIT_OBJECTS];
		const DWORD n = freerdp_get_event_handles(g_rdp, h, MAXIMUM_WAIT_OBJECTS);
		if (n == 0 || WaitForMultipleObjects(n, h, FALSE, 500) == WAIT_FAILED || !freerdp_check_event_handles(g_rdp))
			break;
		ask_size(TRUE);
	}
	end(freerdp_get_last_error(g_rdp));
}
