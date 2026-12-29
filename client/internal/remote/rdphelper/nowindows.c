/* FreeRDP and OpenSSL use a few functions of user32, shell32, ole32, credui and dbghelp that this program never needs.
 * Here they get empty ones, so none of these libraries is loaded and the app can start the helper with the window part of
 * Windows' kernel closed (win32k): no clipboard, no picture of the admin's screen, no windows.
 * shlwapi is here, too: up to Windows Server 2019 it loads user32, and then the helper doesn't start in its box. */
#include <winsock2.h>
#include <windows.h>

static DWORD upper(LPWSTR s, DWORD n)
{
	return (DWORD)LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_UPPERCASE, s, (int)n, s, (int)n, NULL, NULL, 0);
}
static DWORD WINAPI upper_w(LPWSTR s, DWORD n) { return upper(s, n); }
static DWORD WINAPI upper_a(LPSTR s, DWORD n)
{
	for (DWORD i = 0; i < n; i++)
		if (s[i] >= 'a' && s[i] <= 'z')
			s[i] -= 32;
	return n;
}
static LPSTR WINAPI upper_1(LPSTR s)
{
	if ((ULONG_PTR)s < 0x10000)
		return (LPSTR)(ULONG_PTR)((ULONG_PTR)s >= 'a' && (ULONG_PTR)s <= 'z' ? (ULONG_PTR)s - 32 : (ULONG_PTR)s);
	upper_a(s, (DWORD)strlen(s));
	return s;
}
static BOOL WINAPI relative(LPCSTR s) { return !s || (s[0] != '\\' && s[0] != '/' && !(s[0] && s[1] == ':')); }
static ULONG_PTR WINAPI none(void) { return 0; }                      /* NULL or FALSE */
static ULONG_PTR WINAPI failed(void) { return ERROR_CALL_NOT_IMPLEMENTED; } /* an error number */
static LONG WINAPI no_folder(void) { return (LONG)0x80070002; }

#define USE(name, f) void* __imp_##name = (void*)f; __asm__(".text\n.globl " #name "\n" #name ": jmp *__imp_" #name "(%rip)\n")
USE(CharUpperA, upper_1);
USE(CharUpperBuffA, upper_a);
USE(CharUpperBuffW, upper_w);
USE(GetProcessWindowStation, none);
USE(GetUserObjectInformationW, none);
USE(MessageBoxW, none);
USE(SHGetKnownFolderPath, no_folder);
USE(SHCreateDirectoryExA, failed);
USE(SHCreateDirectoryExW, failed);
USE(CoTaskMemFree, none);
USE(CredUICmdLinePromptForCredentialsW, failed);
USE(SymInitialize, none);
USE(SymFromAddr, none);
USE(SymGetLineFromAddr64, none);
USE(PathIsRelativeA, relative);
USE(PathFileExistsW, none); /* it has no files */
USE(PathIsURLA, none);
