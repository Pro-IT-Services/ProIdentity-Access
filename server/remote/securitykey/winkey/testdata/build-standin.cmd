@echo off
rem Builds the stand-in for webauthn.dll. Usage: build-standin.cmd <output folder>
rem Needs Visual Studio with C++ and the Windows SDK. Installs and registers nothing.
setlocal
call "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
if not exist "%~1" mkdir "%~1"
cl /nologo /W3 /O1 /MT /LD /D_CRT_SECURE_NO_WARNINGS "%~dp0standin.c" /Fo"%~1\standin.obj" /Fe"%~1\standin.dll" ^
 /link /NOIMPLIB /EXPORT:WebAuthNGetApiVersionNumber /EXPORT:WebAuthNAuthenticatorMakeCredential ^
 /EXPORT:WebAuthNAuthenticatorGetAssertion /EXPORT:WebAuthNFreeCredentialAttestation /EXPORT:WebAuthNFreeAssertion ^
 /EXPORT:WebAuthNGetCancellationId /EXPORT:WebAuthNCancelCurrentOperation
