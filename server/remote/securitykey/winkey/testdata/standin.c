/* A stand-in for webauthn.dll, for tests only. It is compiled with Microsoft's own
 * header, reads every field we pass, hands them to the test as a list of
 * name/value pairs, and builds the answer with the header's structures. So a wrong
 * field order in our Go structures shows, without any dialog and without a key.
 *
 * Build: see build-standin.cmd */
#include <windows.h>
#include <webauthn.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* The test's function: request in, answer out. Returns the HRESULT. */
typedef HRESULT (WINAPI *backend_t)(const BYTE *in, SIZE_T inlen, BYTE *out, SIZE_T cap, SIZE_T *outlen);

static backend_t backend;
static DWORD api = 9;
static LONG live; /* results not freed yet */

__declspec(dllexport) void WINAPI StandinSetup(backend_t b, DWORD version) { backend = b; api = version; }
__declspec(dllexport) LONG WINAPI StandinLive(void) { return live; }

typedef struct { BYTE b[1 << 18]; SIZE_T n; } msg;

static void put(msg *m, const char *name, const void *data, DWORD len)
{
    BYTE l = (BYTE)strlen(name);
    if (m->n + 5 + l + len > sizeof(m->b)) return;
    m->b[m->n++] = l;
    memcpy(m->b + m->n, name, l); m->n += l;
    memcpy(m->b + m->n, &len, 4); m->n += 4;
    if (len) memcpy(m->b + m->n, data, len);
    m->n += len;
}
static void num(msg *m, const char *name, DWORD v) { put(m, name, &v, 4); }
static void str(msg *m, const char *name, PCWSTR s) { if (s) put(m, name, s, (DWORD)wcslen(s) * 2); }

static const BYTE *get(const BYTE *b, SIZE_T n, const char *name, DWORD *len)
{
    SIZE_T i = 0, l = strlen(name);
    while (i < n) {
        SIZE_T nl = b[i]; DWORD dl;
        memcpy(&dl, b + i + 1 + nl, 4);
        if (nl == l && !memcmp(b + i + 1, name, l)) { *len = dl; return b + i + 5 + nl; }
        i += 5 + nl + dl;
    }
    *len = 0;
    return NULL;
}
static PBYTE dup(const BYTE *p, DWORD n) { PBYTE r = NULL; if (p && (r = malloc(n ? n : 1))) memcpy(r, p, n); return r; }

static void put_cd(msg *m, PCWEBAUTHN_CLIENT_DATA cd)
{
    num(m, "cd.version", cd->dwVersion);
    put(m, "cd.data", cd->pbClientDataJSON, cd->cbClientDataJSON);
    str(m, "cd.hash", cd->pwszHashAlgId);
}
static void put_list(msg *m, const WEBAUTHN_CREDENTIAL_LIST *l)
{
    if (!l) return;
    for (DWORD i = 0; i < l->cCredentials; i++) {
        PWEBAUTHN_CREDENTIAL_EX c = l->ppCredentials[i];
        num(m, "list.version", c->dwVersion);
        put(m, "list.id", c->pbId, c->cbId);
        str(m, "list.type", c->pwszCredentialType);
        num(m, "list.transports", c->dwTransports);
    }
}
static void put_hints(msg *m, DWORD n, LPCWSTR *h) { for (DWORD i = 0; i < n; i++) str(m, "hint", h[i]); }

DWORD WINAPI WebAuthNGetApiVersionNumber() { return api; }
HRESULT WINAPI WebAuthNGetCancellationId(GUID *id) { memset(id, 0x5a, sizeof(*id)); return S_OK; }

HRESULT WINAPI WebAuthNCancelCurrentOperation(const GUID *id)
{
    msg *m = calloc(1, sizeof(*m)); BYTE out[8]; SIZE_T n = 0;
    str(m, "op", L"cancel");
    put(m, "id", id, sizeof(*id));
    HRESULT hr = backend(m->b, m->n, out, sizeof(out), &n);
    free(m);
    return hr;
}

HRESULT WINAPI WebAuthNAuthenticatorMakeCredential(HWND w, PCWEBAUTHN_RP_ENTITY_INFORMATION rp,
    PCWEBAUTHN_USER_ENTITY_INFORMATION u, PCWEBAUTHN_COSE_CREDENTIAL_PARAMETERS p, PCWEBAUTHN_CLIENT_DATA cd,
    PCWEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS o, PWEBAUTHN_CREDENTIAL_ATTESTATION *res)
{
    msg *m = calloc(1, sizeof(*m)); BYTE *out = malloc(1 << 16); SIZE_T n = 0; DWORD l; const BYTE *v;
    *res = NULL;
    str(m, "op", L"make");
    num(m, "window", w != NULL);
    num(m, "rp.version", rp->dwVersion); str(m, "rp.id", rp->pwszId); str(m, "rp.name", rp->pwszName);
    num(m, "user.version", u->dwVersion); put(m, "user.id", u->pbId, u->cbId);
    str(m, "user.name", u->pwszName); str(m, "user.display", u->pwszDisplayName);
    for (DWORD i = 0; i < p->cCredentialParameters; i++) {
        num(m, "alg.version", p->pCredentialParameters[i].dwVersion);
        str(m, "alg.type", p->pCredentialParameters[i].pwszCredentialType);
        num(m, "alg", (DWORD)p->pCredentialParameters[i].lAlg);
    }
    put_cd(m, cd);
    num(m, "version", o->dwVersion); num(m, "timeout", o->dwTimeoutMilliseconds);
    num(m, "oldlist", o->CredentialList.cCredentials);
    for (DWORD i = 0; i < o->Extensions.cExtensions; i++) {
        PWEBAUTHN_EXTENSION e = &o->Extensions.pExtensions[i];
        if (!wcscmp(e->pwszExtensionIdentifier, WEBAUTHN_EXTENSIONS_IDENTIFIER_CRED_PROTECT) &&
            e->cbExtension == sizeof(WEBAUTHN_CRED_PROTECT_EXTENSION_IN)) {
            num(m, "protect", ((PWEBAUTHN_CRED_PROTECT_EXTENSION_IN)e->pvExtension)->dwCredProtect);
            num(m, "protect.require", ((PWEBAUTHN_CRED_PROTECT_EXTENSION_IN)e->pvExtension)->bRequireCredProtect);
        } else if (!wcscmp(e->pwszExtensionIdentifier, WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET) &&
            e->cbExtension == sizeof(BOOL)) {
            num(m, "hmac", *(BOOL *)e->pvExtension);
        } else str(m, "unknown", e->pwszExtensionIdentifier);
    }
    num(m, "attachment", o->dwAuthenticatorAttachment); num(m, "resident", o->bRequireResidentKey);
    num(m, "uv", o->dwUserVerificationRequirement); num(m, "attestation", o->dwAttestationConveyancePreference);
    num(m, "flags", o->dwFlags);
    if (o->dwVersion >= 2 && o->pCancellationId) put(m, "cancel", o->pCancellationId, sizeof(GUID));
    if (o->dwVersion >= 3) put_list(m, o->pExcludeCredentialList);
    if (o->dwVersion >= 4) { num(m, "enterprise", o->dwEnterpriseAttestation); num(m, "blob", o->dwLargeBlobSupport); num(m, "prefer", o->bPreferResidentKey); }
    if (o->dwVersion >= 5) num(m, "private", o->bBrowserInPrivateMode);
    if (o->dwVersion >= 6) num(m, "prf", o->bEnablePrf);
    if (o->dwVersion >= 7) { num(m, "linked", o->pLinkedDevice != NULL); num(m, "json", o->cbJsonExt); }
    if (o->dwVersion >= 8) { num(m, "prfeval", o->pPRFGlobalEval != NULL); put_hints(m, o->cCredentialHints, o->ppwszCredentialHints); num(m, "payment", o->bThirdPartyPayment); }

    HRESULT hr = backend(m->b, m->n, out, 1 << 16, &n);
    if (hr == S_OK) {
        PWEBAUTHN_CREDENTIAL_ATTESTATION a = calloc(1, sizeof(*a));
        a->dwVersion = WEBAUTHN_CREDENTIAL_ATTESTATION_CURRENT_VERSION;
        a->pwszFormatType = WEBAUTHN_ATTESTATION_TYPE_PACKED;
        v = get(out, n, "object", &l); a->pbAttestationObject = dup(v, l); a->cbAttestationObject = l;
        a->dwUsedTransport = WEBAUTHN_CTAP_TRANSPORT_USB;
        v = get(out, n, "stored", &l); a->bResidentKey = v != NULL;
        InterlockedIncrement(&live);
        *res = a;
    }
    free(out); free(m);
    return hr;
}

HRESULT WINAPI WebAuthNAuthenticatorGetAssertion(HWND w, LPCWSTR rp, PCWEBAUTHN_CLIENT_DATA cd,
    PCWEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS o, PWEBAUTHN_ASSERTION *res)
{
    msg *m = calloc(1, sizeof(*m)); BYTE *out = malloc(1 << 16); SIZE_T n = 0; DWORD l; const BYTE *v;
    *res = NULL;
    str(m, "op", L"get");
    num(m, "window", w != NULL);
    str(m, "rp.id", rp);
    put_cd(m, cd);
    num(m, "version", o->dwVersion); num(m, "timeout", o->dwTimeoutMilliseconds);
    num(m, "oldlist", o->CredentialList.cCredentials); num(m, "ext", o->Extensions.cExtensions);
    num(m, "attachment", o->dwAuthenticatorAttachment); num(m, "uv", o->dwUserVerificationRequirement);
    num(m, "flags", o->dwFlags);
    if (o->dwVersion >= 2) num(m, "u2f", o->pwszU2fAppId != NULL || o->pbU2fAppId != NULL);
    if (o->dwVersion >= 3 && o->pCancellationId) put(m, "cancel", o->pCancellationId, sizeof(GUID));
    if (o->dwVersion >= 4) put_list(m, o->pAllowCredentialList);
    if (o->dwVersion >= 5) { num(m, "blobop", o->dwCredLargeBlobOperation); num(m, "blob", o->cbCredLargeBlob); }
    if (o->dwVersion >= 6) {
        if (o->pHmacSecretSaltValues) {
            PWEBAUTHN_HMAC_SECRET_SALT s = o->pHmacSecretSaltValues->pGlobalHmacSalt;
            put(m, "salt1", s->pbFirst, s->cbFirst);
            if (s->cbSecond) put(m, "salt2", s->pbSecond, s->cbSecond);
            num(m, "percred", o->pHmacSecretSaltValues->cCredWithHmacSecretSaltList);
        }
        num(m, "private", o->bBrowserInPrivateMode);
    }
    if (o->dwVersion >= 7) { num(m, "linked", o->pLinkedDevice != NULL); num(m, "autofill", o->bAutoFill); num(m, "json", o->cbJsonExt); }
    if (o->dwVersion >= 8) put_hints(m, o->cCredentialHints, o->ppwszCredentialHints);

    HRESULT hr = backend(m->b, m->n, out, 1 << 16, &n);
    if (hr == S_OK) {
        PWEBAUTHN_ASSERTION a = calloc(1, sizeof(*a));
        a->dwVersion = WEBAUTHN_ASSERTION_CURRENT_VERSION;
        v = get(out, n, "authdata", &l); a->pbAuthenticatorData = dup(v, l); a->cbAuthenticatorData = l;
        v = get(out, n, "signature", &l); a->pbSignature = dup(v, l); a->cbSignature = l;
        v = get(out, n, "credential", &l); a->Credential.pbId = dup(v, l); a->Credential.cbId = l;
        a->Credential.dwVersion = 1; a->Credential.pwszCredentialType = WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY;
        if ((v = get(out, n, "secret", &l)) != NULL) {
            a->pHmacSecret = calloc(1, sizeof(*a->pHmacSecret));
            a->pHmacSecret->pbFirst = dup(v, l); a->pHmacSecret->cbFirst = l;
        }
        InterlockedIncrement(&live);
        *res = a;
    }
    free(out); free(m);
    return hr;
}

void WINAPI WebAuthNFreeCredentialAttestation(PWEBAUTHN_CREDENTIAL_ATTESTATION a)
{
    if (a) { free(a->pbAttestationObject); free(a); InterlockedDecrement(&live); }
}
void WINAPI WebAuthNFreeAssertion(PWEBAUTHN_ASSERTION a)
{
    if (a) {
        free(a->pbAuthenticatorData); free(a->pbSignature); free(a->Credential.pbId);
        if (a->pHmacSecret) { free(a->pHmacSecret->pbFirst); free(a->pHmacSecret); }
        free(a); InterlockedDecrement(&live);
    }
}

/* Sizes and offsets of the header, in the order of layout() in standin_test.go. */
#define S(t) sizeof(t)
#define O(t, f) offsetof(t, f)
static const SIZE_T layout[] = {
    S(WEBAUTHN_RP_ENTITY_INFORMATION), O(WEBAUTHN_RP_ENTITY_INFORMATION, pwszIcon),
    S(WEBAUTHN_USER_ENTITY_INFORMATION), O(WEBAUTHN_USER_ENTITY_INFORMATION, pwszDisplayName),
    S(WEBAUTHN_CLIENT_DATA), O(WEBAUTHN_CLIENT_DATA, pwszHashAlgId),
    S(WEBAUTHN_COSE_CREDENTIAL_PARAMETER), O(WEBAUTHN_COSE_CREDENTIAL_PARAMETER, lAlg),
    S(WEBAUTHN_CREDENTIAL_EX), O(WEBAUTHN_CREDENTIAL_EX, dwTransports),
    S(WEBAUTHN_CREDENTIAL_LIST), S(WEBAUTHN_EXTENSION), S(WEBAUTHN_EXTENSIONS),
    S(WEBAUTHN_CRED_PROTECT_EXTENSION_IN), S(WEBAUTHN_HMAC_SECRET_SALT), S(WEBAUTHN_HMAC_SECRET_SALT_VALUES),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, pCancellationId),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, pExcludeCredentialList),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, bPreferResidentKey),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, bEnablePrf),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, pPRFGlobalEval),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, ppwszCredentialHints),
    O(WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS, bThirdPartyPayment),
    O(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, dwFlags),
    O(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, pCancellationId),
    O(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, pAllowCredentialList),
    O(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, pHmacSecretSaltValues),
    O(WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, ppwszCredentialHints),
    O(WEBAUTHN_CREDENTIAL_ATTESTATION, pbAttestationObject),
    O(WEBAUTHN_CREDENTIAL_ATTESTATION, dwUsedTransport),
    O(WEBAUTHN_CREDENTIAL_ATTESTATION, bResidentKey),
    O(WEBAUTHN_ASSERTION, pbAuthenticatorData), O(WEBAUTHN_ASSERTION, pbSignature),
    O(WEBAUTHN_ASSERTION, Credential), O(WEBAUTHN_ASSERTION, pHmacSecret), O(WEBAUTHN_ASSERTION, dwUsedTransport),
};
__declspec(dllexport) SIZE_T WINAPI StandinLayout(SIZE_T *out, SIZE_T cap)
{
    SIZE_T n = sizeof(layout) / sizeof(layout[0]);
    if (cap >= n) memcpy(out, layout, sizeof(layout));
    return n;
}
