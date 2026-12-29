# What build.sh and build-mac.sh have in common: the sources, and what is left out of them. Both helpers have to say
# the same about what they can draw, because the agent compares it (ours in server/remote/agent/rdp). So nothing of
# this differs between Windows and the Mac.
#
# Sources that lie in FOLDER/dl already aren't loaded again. Only these exact files count. When the numbers were
# written down, on 27 and 29 December 2026, the signatures of the makers were good, too:
#   FreeRDP 3.35.1 (28 December), key 7703B333420E0AEF995EB4B3A49454A3FC909FD5: every security notice until then
#     is fixed in it. Taken after one day instead of seven, because it closes a hole (GHSA-j42h-58pj-5pfj), and
#     after reading what changed since 3.35.0. The hole is in the choice between Kerberos and NTLM at the login.
#     Ours knows only NTLM and never gets there
#   OpenSSL 3.5.10 (1 December), key C46ED3F2CBEFDA1FDAADA44264ED7B1DCCE71CB2, the line with support until 2030. Of
#     the two notices since then one needs DTLS, which is left out, and one a chain of certificates to be checked
#   zlib 1.4 (5 November), key 5ED46A6721D365587791E2AA783FCD8E58BCAFBA
# A new version of FreeRDP: read what has changed, renew the numbers and the patch, try it on a real Windows.
FREERDP=3.35.1 OPENSSL=3.5.10 ZLIB=1.4
# For the licences: the runtime of the compiler for Windows, as Debian 13 has it. MINGW-W64=12.0.0
mkdir -p "${1:-$HOME/rdphelper}/dl"
W=$(cd "${1:-$HOME/rdphelper}" && pwd)
O=$W/out
HARD="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2"
cd "$W"

get() { # name, checksum, address
  [ -f "dl/$1" ] || curl -fsSL --proto '=https' -o "dl/$1" "$3"
  echo "$2  dl/$1" | shasum -a 256 -c - > /dev/null || { echo "$1 isn't the file that it should be" >&2; exit 1; }
}
get freerdp-$FREERDP.tar.gz c9d237918f6ddb0823710ecb9e1e4ff3a4ccf6d0125a444dbf4dac7f0f20fbdb https://pub.freerdp.com/releases/freerdp-$FREERDP.tar.gz
get openssl-$OPENSSL.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL/openssl-$OPENSSL.tar.gz
get zlib-$ZLIB.tar.gz 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584 https://github.com/madler/zlib/releases/download/v$ZLIB/zlib-$ZLIB.tar.gz

# OpenSSL without its old methods.
OPENSSL_OFF="no-shared no-tests no-apps no-docs no-engine no-legacy no-dtls no-quic no-srp no-psk no-comp no-cms no-ts no-ct no-ocsp no-idea no-seed no-bf no-cast
  no-rc2 no-camellia no-aria no-sm2 no-sm3 no-sm4 no-whirlpool no-winstore no-autoload-config no-module"

# FreeRDP, only what a desktop with text and files in the clipboard needs. It never opens a file itself. OpenSSL is built without MD4, MD5 and RC4, but the
# login (NTLM) needs them: they are FreeRDP's own.
OPTIONS=(-DCMAKE_BUILD_TYPE=Release "-DCMAKE_C_FLAGS=$HARD -DNDEBUG" "-DCMAKE_CXX_FLAGS=$HARD -DNDEBUG" "-DCMAKE_PREFIX_PATH=$O" "-DCMAKE_INSTALL_PREFIX=$W/freerdp"
  -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF "-DOPENSSL_ROOT_DIR=$O" -DOPENSSL_USE_STATIC_LIBS=ON "-DZLIB_INCLUDE_DIR=$O/include" "-DZLIB_LIBRARY=$O/lib/libz.a"
  -DUSE_UNWIND=OFF -DWITH_JSON_DISABLED=ON -DWITH_INTERNAL_MD4=ON -DWITH_INTERNAL_MD5=ON -DWITH_INTERNAL_RC4=ON -DWITH_SIMD=ON
  -DWITHOUT_FREERDP_3x_DEPRECATED=ON -DWITHOUT_WINPR_3x_DEPRECATED=ON)
for c in AINPUT AUDIN DRIVE ECHO ENCOMSP GEOMETRY GFXREDIR LOCATION PARALLEL PRINTER RAIL RDACCESS RDP2TCP RDPDR RDPEAR RDPECAM RDPECI RDPEI RDPEMSC RDPEWA \
  RDPSND REMDESK SERIAL SMARTCARD SSHAGENT TELEMETRY TSMF URBDRC VIDEO; do OPTIONS+=(-DCHANNEL_$c=OFF -DCHANNEL_${c}_CLIENT=OFF); done
for w in SERVER SERVER_CHANNELS SHADOW PROXY SAMPLE CLIENT CLIENT_SDL AAD WINPR_TOOLS RDPEUDP FFMPEG SWSCALE OPUS OPENH264 MEDIA_FOUNDATION GFX_AV1 GFX_AV2 \
  CLIPRDR_FILE_WIN32 SMARTCARD_EMULATE SMARTCARD_PCSC PKCS11 KRB5 WEBVIEW LSA4POSIX RDPEAR_INPROC_FALLBACK MANPAGES CCACHE WINPR_I18N WINMM FUSE CUPS JPEG \
  PNG WEBP URIPARSER WINDOWS_CERT_STORE UNICODE_BUILTIN CJSON NATIVE_SSPI VERBOSE_WINPR_ASSERT TLS_DATA_LIMIT; do OPTIONS+=(-DWITH_$w=OFF); done

unpack_freerdp() {
  rm -rf freerdp freerdp-$FREERDP build; tar xzf dl/freerdp-$FREERDP.tar.gz
  patch -s -d freerdp-$FREERDP -p1 < "$HERE/freerdp-$FREERDP.patch"
}

licences() {
  for x in FreeRDP:freerdp-$FREERDP/LICENSE OpenSSL:openssl-$OPENSSL/LICENSE.txt zlib:zlib-$ZLIB/LICENSE; do
    [ -f "${x#*:}" ] && printf '%s\n\n%s\n\n\n' "${x%%:*}" "$(cat "${x#*:}")"
  done > rdphelper-licences.txt || true
}
