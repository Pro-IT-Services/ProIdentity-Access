#!/bin/bash
# Builds rdphelper.exe, the closed program that reads what an RDP server sends (rdphelper.c), for Windows, as one
# file that needs only Windows' own libraries. On a Debian 13 that is thrown away afterwards:
#
#   sudo apt-get install -y --no-install-recommends ca-certificates curl make perl patch cmake ninja-build \
#     pkg-config python3 gcc g++ binutils-mingw-w64-x86-64 gcc-mingw-w64-x86-64-posix g++-mingw-w64-x86-64-posix
#   bash build.sh [FOLDER]      # about 3 minutes with 4 cores. The result is FOLDER/rdphelper.exe
#
# The same folders give the same file, bit for bit. The one in rdphelper.exe.sha256: this script in /home/pi/rh,
# FOLDER /home/pi/rb.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
T=x86_64-w64-mingw32
export SOURCE_DATE_EPOCH=0 # no time of today in the file
JOBS=$(( $(nproc) < 4 ? $(nproc) : 4 ))

if [ ! -f "$O/lib/libcrypto.a" ]; then
  echo "OpenSSL"
  rm -rf openssl-$OPENSSL; tar xzf dl/openssl-$OPENSSL.tar.gz
  (cd openssl-$OPENSSL
  ./Configure mingw64 --cross-compile-prefix=$T- --prefix="$O" --libdir=lib $OPENSSL_OFF
  make -j$JOBS build_libs && make install_dev) > openssl.log 2>&1 || { tail -30 openssl.log; exit 1; }
fi
if [ ! -f "$O/lib/libz.a" ]; then
  echo "zlib"
  rm -rf zlib-$ZLIB; tar xzf dl/zlib-$ZLIB.tar.gz
  (cd zlib-$ZLIB; make -f win32/Makefile.gcc PREFIX=$T- -j$JOBS libz.a; cp zlib.h zconf.h "$O/include"; cp libz.a "$O/lib") > zlib.log 2>&1 || { tail -30 zlib.log; exit 1; }
fi
if [ ! -d freerdp ] || [ "$HERE/freerdp-$FREERDP.patch" -nt freerdp ]; then
  echo "FreeRDP"
  unpack_freerdp
  { cmake -S freerdp-$FREERDP -B build -GNinja -DCMAKE_TOOLCHAIN_FILE="$W/freerdp-$FREERDP/scripts/mingw64.cmake" -DCMAKE_FIND_ROOT_PATH="$O" "${OPTIONS[@]}"
  ninja -C build -j$JOBS && ninja -C build install; } > freerdp.log 2>&1 || { rm -rf freerdp; grep -m3 -A15 -E 'FAILED|error|Error' freerdp.log || tail -30 freerdp.log; exit 1; }
fi

echo "rdphelper.exe"
mapfile -t LIBS < <(ls freerdp/lib/*.a freerdp/lib/freerdp3/*.a 2>/dev/null)
for c in rdphelper nowindows; do
  $T-gcc-posix $HARD -Wall -Wextra -Wno-format -Wno-unknown-pragmas -D__STDC_NO_THREADS__ -D__STDC_NO_ATOMICS__ -DFREERDP_EXPORTS -DWINPR_EXPORTS \
    -Ifreerdp/include/freerdp3 -Ifreerdp/include/winpr3 -c "$HERE/$c.c" -o $c.o
done
$T-gcc-posix $HARD -w rdphelper.o nowindows.o -o rdphelper.exe -static -Wl,--dynamicbase,--high-entropy-va,--nxcompat,--subsystem,windows \
  -Wl,--start-group "${LIBS[@]}" "$O/lib/libssl.a" "$O/lib/libcrypto.a" "$O/lib/libz.a" -Wl,--end-group \
  -lws2_32 -lcrypt32 -lsecur32 -lncrypt -lbcrypt -luuid -ladvapi32 -lrpcrt4 -liphlpapi -lntdsapi -lntdll -lwinpthread -lssp
$T-strip rdphelper.exe
# These would open the window part of Windows' kernel, which is closed for the helper: it couldn't start. shlwapi does so up to Server 2019.
if $T-objdump -p rdphelper.exe | grep -iE 'DLL Name: (user32|gdi32|shell32|shlwapi|ole32|comdlg32|winmm)'; then exit 1; fi
licences
ls -l rdphelper.exe
