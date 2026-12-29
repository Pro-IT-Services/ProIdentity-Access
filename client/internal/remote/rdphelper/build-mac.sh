#!/bin/bash
# Builds rdphelper for this Mac (its own kind of processor, macOS 13 and newer): the same closed program as on
# Windows, as one file that needs only macOS' own libraries. It needs Xcode's command line tools and nothing else:
# CMake comes into FOLDER, too, only for building.
#
#   bash build-mac.sh [FOLDER]      # about 4 minutes. The result is FOLDER/rdphelper
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
export MACOSX_DEPLOYMENT_TARGET=13.0 ZERO_AR_DATE=1
ARCH=$(uname -m) JOBS=4 CMAKE=4.5.1
get cmake-$CMAKE.tar.gz e1fb288543e4eb2a410e385ecebc64323bda51f0205782f2b094ccd5d572ca2d https://github.com/Kitware/CMake/releases/download/v$CMAKE/cmake-$CMAKE-macos-universal.tar.gz
[ -d cmake ] || { mkdir cmake; tar xzf dl/cmake-$CMAKE.tar.gz --strip-components=1 -C cmake; }
cmake=cmake/CMake.app/Contents/bin/cmake

if [ ! -f "$O/lib/libcrypto.a" ]; then
  echo "OpenSSL"
  rm -rf openssl-$OPENSSL; tar xzf dl/openssl-$OPENSSL.tar.gz
  (cd openssl-$OPENSSL
  ./Configure darwin64-$ARCH-cc --prefix="$O" --libdir=lib $OPENSSL_OFF
  make -j$JOBS build_libs && make install_dev) > openssl.log 2>&1 || { tail -30 openssl.log; exit 1; }
fi
if [ ! -f "$O/lib/libz.a" ]; then
  echo "zlib"
  rm -rf zlib-$ZLIB; tar xzf dl/zlib-$ZLIB.tar.gz
  (cd zlib-$ZLIB; CFLAGS="$HARD" ./configure --static --prefix="$O" && make -j$JOBS libz.a; cp zlib.h zconf.h "$O/include"; cp libz.a "$O/lib") > zlib.log 2>&1 || { tail -30 zlib.log; exit 1; }
fi
if [ ! -d freerdp ] || [ "$HERE/freerdp-$FREERDP.patch" -nt freerdp ]; then
  echo "FreeRDP"
  unpack_freerdp
  { $cmake -S freerdp-$FREERDP -B build "-GUnix Makefiles" -DCMAKE_OSX_ARCHITECTURES=$ARCH -DCMAKE_IGNORE_PREFIX_PATH="/opt/homebrew;/usr/local" \
    -DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON "${OPTIONS[@]}" -DWITH_UNICODE_BUILTIN=ON -DWITH_APPLE_VIDEOTOOLBOX=OFF -DWITH_CLIPRDR_FILE_APPLE=OFF -DWITH_MACAUDIO=OFF -DWITH_PCSC=OFF -DWITH_X11=OFF
  $cmake --build build -j$JOBS && $cmake --install build; } > freerdp.log 2>&1 || { rm -rf freerdp; grep -m3 -A15 -E 'error:|Error' freerdp.log || tail -30 freerdp.log; exit 1; }
fi

echo "rdphelper"
clang $HARD -Wall -Wextra -Wno-format-truncation -Ifreerdp/include/freerdp3 -Ifreerdp/include/winpr3 "$HERE/rdphelper.c" -o rdphelper \
  $(ls freerdp/lib/*.a freerdp/lib/freerdp3/*.a 2>/dev/null) "$O/lib/libssl.a" "$O/lib/libcrypto.a" "$O/lib/libz.a" -framework CoreFoundation -Wl,-dead_strip
strip -x rdphelper
# With this macOS lets it run no code that was made meanwhile. It gets no other right.
codesign --force -o runtime --identifier com.proitservices.proidentity.rdphelper --sign - rdphelper
# Only what macOS brings: anything else couldn't be read in its box (server/remote/rdphelper/start_darwin.go).
if otool -L rdphelper | tail -n +2 | grep -vE '^\s*(/usr/lib/|/System/Library/)'; then exit 1; fi
licences
ls -l rdphelper
