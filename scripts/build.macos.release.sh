#!/bin/bash
set -xe

host=$(uname -m)
arch=${1:-$host}
case "$arch" in
  arm64|x86_64) ;;
  *) echo "Unsupported macOS architecture: $arch" >&2; exit 1 ;;
esac
echo "macOS build: $host -> $arch"
# Never mix the runner's Homebrew libraries with target-architecture archives.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
prefix="$tmp/deps"
export SDKROOT
SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
flags=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES="$arch"
  -DCMAKE_OSX_SYSROOT="$SDKROOT" -DCMAKE_INSTALL_PREFIX="$prefix"
  -DCMAKE_PREFIX_PATH="$prefix")
brew install rapidjson pkgconf
link_flags=(-DCURL_NO_CURL_CMAKE=ON -DCURL_LIBRARY="$SDKROOT/usr/lib/libcurl.tbd"
  -DCURL_INCLUDE_DIR="$SDKROOT/usr/include"
  -DRAPIDJSON_INCLUDE_DIRS="$(brew --prefix rapidjson)/include")

if [[ "$arch" == "$host" ]]; then
  brew install pcre2
  pcre="$(brew --prefix pcre2)/lib/libpcre2-8.a"
  pcre_include="$(brew --prefix pcre2)/include"
else
  git clone --depth 1 --branch pcre2-10.47 https://github.com/PCRE2Project/pcre2.git "$tmp/pcre2"
  cmake -S "$tmp/pcre2" -B "$tmp/build" "${flags[@]}" \
    -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
    -DPCRE2_BUILD_TESTS=OFF -DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_SUPPORT_UNICODE=ON
  cmake --build "$tmp/build" --parallel 3
  cmake --install "$tmp/build"
  pcre="$prefix/lib/libpcre2-8.a"
  pcre_include="$prefix/include"
fi
link_flags+=(-DPCRE2_LIBRARY="$pcre" -DPCRE2_INCLUDE_DIR="$pcre_include")
lipo "$pcre" -verify_arch "$arch"

git clone https://github.com/jbeder/yaml-cpp --depth=1
cd yaml-cpp
cmake "${flags[@]}" -DYAML_CPP_BUILD_TESTS=OFF -DYAML_CPP_BUILD_TOOLS=OFF -DYAML_BUILD_SHARED_LIBS=OFF . > /dev/null
make -j3 > /dev/null
make install > /dev/null
cd ..

git clone --no-checkout https://github.com/ftk/quickjspp.git
cd quickjspp
git fetch origin 0c00c48895919fc02da3f191a2da06addeb07f09
git checkout 0c00c48895919fc02da3f191a2da06addeb07f09
cmake "${flags[@]}" .
make quickjs -j3 > /dev/null
install -d "$prefix"/lib/quickjs/
install -m644 quickjs/libquickjs.a "$prefix"/lib/quickjs/
install -d "$prefix"/include/quickjs/
install -m644 quickjs/quickjs.h quickjs/quickjs-libc.h "$prefix"/include/quickjs/
install -m644 quickjspp.hpp "$prefix"/include/
cd ..

git clone https://github.com/PerMalmberg/libcron --depth=1
cd libcron
git submodule update --init
cmake "${flags[@]}" .
make libcron -j3
install -m644 libcron/out/Release/liblibcron.a "$prefix"/lib/
install -d "$prefix"/include/libcron/
install -m644 libcron/include/libcron/* "$prefix"/include/libcron/
install -d "$prefix"/include/date/
install -m644 libcron/externals/date/include/date/* "$prefix"/include/date/
cd ..

git clone https://github.com/ToruNiina/toml11 --branch="v4.3.0" --depth=1
cd toml11
cmake "${flags[@]}" -DCMAKE_CXX_STANDARD=11 .
make install -j3 > /dev/null
cd ..

export CPLUS_INCLUDE_PATH="$prefix/include${CPLUS_INCLUDE_PATH:+:$CPLUS_INCLUDE_PATH}"
cmake "${flags[@]}" "${link_flags[@]}" .
make -j3
rm subconverter
objects=()
while IFS= read -r -d '' obj; do objects+=("$obj"); done < <(find CMakeFiles/subconverter.dir/src/ -name '*.o' -print0)
archives=()
while IFS= read -r -d '' lib; do
  lipo "$lib" -verify_arch "$arch"
  archives+=("$lib")
done < <(find yaml-cpp quickjspp libcron -name '*.a' -print0)
c++ -arch "$arch" -isysroot "$SDKROOT" -Xlinker -unexported_symbol -Xlinker "*" -o base/subconverter \
  -framework CoreFoundation -framework Security "${objects[@]}" "${archives[@]}" -lz "$pcre" -lcurl -O3

python -m ensurepip
python -m pip install gitpython
python scripts/update_rules.py -c scripts/rules_config.conf

cd base
chmod +rx subconverter
chmod +r ./*
cd ..
mv base subconverter

set +xe
