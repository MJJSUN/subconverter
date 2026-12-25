#!/bin/bash
set -xe

host=$(uname -m)
arch=${1:-$host}
case "$arch" in
  arm64|x86_64) ;;
  *) echo "Unsupported macOS architecture: $arch" >&2; exit 1 ;;
esac
echo "macOS build: $host -> $arch"
flags=(-DCMAKE_BUILD_TYPE=Release -DCMAKE_OSX_ARCHITECTURES="$arch")
link_flags=()

if [[ "$arch" == "$host" ]]; then
  brew reinstall rapidjson zlib pcre2 pkgconfig
  zlib="$(brew --prefix zlib)/lib/libz.a"
  pcre="$(brew --prefix pcre2)/lib/libpcre2-8.a"
else
  # Homebrew bottles match the host. Use SDK stubs for zlib/curl and
  # compile PCRE2 for the target outside the project archive search path.
  brew reinstall rapidjson pkgconfig
  export SDKROOT
  SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  git clone --depth 1 --branch pcre2-10.47 https://github.com/PCRE2Project/pcre2.git "$tmp/pcre2"
  cmake -S "$tmp/pcre2" -B "$tmp/build" "${flags[@]}" -DCMAKE_INSTALL_PREFIX="$tmp/deps" \
    -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF -DBUILD_STATIC_LIBS=ON \
    -DPCRE2_BUILD_TESTS=OFF -DPCRE2_BUILD_PCRE2GREP=OFF -DPCRE2_SUPPORT_UNICODE=ON
  cmake --build "$tmp/build" --parallel 6
  cmake --install "$tmp/build"
  zlib=-lz
  pcre="$tmp/deps/lib/libpcre2-8.a"
  link_flags=(-DPCRE2_LIBRARY="$pcre" -DPCRE2_INCLUDE_DIR="$tmp/deps/include"
    -DCURL_NO_CURL_CMAKE=ON -DCURL_LIBRARY="$SDKROOT/usr/lib/libcurl.tbd"
    -DCURL_INCLUDE_DIR="$SDKROOT/usr/include")
fi
lipo "$pcre" -verify_arch "$arch"

git clone https://github.com/jbeder/yaml-cpp --depth=1
cd yaml-cpp
cmake "${flags[@]}" -DYAML_CPP_BUILD_TESTS=OFF -DYAML_CPP_BUILD_TOOLS=OFF -DYAML_BUILD_SHARED_LIBS=OFF . > /dev/null
make -j6 > /dev/null
sudo make install > /dev/null
cd ..

git clone --no-checkout https://github.com/ftk/quickjspp.git
cd quickjspp
git fetch origin 0c00c48895919fc02da3f191a2da06addeb07f09
git checkout 0c00c48895919fc02da3f191a2da06addeb07f09
cmake "${flags[@]}" .
make quickjs -j6 > /dev/null
sudo install -d /usr/local/lib/quickjs/
sudo install -m644 quickjs/libquickjs.a /usr/local/lib/quickjs/
sudo install -d /usr/local/include/quickjs/
sudo install -m644 quickjs/quickjs.h quickjs/quickjs-libc.h /usr/local/include/quickjs/
sudo install -m644 quickjspp.hpp /usr/local/include/
cd ..

git clone https://github.com/PerMalmberg/libcron --depth=1
cd libcron
git submodule update --init
cmake "${flags[@]}" .
make libcron -j6
sudo install -m644 libcron/out/Release/liblibcron.a /usr/local/lib/
sudo install -d /usr/local/include/libcron/
sudo install -m644 libcron/include/libcron/* /usr/local/include/libcron/
sudo install -d /usr/local/include/date/
sudo install -m644 libcron/externals/date/include/date/* /usr/local/include/date/
cd ..

git clone https://github.com/ToruNiina/toml11 --branch="v4.3.0" --depth=1
cd toml11
cmake "${flags[@]}" -DCMAKE_CXX_STANDARD=11 .
sudo make install -j6 > /dev/null
cd ..

cmake "${flags[@]}" "${link_flags[@]}" .
make -j6
rm subconverter
objects=()
while IFS= read -r -d '' obj; do objects+=("$obj"); done < <(find CMakeFiles/subconverter.dir/src/ -name '*.o' -print0)
archives=()
while IFS= read -r -d '' lib; do
  lipo "$lib" -verify_arch "$arch"
  archives+=("$lib")
done < <(find yaml-cpp quickjspp libcron -name '*.a' -print0)
c++ -arch "$arch" -Xlinker -unexported_symbol -Xlinker "*" -o base/subconverter \
  -framework CoreFoundation -framework Security "${objects[@]}" "${archives[@]}" "$zlib" "$pcre" -lcurl -O3

python -m ensurepip
sudo python -m pip install gitpython
python scripts/update_rules.py -c scripts/rules_config.conf

cd base
chmod +rx subconverter
chmod +r ./*
cd ..
mv base subconverter

set +xe
