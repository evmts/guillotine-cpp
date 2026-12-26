#!/usr/bin/env bash
# Run only inside the Cloudflare job. Exercise the same cache gate as cf_run.sh.
set -euo pipefail
gate="$PWD/scripts/build_cache.sh"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
export EVM_DEPS="$scratch/deps"
mkdir -p src tests deps/include deps/lib archive
cat > CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(cache_check LANGUAGES CXX)
set(EVM_DEPS "$ENV{EVM_DEPS}" CACHE PATH "Dependencies")
option(GUILLOTINE_NATIVE "" ON)
option(GUILLOTINE_LTO "" ON)
option(GUILLOTINE_OPSTATS "" OFF)
add_executable(check src/main.cpp)
CMAKE
build_current() {
  cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
  ninja -C build
  [[ "$(./build/check)" == "$1" ]]
}

echo '#include <cstdio>
int main() { std::puts("old"); }' > src/main.cpp
bash "$gate" restore archive
[[ ! -d build ]]
build_current old
bash "$gate" stamp
mv build archive/
bash "$gate" restore archive
[[ -x build/check ]]
mv build archive/
sed -i 's/OPSTATS:BOOL=OFF/OPSTATS:BOOL=ON/' archive/build/CMakeCache.txt
bash "$gate" restore archive
[[ ! -d build ]]
sed -i 's/OPSTATS:BOOL=ON/OPSTATS:BOOL=OFF/' archive/build/CMakeCache.txt
sed -i 's/"old"/"current"/' src/main.cpp
touch -d '2000-01-01' src/main.cpp
bash "$gate" restore archive
[[ ! -d build ]]
build_current current
