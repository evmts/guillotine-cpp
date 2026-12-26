#!/usr/bin/env bash
# Cloudflare only. Share the default Ninja Release configuration; custom builds
# use their own directory. Restore only complete archives with matching inputs.
set -euo pipefail

fingerprint() {
  {
    printf '%s\n' "$PWD" "$CXX" "${CXXFLAGS:-}" "${LDFLAGS:-}" "$EVM_DEPS"
    "$CXX" --version
    "$CXX" -march=native -dM -E -x c++ /dev/null
    cmake --version
    ninja --version
    find src tests CMakeLists.txt "$EVM_DEPS/include" "$EVM_DEPS/lib" -type f -print0 |
      LC_ALL=C sort -z | xargs -0 sha256sum
  } | sha256sum
}

compatible() {
  local cache="$1/CMakeCache.txt"
  [[ -s "$cache" && -s "$1/build.ninja" ]] &&
    grep -Fxq 'CMAKE_GENERATOR:INTERNAL=Ninja' "$cache" &&
    grep -Fxq 'CMAKE_BUILD_TYPE:STRING=Release' "$cache" &&
    grep -Fxq 'GUILLOTINE_NATIVE:BOOL=ON' "$cache" &&
    grep -Fxq 'GUILLOTINE_LTO:BOOL=ON' "$cache" &&
    grep -Fxq 'GUILLOTINE_OPSTATS:BOOL=OFF' "$cache" &&
    grep -Fxq "EVM_DEPS:PATH=$EVM_DEPS" "$cache" &&
    grep -Fxq "CMAKE_CXX_FLAGS:STRING=${CXXFLAGS:-}" "$cache" &&
    grep -Fxq "CMAKE_EXE_LINKER_FLAGS:STRING=${LDFLAGS:-}" "$cache" &&
    [[ "$(readlink -f "$(sed -n 's/^CMAKE_CXX_COMPILER:[^=]*=//p' "$cache")")" == "$(readlink -f "$(command -v "$CXX")")" ]]
}

case "$1" in
  restore)
    candidate="$2/build"
    if [[ ! -e build && -s "$candidate/.inputs" ]] && compatible "$candidate" &&
       fingerprint | cmp -s - "$candidate/.inputs"; then
      mv "$candidate" build
    else
      echo "Build cache missing or incompatible. Using current sources." >&2
    fi ;;
  stamp)
    compatible build || { echo "Only the standard Release build can be cached" >&2; exit 1; }
    fingerprint > build/.inputs ;;
  *) exit 2 ;;
esac
