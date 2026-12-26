#pragma once
#include <cstdlib>
#include <new>

namespace guillotine::allocation {

// Only used on buffer growth. Tests may substitute a failing realloc on this thread.
inline thread_local void* (*resize)(void*, size_t) = std::realloc;

template<class T>
T* grow(T* old, size_t count) {
    if (count > static_cast<size_t>(-1) / sizeof(T)) throw std::bad_array_new_length();
    auto* p = static_cast<T*>(resize(old, count * sizeof(T)));
    if (!p) throw std::bad_alloc();
    return p;
}

} // namespace guillotine::allocation
