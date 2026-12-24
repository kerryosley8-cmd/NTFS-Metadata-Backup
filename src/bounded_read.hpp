#pragma once
#include "layout.hpp"
#include <stdexcept>

// Retry once at the original size, then split on a sector boundary.
// All descendants share the request's budget.
template<class Reader>
Bytes bounded_read(uint64_t offset, size_t length, uint32_t sector, unsigned& budget,
                   uint64_t& branches, Reader& read, bool repeat = true) {
    if (!budget) throw std::runtime_error("read retry budget exhausted");
    --budget;
    try {
        auto bytes = read(offset, length);
        if (bytes.size() != length) throw std::runtime_error("short sector read");
        return bytes;
    } catch (const std::runtime_error&) {
        if (!budget || (!repeat && length <= sector)) throw;
        ++branches;
        if (repeat) return bounded_read(offset, length, sector, budget, branches, read, false);
        const auto half = length / sector / 2 * sector;
        auto first = bounded_read(offset, half, sector, budget, branches, read, false);
        auto second = bounded_read(offset + half, length - half, sector, budget, branches, read, false);
        first.insert(first.end(), second.begin(), second.end());
        return first;
    }
}
