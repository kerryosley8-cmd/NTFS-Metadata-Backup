#pragma once

#include <cstdint>
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

struct Source {
    virtual ~Source() = default;
    virtual Bytes read(uint64_t offset, size_t length) = 0;
    virtual uint32_t read_alignment() const { return sector; }
    uint64_t size = 0;
    uint32_t sector = 0;
};

struct Block {
    std::string name;
    uint64_t offset;
    Bytes data;
};

struct Partition {
    uint64_t first;
    uint64_t last;
    std::string type;
    std::string id;
    std::string name;
    uint64_t attributes = 0;
};

struct Issue {
    std::string object;
    std::string message;
    bool read_error = false;
    uint64_t offset = 0;
    size_t length = 0;
};

struct Layout {
    std::string style = "unknown";
    std::string id;
    bool complete = false;
    std::vector<Partition> partitions;
    std::vector<Block> blocks;
    std::vector<Issue> issues;
};

Layout read_layout(Source& source);
