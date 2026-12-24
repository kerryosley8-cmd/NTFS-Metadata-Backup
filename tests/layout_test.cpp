#include "layout.hpp"

#include <algorithm>
#include <iostream>
#include <ranges>

class ShortReadSource final : public Source {
public:
    ShortReadSource() {
        sector = 512;
        size = 128 * sector;
    }

    Bytes read(uint64_t offset, size_t length) override {
        if (offset == 10 * sector) return Bytes(length - 1);
        Bytes bytes(length);
        if (offset == 0) {
            bytes[450] = 0x0f;
            bytes[454] = 10;
            bytes[458] = 100;
            bytes[510] = 0x55;
            bytes[511] = 0xaa;
        }
        return bytes;
    }
};

int main() {
    ShortReadSource source;
    const auto layout = read_layout(source);
    const auto issue = std::ranges::find_if(layout.issues, [](const auto& item) { return item.read_error; });
    if (layout.complete || layout.style != "mbr" || layout.blocks.size() != 1 || issue == layout.issues.end() ||
        issue->object != "ebr-10" || issue->offset != 5120 || issue->length != 512) {
        std::cerr << "Short EBR read was not reported at the expected range\n";
        return 1;
    }
}
