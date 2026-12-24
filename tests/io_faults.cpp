#include "disk_image.hpp"
#include "bounded_read.hpp"
#include <windows.h>
#include <iostream>
#include <stdexcept>

namespace fs = std::filesystem;
bool inject = true;
BOOL test_write(HANDLE handle, LPCVOID data, DWORD size, LPDWORD count, LPOVERLAPPED async) {
    static int chunks = 0;
    if (inject && size == 4194304 && ++chunks == 2) {
        SetLastError(ERROR_DISK_FULL);
        return FALSE;
    }
    return WriteFile(handle, data, size, count, async);
}
struct Fixture final : Source {
    Fixture() { sector = 4096; size = 8388608; }
    Bytes read(uint64_t pos, size_t n) override { return Bytes(n, pos ? 2 : 1); }
};

int main() {
    for (const uint32_t sector : {512u, 4096u}) {
        uint64_t branches = 0;
        unsigned budget = 8;
        auto split = [sector](uint64_t pos, size_t n) {
            if (pos % sector || n % sector) throw std::logic_error("unaligned retry");
            return Bytes(n > sector ? n - 1 : n, static_cast<unsigned char>(pos / sector));
        };
        auto data = bounded_read(0, sector * 4, sector, budget, branches, split);
        if (budget || data.size() != sector * 4 || data.back() != 3 || !branches) return 1;
        budget = 8;
        auto bad = [](uint64_t, size_t) -> Bytes { throw std::runtime_error("unavailable"); };
        try { bounded_read(0, sector * 1024, sector, budget, branches, bad); return 2; }
        catch (const std::runtime_error&) { if (budget) return 3; }
    }
    Fixture source;
    const auto output = fs::absolute("fault-test-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(GetTickCount64()));
    auto stage = output;
    stage += ".partial";
    try { create_disk_image(source, output, "isolated", false, nullptr); return 4; }
    catch (const std::runtime_error& error) {
        if (std::string(error.what()).find("insufficient destination") == std::string::npos || fs::exists(output) ||
            fs::file_size(stage / "disk.img") != 4194304 || !fs::file_size(stage / "chunks.txt")) return 5;
    }
    inject = false;
    create_disk_image(source, output, "isolated", true, nullptr);
    if (verify_disk_image(output) != 2) return 6;
    for (auto name : {"image.info", "disk.img", "chunks.txt", "archive.sha256"}) fs::remove(output / name);
    fs::remove(output);
    std::cout << "512/4096 retries, injected disk-full, unpublished checkpoint and resume passed\n";
}
