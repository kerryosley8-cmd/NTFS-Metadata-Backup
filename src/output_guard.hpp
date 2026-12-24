#pragma once
#include <windows.h>
#include <filesystem>
#include <string_view>

// Both paths are canonical. A real local volume root cannot be the same
// directory as a non-root bundle. SUBST and other aliases still need the
// file identity check, even at the last component.
inline bool same_directory(const std::filesystem::path& bundle, const std::filesystem::path& ancestor) {
    if (ancestor == ancestor.root_path() && bundle.has_relative_path() &&
        ancestor.root_name().native().size() == 2) {
        wchar_t device[512]{};
        if (QueryDosDeviceW(ancestor.root_name().c_str(), device, 512)) {
            const std::wstring_view name(device);
            constexpr std::wstring_view prefix = L"\\Device\\HarddiskVolume";
            if (name.starts_with(prefix) && name.size() > prefix.size() &&
                name.find_first_not_of(L"0123456789", prefix.size()) == name.npos) return false;
        }
    }
    return std::filesystem::equivalent(bundle, ancestor);
}
