#include "bundle.hpp"
#include "disk_image.hpp"
#include <algorithm>
#include <windows.h>
#include <winioctl.h>
#include <objbase.h>
#include <vss.h>
#include <vswriter.h>
#include <vsbackup.h>
#include <wrl/client.h>
#include <wbemidl.h>
#include <format>
#include <iostream>
#include <memory>
#include <stdexcept>

namespace {
void check(HRESULT hr, const char* action) {
    if (FAILED(hr)) throw std::runtime_error(std::format("{} (HRESULT 0x{:08x})", action, static_cast<unsigned long>(hr)));
}

struct Com {
    Com() { check(CoInitializeEx(nullptr, COINIT_MULTITHREADED), "initialize COM"); }
    ~Com() { CoUninitialize(); }
};
struct Properties {
    VSS_SNAPSHOT_PROP value{};
    ~Properties() { if (value.m_pwszSnapshotDeviceObject) VssFreeSnapshotProperties(&value); }
};

std::string ascii(std::wstring_view text) {
    std::string result;
    for (const auto ch : text) {
        if (ch > 127) throw std::runtime_error("non-ASCII snapshot identifier");
        result.push_back(static_cast<char>(ch));
    }
    return result;
}

std::string guid(const GUID& id) {
    wchar_t str[40]{};
    if (!StringFromGUID2(id, str, 40)) throw std::runtime_error("invalid VSS GUID");
    return ascii(str);
}

struct Bstr {
    explicit Bstr(const wchar_t* text) : value(SysAllocString(text)) {
        if (!value) throw std::bad_alloc();
    }
    ~Bstr() { SysFreeString(value); }
    Bstr(const Bstr&) = delete;
    BSTR value;
};

struct SnapshotInfo {
    std::wstring device;
    std::string provider;
    std::string timestamp;
};

// Query only the named object. No writer session or snapshot creation is needed.
SnapshotInfo query_existing(const GUID& snapshot) {
    using Microsoft::WRL::ComPtr;
    ComPtr<IWbemLocator> locator;
    check(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&locator)), "create WMI locator");
    ComPtr<IWbemServices> services;
    check(locator->ConnectServer(Bstr(L"ROOT\\CIMV2").value, nullptr, nullptr, nullptr,
        WBEM_FLAG_CONNECT_USE_MAX_WAIT, nullptr, nullptr, &services), "connect to WMI");
    check(CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE), "secure WMI query");
    const auto key = guid(snapshot);
    const auto path = L"Win32_ShadowCopy.ID=\"" + std::wstring(key.begin(), key.end()) + L"\"";
    ComPtr<IWbemClassObject> object;
    check(services->GetObject(Bstr(path.c_str()).value, 0, nullptr, &object, nullptr), "query existing Win32_ShadowCopy");
    const auto field = [&](const wchar_t* name) {
        struct Value { VARIANT data{}; ~Value() { VariantClear(&data); } } value;
        check(object->Get(name, 0, &value.data, nullptr, nullptr), "read shadow copy property");
        if (value.data.vt != VT_BSTR || !value.data.bstrVal) throw std::runtime_error("missing shadow copy property");
        return std::wstring(value.data.bstrVal, SysStringLen(value.data.bstrVal));
    };
    GUID actual{}, provider{};
    check(CLSIDFromString(field(L"ID").c_str(), &actual), "parse snapshot identity");
    if (!IsEqualGUID(snapshot, actual)) throw std::runtime_error("snapshot identity mismatch");
    check(CLSIDFromString(field(L"ProviderID").c_str(), &provider), "parse snapshot provider");
    return {field(L"DeviceObject"), guid(provider), "\"created_dmtf\":" + json_string(ascii(field(L"InstallDate")))};
}

SnapshotInfo lookup(const GUID& snapshot) {
    Microsoft::WRL::ComPtr<IVssBackupComponents> service;
    check(CreateVssBackupComponents(service.GetAddressOf()), "connect to VSS");
    const auto result = service->InitializeForBackup();
    if (result == VSS_E_UNEXPECTED) {
        std::cerr << "VSS initialization returned 0x80042302, querying existing snapshot via WMI\n";
        return query_existing(snapshot);
    }
    check(result, "initialize VSS");
    check(service->SetContext(VSS_CTX_ALL), "select existing snapshots");
    Properties properties;
    auto& p = properties.value;
    check(service->GetSnapshotProperties(snapshot, &p), "query snapshot properties");
    if (!p.m_pwszSnapshotDeviceObject || !IsEqualGUID(snapshot, p.m_SnapshotId))
        throw std::runtime_error("unresolved snapshot device");
    return {p.m_pwszSnapshotDeviceObject, guid(p.m_ProviderId), "\"created_filetime\":" + std::to_string(p.m_tsCreationTimestamp)};
}

class Snapshot : public Source {
    HANDLE file;
    uint64_t base;
public:
    explicit Snapshot(const wchar_t* device, uint64_t offset = 0) : file(CreateFileW(device, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, 0, nullptr)), base(offset) {
        if (file == INVALID_HANDLE_VALUE) throw std::runtime_error(std::format("open snapshot error {}", GetLastError()));
    }
    ~Snapshot() { CloseHandle(file); }
    void geometry() {
        DWORD count{};
        NTFS_VOLUME_DATA_BUFFER info{};
        GET_LENGTH_INFORMATION length{};
        if (!DeviceIoControl(file, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &info, sizeof(info), &count, nullptr) ||
            count < sizeof(info) || (info.BytesPerSector != 512 && info.BytesPerSector != 4096) ||
            !DeviceIoControl(file, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &length, sizeof(length), &count, nullptr) ||
            count < sizeof(length) || length.Length.QuadPart <= 0 || length.Length.QuadPart % info.BytesPerSector)
            throw std::runtime_error(std::format("snapshot geometry unavailable (Win32 {})", GetLastError()));
        size = length.Length.QuadPart;
        sector = info.BytesPerSector;
        // A mounted NTFS volume can otherwise hide the backup VBR. Only this
        // read-only snapshot handle is affected. read() still bounds every IO.
        DeviceIoControl(file, FSCTL_ALLOW_EXTENDED_DASD_IO, nullptr, 0, nullptr, 0, &count, nullptr);
    }
    Bytes read(uint64_t offset, size_t length) override {
        if (offset < base) throw std::runtime_error("read before snapshot boundary");
        offset -= base;
        if (offset > size || length > size - offset || length > MAXDWORD || offset % sector || length % sector)
            throw std::runtime_error("invalid snapshot read range");
        LARGE_INTEGER pos{};
        pos.QuadPart = offset;
        DWORD count{};
        Bytes data(length);
        if (!SetFilePointerEx(file, pos, nullptr, FILE_BEGIN) ||
            !ReadFile(file, data.data(), static_cast<DWORD>(length), &count, nullptr))
            throw std::runtime_error(std::format("snapshot read failed at {} (Win32 {})", offset, GetLastError()));
        if (count != length) throw std::runtime_error(std::format("snapshot short read at {}: {} of {}", offset, count, length));
        return data;
    }
};

void validate_device(std::wstring_view device) {
    constexpr std::wstring_view prefix = LR"(\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy)";
    if (!device.starts_with(prefix) || device.size() == prefix.size() ||
        device.find_first_not_of(L"0123456789", prefix.size()) != std::wstring::npos)
        throw std::runtime_error("unsupported snapshot device path");
}
}

std::unique_ptr<Source> snapshot_view(const std::wstring& device, const Partition& partition, Source& disk) {
    validate_device(device);
    const auto start = partition.first * disk.sector;
    auto view = std::make_unique<Snapshot>(device.c_str(), start);
    view->geometry();
    if (view->sector != disk.sector || view->size != (partition.last - partition.first + 1) * disk.sector ||
        view->read(start, disk.sector) != disk.read(start, disk.sector))
        throw std::runtime_error("snapshot and source partition geometry or VBR mismatch");
    return view;
}

int probe_snapshot(const wchar_t* id, const wchar_t* resolved, const wchar_t* output) {
    GUID snapshot{};
    if (wcslen(id) != 38 || id[0] != L'{' || id[37] != L'}' || FAILED(CLSIDFromString(id, &snapshot)) ||
        IsEqualGUID(snapshot, GUID_NULL)) throw std::runtime_error("expected a nonzero snapshot GUID in braces");
    Com com;
    check(CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
        RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr), "initialize VSS COM security");
    const auto info = resolved ? SnapshotInfo{resolved, "", "\"lookup\":\"external-cim\""} : lookup(snapshot);
    const auto& device = info.device;
    validate_device(device);
    std::cout << std::format("{{\"snapshot\":{},\"provider\":{},\"device\":{},{},",
        json_string(guid(snapshot)), json_string(info.provider), json_string(ascii(device)), info.timestamp);
    try {
        Snapshot source(device.c_str());
        source.geometry();
        uint64_t blocks = 0;
        const auto result = capture_ntfs(source, Partition{0, source.size / source.sector - 1, {}, {}, {}},
            [&](const NtfsBlock& block) { if (!block.bytes.empty()) ++blocks; }, NtfsScope::directories);
        const bool ok = result.geometry && result.directory_coverage && result.issues.empty();
        if (ok && output) create_disk_image(source, std::filesystem::absolute(output), "VSS-" + guid(snapshot), false, nullptr);
        std::cout << std::format("\"coverage_complete\":{},\"blocks\":{},\"issues\":[", ok, blocks);
        bool first = true;
        for (const auto& issue : result.issues) {
            if (!first) std::cout << ',';
            std::cout << json_string(issue.object + ": " + issue.message);
            first = false;
        }
        if (first && !ok) std::cout << "\"NTFS directory coverage unavailable\"";
        std::cout << "]}\n";
        return ok ? 0 : 2;
    } catch (const std::exception& error) {
        std::cout << "\"coverage_complete\":false,\"issues\":[" << json_string(error.what()) << "]}\n";
        return 2;
    }
}
