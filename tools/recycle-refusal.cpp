// Run only in an ephemeral hosted Windows 11 VM. No target path is accepted.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <sherrors.h>
#include <wrl/client.h>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>

using Microsoft::WRL::ComPtr;
using std::wstring;
extern "C" void* ui_win_hwnd_for_host(uint64_t) { return nullptr; }
extern "C" int32_t leech_recycle_cache(const wchar_t*, uint64_t, uint64_t, uint64_t);
#define REQUIRE(x) do { if (!(x)) { std::fprintf(stderr, "Check failed at line %d: %s\n", __LINE__, #x); std::exit(2); } } while (false)

static FILE_ID_INFO inspect(const wstring& path, const std::string* expected = nullptr) {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    REQUIRE(attrs != INVALID_FILE_ATTRIBUTES && !(attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE)));
    REQUIRE(!!(attrs & FILE_ATTRIBUTE_DIRECTORY) == (expected == nullptr));
    HANDLE h = CreateFileW(path.c_str(), expected ? GENERIC_READ : FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    REQUIRE(h != INVALID_HANDLE_VALUE);
    FILE_ID_INFO id{};
    FILE_ID_128 zero{};
    REQUIRE(GetFileInformationByHandleEx(h, FileIdInfo, &id, sizeof(id)));
    REQUIRE(id.VolumeSerialNumber && std::memcmp(&id.FileId, &zero, sizeof(zero)));
    wchar_t full[260]{};
    DWORD count = GetFinalPathNameByHandleW(h, full, 260, 0);
    REQUIRE(count && count < 260 && full == L"\\\\?\\" + path);
    if (expected) {
        LARGE_INTEGER size{};
        REQUIRE(GetFileSizeEx(h, &size) && size.QuadPart == static_cast<LONGLONG>(expected->size()));
        std::string bytes(expected->size(), '\0');
        DWORD read = 0;
        REQUIRE(ReadFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr));
        REQUIRE(read == bytes.size() && bytes == *expected);
    }
    REQUIRE(CloseHandle(h));
    return id;
}

static void create(const wstring& path, const std::string& bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    REQUIRE(h != INVALID_HANDLE_VALUE);
    DWORD written = 0;
    REQUIRE(WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) && written == bytes.size());
    REQUIRE(CloseHandle(h));
}

static void run(bool disabled) {
    wchar_t fs[16]{};
    REQUIRE(GetDriveTypeW(L"C:\\") == DRIVE_FIXED);
    REQUIRE(GetVolumeInformationW(L"C:\\", nullptr, 0, nullptr, nullptr, nullptr, fs, 16) && wstring(fs) == L"NTFS");
    GUID guid{};
    wchar_t suffix[39]{};
    REQUIRE(CoCreateGuid(&guid) == S_OK && StringFromGUID2(guid, suffix, 39));
    const wstring root = wstring(L"C:\\Leech48-") + suffix;
    const wstring cache = root + L"\\cache";
    const wstring tag = cache + L"\\CACHEDIR.TAG", probe = cache + L"\\probe.bin";
    const std::string signature = "Signature: 8a477f597d28d172789f06886806bc55";
    const std::string payload(disabled ? 1024 : 32 * 1024 * 1024, 'x');
    REQUIRE(CreateDirectoryW(root.c_str(), nullptr));
    inspect(root);
    REQUIRE(CreateDirectoryW(cache.c_str(), nullptr));
    inspect(cache);
    create(tag, signature);
    create(probe, payload);

    ComPtr<IShellItem> item, parent, bin, moved;
    ComPtr<ITransferSource> source;
    REQUIRE(SHGetKnownFolderItem(FOLDERID_RecycleBinFolder, KF_FLAG_DEFAULT, nullptr, IID_PPV_ARGS(&bin)) == S_OK);
    REQUIRE(SHCreateItemFromParsingName(cache.c_str(), nullptr, IID_PPV_ARGS(&item)) == S_OK);
    REQUIRE(item->GetParent(&parent) == S_OK);
    REQUIRE(parent->BindToHandler(nullptr, BHID_Transfer, IID_PPV_ARGS(&source)) == S_OK);
    auto snapshot = [&]() {
        return std::array{inspect(root), inspect(cache), inspect(tag, &signature), inspect(probe, &payload)};
    };
    const auto before = snapshot();
    HRESULT hr = source->RecycleItem(item.Get(), bin.Get(), TSF_NORMAL, &moved);
    std::printf("RecycleItem=0x%08lx receipt=%d payload=%zu\n", static_cast<unsigned long>(hr), !!moved.Get(), payload.size());
    std::fflush(stdout);
    const auto after = snapshot();
    REQUIRE(std::memcmp(before.data(), after.data(), sizeof(before)) == 0);
    std::puts("Original paths, NTFS identities and both file contents are intact.");
    REQUIRE(!moved.Get());
    REQUIRE(hr == (disabled ? COPYENGINE_E_RECYCLE_FORCE_NUKE : COPYENGINE_E_RECYCLE_SIZE_TOO_BIG));

    // Exercise the same refusal through the exact implementation under review.
    uint64_t id[2]{};
    std::memcpy(id, &before[1].FileId, sizeof(id));
    const auto result = leech_recycle_cache(cache.c_str(), before[1].VolumeSerialNumber, id[0], id[1]);
    const auto finalState = snapshot();
    REQUIRE(std::memcmp(before.data(), finalState.data(), sizeof(before)) == 0);
    REQUIRE(result == 1);
    std::puts("Leech reported refusal and preserved all source identities and bytes.");
}

int wmain(int argc, wchar_t** argv) {
    wchar_t value[32]{};
    REQUIRE(GetEnvironmentVariableW(L"LEECH_HOSTED_VM", value, 32) == 13 && wstring(value) == L"github-hosted");
    REQUIRE(argc == 2);
    const std::wstring_view mode(argv[1]);
    REQUIRE(mode == L"disabled" || mode == L"quota");
    REQUIRE(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)));
    run(mode == L"disabled");
    CoUninitialize();
    return 0;
}
