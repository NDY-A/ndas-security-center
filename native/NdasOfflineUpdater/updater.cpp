#include "updater.h"

#include <windows.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

#include "json.h"
#include "resource.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

namespace {

const wchar_t* const kServiceName = L"NDASService";

struct UpdateFailure {
    std::wstring message;
};

[[noreturn]] void Fail(const std::wstring& message) {
    throw UpdateFailure{message};
}

// ---------------------------------------------------------------- strings

std::wstring WideFromUtf8(const std::string& text) {
    if (text.empty()) {
        return std::wstring();
    }
    int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (length <= 0) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), length);
    return out;
}

std::wstring FormatNumber(uint64_t value) {
    std::wstring digits = std::to_wstring(value);
    std::wstring out;
    int count = 0;
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) {
        if (count > 0 && count % 3 == 0) {
            out.push_back(L',');
        }
        out.push_back(*it);
        ++count;
    }
    std::reverse(out.begin(), out.end());
    return out;
}

std::wstring Trim(const std::string& text) {
    size_t begin = 0;
    size_t end = text.size();
    while (begin < end && (text[begin] == ' ' || text[begin] == '\t' || text[begin] == '\r' ||
                           text[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (text[end - 1] == ' ' || text[end - 1] == '\t' || text[end - 1] == '\r' ||
                           text[end - 1] == '\n')) {
        --end;
    }
    return WideFromUtf8(text.substr(begin, end - begin));
}

std::wstring TimestampForName() {
    SYSTEMTIME time;
    GetLocalTime(&time);
    wchar_t buffer[32];
    swprintf_s(buffer, L"%04u%02u%02u-%02u%02u%02u", time.wYear, time.wMonth, time.wDay,
               time.wHour, time.wMinute, time.wSecond);
    return buffer;
}

// ---------------------------------------------------------------- logging

std::wstring TempLogPath() {
    wchar_t temp[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0) {
        return std::wstring();
    }
    return std::wstring(temp) + L"NDAS-OfflineUpdater.log";
}

std::wstring TempDirectory() {
    wchar_t temp[MAX_PATH];
    DWORD length = GetTempPathW(MAX_PATH, temp);
    if (length == 0) {
        return L"C:\\Windows\\Temp";
    }
    std::wstring path = temp;
    if (!path.empty() && path.back() == L'\\') {
        path.pop_back();
    }
    return path;
}

void AppendLog(const std::wstring& line) {
    std::wstring path = TempLogPath();
    if (path.empty()) {
        return;
    }
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA | FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) && size.QuadPart == 0) {
        const unsigned char bom[2] = {0xFF, 0xFE};
        DWORD written = 0;
        WriteFile(file, bom, sizeof(bom), &written, nullptr);
    }
    SYSTEMTIME time;
    GetLocalTime(&time);
    wchar_t prefix[80];
    swprintf_s(prefix, L"%04u-%02u-%02u %02u:%02u:%02u ", time.wYear, time.wMonth, time.wDay,
               time.wHour, time.wMinute, time.wSecond);
    std::wstring entry = std::wstring(prefix) + line + L"\r\n";
    DWORD written = 0;
    WriteFile(file, entry.data(), static_cast<DWORD>(entry.size() * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(file);
}

// ---------------------------------------------------------------- filesystem

bool FileExists(const std::wstring& path) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool DirExists(const std::wstring& path) {
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

void EnsureDirectory(const std::wstring& path) {
    std::error_code error;
    std::filesystem::create_directories(std::filesystem::path(path), error);
    if (error && !DirExists(path)) {
        Fail(L"无法创建目录：" + path);
    }
}

void DeleteTreeQuiet(const std::wstring& path) {
    if (path.empty()) {
        return;
    }
    std::error_code error;
    std::filesystem::remove_all(std::filesystem::path(path), error);
}

bool MoveDirectory(const std::wstring& from, const std::wstring& to) {
    return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH) != 0;
}

std::string ReadFileBytes(const std::wstring& path, size_t maxBytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return std::string();
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > maxBytes) {
        CloseHandle(file);
        return std::string();
    }
    std::string out(static_cast<size_t>(size.QuadPart), '\0');
    size_t offset = 0;
    while (offset < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 1u << 20));
        DWORD read = 0;
        if (!ReadFile(file, out.data() + offset, chunk, &read, nullptr) || read == 0) {
            break;
        }
        offset += read;
    }
    out.resize(offset);
    CloseHandle(file);
    return out;
}

// ---------------------------------------------------------------- resources

bool ReadResourceBytes(int resourceId, const void*& data, size_t& size) {
    HMODULE module = GetModuleHandleW(nullptr);
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(resourceId), RT_RCDATA);
    if (resource == nullptr) {
        return false;
    }
    DWORD bytes = SizeofResource(module, resource);
    HGLOBAL handle = LoadResource(module, resource);
    if (handle == nullptr || bytes == 0) {
        return false;
    }
    data = LockResource(handle);
    size = bytes;
    return data != nullptr;
}

void WriteEmbeddedMsi(const std::wstring& path) {
    const void* data = nullptr;
    size_t size = 0;
    if (!ReadResourceBytes(IDR_MSI, data, size)) {
        Fail(L"找不到内置的病毒库安装包（MSI）。");
    }
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        Fail(L"无法写入临时安装包：" + path);
    }
    const char* cursor = static_cast<const char*>(data);
    size_t remaining = size;
    bool ok = true;
    while (remaining > 0) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(remaining, 1u << 20));
        DWORD written = 0;
        if (!WriteFile(file, cursor, chunk, &written, nullptr) || written != chunk) {
            ok = false;
            break;
        }
        cursor += chunk;
        remaining -= chunk;
    }
    CloseHandle(file);
    if (!ok) {
        Fail(L"写入临时安装包失败：" + path);
    }
}

// ---------------------------------------------------------------- hashing

bool HashFileSha256(const std::wstring& path, std::string& hex) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool ok = false;
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> buffer(1 << 20);

    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0 &&
        BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
        ok = true;
        while (ok) {
            DWORD read = 0;
            if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
                ok = false;
                break;
            }
            if (read == 0) {
                break;
            }
            if (BCryptHashData(hash, buffer.data(), read, 0) != 0) {
                ok = false;
            }
        }
        unsigned char digest[32] = {};
        if (ok && BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0) {
            static const char* digits = "0123456789abcdef";
            hex.clear();
            hex.reserve(64);
            for (unsigned char byte : digest) {
                hex.push_back(digits[byte >> 4]);
                hex.push_back(digits[byte & 0x0F]);
            }
        } else {
            ok = false;
        }
    }

    if (hash != nullptr) {
        BCryptDestroyHash(hash);
    }
    if (algorithm != nullptr) {
        BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    CloseHandle(file);
    return ok;
}

bool IsHexSha256(const std::string& text) {
    if (text.size() != 64) {
        return false;
    }
    for (char c : text) {
        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------- manifest

struct ManifestFileEntry {
    std::string name;
    std::string sha256;
    uint64_t bytes = 0;
};

struct ManifestInfo {
    std::string version;
    uint64_t hashes = 0;
    uint64_t domains = 0;
    uint64_t ips = 0;
    uint64_t yaraRules = 0;
    uint64_t specialPaths = 0;
    std::vector<ManifestFileEntry> files;
};

uint64_t ReadCount(const JsonValue& counts, const char* key) {
    const JsonValue* value = counts.Find(key);
    if (value == nullptr || value->type != JsonValue::Type::Number || value->number < 0) {
        return 0;
    }
    return static_cast<uint64_t>(value->number);
}

void LoadManifest(const std::wstring& path, ManifestInfo& info) {
    std::string text = ReadFileBytes(path, 1024 * 1024);
    if (text.empty()) {
        Fail(L"找不到或无法读取病毒库清单 manifest.json。");
    }
    JsonValue root;
    std::string error;
    if (!ParseJson(text, root, error)) {
        Fail(L"病毒库清单格式无效：" + WideFromUtf8(error));
    }
    if (root.type != JsonValue::Type::Object) {
        Fail(L"病毒库清单格式无效。");
    }

    const JsonValue* version = root.Find("version");
    if (version == nullptr || version->type != JsonValue::Type::String || version->text.empty()) {
        Fail(L"病毒库清单缺少版本号。");
    }
    info.version = version->text;

    const JsonValue* counts = root.Find("counts");
    if (counts != nullptr && counts->type == JsonValue::Type::Object) {
        info.hashes = ReadCount(*counts, "hashes");
        info.domains = ReadCount(*counts, "domains");
        info.ips = ReadCount(*counts, "ips");
        info.yaraRules = ReadCount(*counts, "yaraRules");
        info.specialPaths = ReadCount(*counts, "specialPaths");
    }

    const JsonValue* files = root.Find("files");
    if (files == nullptr || files->type != JsonValue::Type::Object || files->object.empty()) {
        Fail(L"病毒库清单缺少文件列表。");
    }
    for (const auto& pair : files->object) {
        const JsonValue& value = pair.second;
        if (value.type != JsonValue::Type::Object) {
            Fail(L"病毒库清单中的文件条目无效：" + WideFromUtf8(pair.first));
        }
        const JsonValue* sha256 = value.Find("sha256");
        if (sha256 == nullptr || sha256->type != JsonValue::Type::String ||
            !IsHexSha256(sha256->text)) {
            Fail(L"病毒库清单中的文件哈希无效：" + WideFromUtf8(pair.first));
        }
        ManifestFileEntry entry;
        entry.name = pair.first;
        entry.sha256 = sha256->text;
        std::transform(entry.sha256.begin(), entry.sha256.end(), entry.sha256.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        const JsonValue* bytes = value.Find("bytes");
        if (bytes != nullptr && bytes->type == JsonValue::Type::Number && bytes->number >= 0) {
            entry.bytes = static_cast<uint64_t>(bytes->number);
        }
        info.files.push_back(std::move(entry));
    }

    for (const char* required : {"hashes.csv", "domains.txt", "ips-blocked.txt"}) {
        bool present = false;
        for (const auto& entry : info.files) {
            if (_stricmp(entry.name.c_str(), required) == 0) {
                present = true;
                break;
            }
        }
        if (!present) {
            Fail(L"病毒库清单缺少必需文件：" + WideFromUtf8(required));
        }
    }
}

bool ReadManifestVersion(const std::wstring& path, std::string& version) {
    std::string text = ReadFileBytes(path, 1024 * 1024);
    if (text.empty()) {
        return false;
    }
    JsonValue root;
    std::string error;
    if (!ParseJson(text, root, error)) {
        return false;
    }
    const JsonValue* value = root.Find("version");
    if (value == nullptr || value->type != JsonValue::Type::String || value->text.empty()) {
        return false;
    }
    version = value->text;
    return true;
}

void VerifyFiles(const std::wstring& directory, const ManifestInfo& info,
                 const std::function<void(int)>& onPercent) {
    uint64_t totalBytes = 0;
    for (const auto& entry : info.files) {
        totalBytes += std::max<uint64_t>(entry.bytes, 1);
    }
    uint64_t processed = 0;

    for (const auto& entry : info.files) {
        std::wstring relative = WideFromUtf8(entry.name);
        std::replace(relative.begin(), relative.end(), L'/', L'\\');
        std::wstring path = directory + L"\\" + relative;
        WIN32_FILE_ATTRIBUTE_DATA attributes{};
        if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) ||
            (attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
            Fail(L"病毒库文件缺失：" + WideFromUtf8(entry.name));
        }
        uint64_t actualBytes = (static_cast<uint64_t>(attributes.nFileSizeHigh) << 32) |
                               attributes.nFileSizeLow;
        if (entry.bytes != 0 && actualBytes != entry.bytes) {
            Fail(L"病毒库文件大小不符：" + WideFromUtf8(entry.name));
        }
        std::string hex;
        if (!HashFileSha256(path, hex)) {
            Fail(L"无法计算病毒库文件哈希：" + WideFromUtf8(entry.name));
        }
        if (_stricmp(hex.c_str(), entry.sha256.c_str()) != 0) {
            Fail(L"病毒库文件校验失败：" + WideFromUtf8(entry.name));
        }
        processed += std::max<uint64_t>(entry.bytes, 1);
        onPercent(static_cast<int>(processed * 100 / std::max<uint64_t>(totalBytes, 1)));
    }
}

// ---------------------------------------------------------------- services

enum class ServiceResult { Ok, NotFound, Failed };

ServiceResult StopNdasService(DWORD timeoutMs, std::wstring& error) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (manager == nullptr) {
        error = L"无法连接服务管理器（错误 " + std::to_wstring(GetLastError()) + L"）。";
        return ServiceResult::Failed;
    }
    SC_HANDLE service = OpenServiceW(manager, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (service == nullptr) {
        DWORD lastError = GetLastError();
        CloseServiceHandle(manager);
        if (lastError == ERROR_SERVICE_DOES_NOT_EXIST) {
            return ServiceResult::NotFound;
        }
        error = L"无法打开 NDASService（错误 " + std::to_wstring(lastError) + L"）。";
        return ServiceResult::Failed;
    }

    ServiceResult result = ServiceResult::Ok;
    SERVICE_STATUS status{};
    if (!QueryServiceStatus(service, &status)) {
        result = ServiceResult::Failed;
        error = L"无法查询 NDASService 状态。";
    } else if (status.dwCurrentState != SERVICE_STOPPED) {
        bool stopRequested = status.dwCurrentState == SERVICE_STOP_PENDING;
        if (!stopRequested) {
            stopRequested = ControlService(service, SERVICE_CONTROL_STOP, &status) != 0;
            if (!stopRequested && GetLastError() == ERROR_SERVICE_NOT_ACTIVE) {
                stopRequested = true;
            }
        }
        if (!stopRequested) {
            result = ServiceResult::Failed;
            error = L"无法停止 NDASService（错误 " + std::to_wstring(GetLastError()) + L"）。";
        } else {
            ULONGLONG start = GetTickCount64();
            bool stopped = false;
            while (GetTickCount64() - start <= timeoutMs) {
                Sleep(200);
                if (!QueryServiceStatus(service, &status)) {
                    result = ServiceResult::Failed;
                    error = L"无法查询 NDASService 状态。";
                    break;
                }
                if (status.dwCurrentState == SERVICE_STOPPED) {
                    stopped = true;
                    break;
                }
            }
            if (result == ServiceResult::Ok && !stopped) {
                result = ServiceResult::Failed;
                error = L"停止 NDASService 超时。";
            }
        }
    }

    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}

ServiceResult StartNdasService(DWORD timeoutMs, std::wstring& error) {
    SC_HANDLE manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (manager == nullptr) {
        error = L"无法连接服务管理器（错误 " + std::to_wstring(GetLastError()) + L"）。";
        return ServiceResult::Failed;
    }
    SC_HANDLE service = OpenServiceW(manager, kServiceName,
                                     SERVICE_START | SERVICE_QUERY_STATUS);
    if (service == nullptr) {
        DWORD lastError = GetLastError();
        CloseServiceHandle(manager);
        if (lastError == ERROR_SERVICE_DOES_NOT_EXIST) {
            return ServiceResult::NotFound;
        }
        error = L"无法打开 NDASService（错误 " + std::to_wstring(lastError) + L"）。";
        return ServiceResult::Failed;
    }

    ServiceResult result = ServiceResult::Ok;
    bool started = StartServiceW(service, 0, nullptr) != 0;
    if (!started && GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
        started = true;
    }
    if (!started) {
        result = ServiceResult::Failed;
        error = L"无法启动 NDASService（错误 " + std::to_wstring(GetLastError()) + L"）。";
    } else {
        ULONGLONG start = GetTickCount64();
        bool running = false;
        SERVICE_STATUS status{};
        while (GetTickCount64() - start <= timeoutMs) {
            if (!QueryServiceStatus(service, &status)) {
                result = ServiceResult::Failed;
                error = L"无法查询 NDASService 状态。";
                break;
            }
            if (status.dwCurrentState == SERVICE_RUNNING) {
                running = true;
                break;
            }
            Sleep(200);
        }
        if (result == ServiceResult::Ok && !running) {
            result = ServiceResult::Failed;
            error = L"等待 NDASService 启动超时。";
        }
    }

    CloseServiceHandle(service);
    CloseServiceHandle(manager);
    return result;
}

int KillProcessesByImageName(const wchar_t* imageName) {
    int killed = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, imageName) != 0 ||
                entry.th32ProcessID == GetCurrentProcessId()) {
                continue;
            }
            HANDLE process = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE,
                                         entry.th32ProcessID);
            if (process == nullptr) {
                continue;
            }
            if (TerminateProcess(process, 1)) {
                WaitForSingleObject(process, 5000);
                ++killed;
            }
            CloseHandle(process);
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return killed;
}

// ---------------------------------------------------------------- guard

std::wstring ProgramFilesPath() {
    PWSTR path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &path))) {
        std::wstring result(path);
        CoTaskMemFree(path);
        return result;
    }
    return L"C:\\Program Files";
}

std::wstring FindGuardPath() {
    std::wstring path = ProgramFilesPath() + L"\\NDAS\\Guard\\NdasGuard.exe";
    return FileExists(path) ? path : std::wstring();
}

bool IsNdasInstalled() {
    std::wstring programFiles = ProgramFilesPath();
    return FileExists(programFiles + L"\\NDAS\\NDAS.exe") ||
           FileExists(programFiles + L"\\NDAS\\Service\\NDASService.exe");
}

bool RunGuardCommand(const std::wstring& guardPath, const wchar_t* arguments, DWORD timeoutMs,
                     std::wstring& detail) {
    std::wstring commandLine = L"\"" + guardPath + L"\" " + arguments;
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(guardPath.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        detail = L"无法运行 NdasGuard（错误 " + std::to_wstring(GetLastError()) + L"）。";
        return false;
    }

    DWORD wait = WaitForSingleObject(process.hProcess, timeoutMs);
    bool ok = false;
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 1);
        detail = L"NdasGuard 响应超时。";
    } else {
        DWORD exitCode = 1;
        GetExitCodeProcess(process.hProcess, &exitCode);
        if (exitCode == 0) {
            ok = true;
        } else {
            detail = L"NdasGuard 退出码 " + std::to_wstring(exitCode) + L"。";
        }
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return ok;
}

// ---------------------------------------------------------------- msiexec

std::wstring SystemDirectory() {
    wchar_t buffer[MAX_PATH];
    UINT length = GetSystemDirectoryW(buffer, MAX_PATH);
    if (length == 0) {
        return L"C:\\Windows\\System32";
    }
    return buffer;
}

std::wstring QuoteArgument(const std::wstring& value) {
    std::wstring text = value;
    if (!text.empty() && text.back() == L'\\') {
        text.pop_back();
    }
    bool needsQuotes = text.find(L' ') != std::wstring::npos ||
                       text.find(L'\t') != std::wstring::npos;
    return needsQuotes ? (L"\"" + text + L"\"") : text;
}

bool RunMsiexec(const std::wstring& arguments, DWORD timeoutMs, DWORD& exitCode,
                std::wstring& error) {
    std::wstring exe = SystemDirectory() + L"\\msiexec.exe";
    std::wstring commandLine = L"\"" + exe + L"\" " + arguments;
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    if (!CreateProcessW(exe.c_str(), mutableCommand.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process)) {
        error = L"无法启动 Windows Installer（错误 " + std::to_wstring(GetLastError()) + L"）。";
        return false;
    }

    DWORD wait = WaitForSingleObject(process.hProcess, timeoutMs);
    if (wait != WAIT_OBJECT_0) {
        TerminateProcess(process.hProcess, 1);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        error = L"Windows Installer 执行超时。";
        return false;
    }
    exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return true;
}

bool IsProductInstalled(const std::string& productCode) {
    if (productCode.empty()) {
        return false;
    }
    std::wstring key = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" +
                       WideFromUtf8(productCode);
    HKEY handle = nullptr;
    LONG status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.c_str(), 0,
                                KEY_READ | KEY_WOW64_64KEY, &handle);
    if (status == ERROR_SUCCESS) {
        RegCloseKey(handle);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------- backups

void CleanupBackups(const std::wstring& root, size_t keep) {
    std::vector<std::wstring> backups;
    WIN32_FIND_DATAW data{};
    HANDLE find = FindFirstFileW((root + L"\\current.bak-*").c_str(), &data);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                backups.push_back(root + L"\\" + data.cFileName);
            }
        } while (FindNextFileW(find, &data));
        FindClose(find);
    }
    std::sort(backups.begin(), backups.end());
    while (backups.size() > keep) {
        DeleteTreeQuiet(backups.front());
        backups.erase(backups.begin());
    }
}

}  // namespace

// ---------------------------------------------------------------- public info

bool LoadEmbeddedInfo(UpdateInfo& info) {
    const void* data = nullptr;
    size_t size = 0;
    if (!ReadResourceBytes(IDR_INFO, data, size)) {
        return false;
    }
    std::string text(static_cast<const char*>(data), size);
    size_t start = 0;
    while (start < text.size()) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) {
            end = text.size();
        }
        std::string line = text.substr(start, end - start);
        size_t equals = line.find('=');
        if (equals != std::string::npos) {
            std::string key = line.substr(0, equals);
            std::string value = line.substr(equals + 1);
            while (!key.empty() && (key.back() == '\r' || key.back() == ' ')) {
                key.pop_back();
            }
            while (!value.empty() && (value.back() == '\r' || value.back() == ' ')) {
                value.pop_back();
            }
            if (key == "version") {
                info.version = value;
            } else if (key == "productCode") {
                info.productCode = value;
            } else if (key == "hashes" || key == "domains" || key == "ips" || key == "msiBytes") {
                uint64_t number = _strtoui64(value.c_str(), nullptr, 10);
                if (key == "hashes") {
                    info.hashes = number;
                } else if (key == "domains") {
                    info.domains = number;
                } else if (key == "ips") {
                    info.ips = number;
                } else {
                    info.msiBytes = number;
                }
            }
        }
        if (end == text.size()) {
            break;
        }
        start = end + 1;
    }
    return !info.version.empty() && !info.productCode.empty();
}

bool GetInstalledSignatureVersion(const std::wstring& signatureRoot, std::string& version) {
    return ReadManifestVersion(signatureRoot + L"\\current\\manifest.json", version);
}

std::wstring DefaultSignatureRoot() {
    PWSTR path = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &path))) {
        std::wstring root = std::wstring(path) + L"\\NDAS\\signatures";
        CoTaskMemFree(path);
        return root;
    }
    wchar_t fallback[MAX_PATH];
    DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", fallback, MAX_PATH);
    if (length > 0 && length < MAX_PATH) {
        return std::wstring(fallback) + L"\\NDAS\\signatures";
    }
    return L"C:\\Users\\Public\\NDAS\\signatures";
}

// ---------------------------------------------------------------- install

UpdateResult RunOfflineUpdate(const UpdateOptions& options, const UpdateProgressSink& progress) {
    UpdateResult result;
    const std::wstring root = options.signatureRoot.empty() ? DefaultSignatureRoot()
                                                            : options.signatureRoot;
    const std::wstring current = root + L"\\current";
    const std::wstring backup = current + L".bak-" + TimestampForName();
    const std::wstring testInstallRoot = root + L"\\NDAS-Signatures\\current";
    std::wstring msiPath;
    bool guardPresent = false;
    bool guardDisarmed = false;
    bool hadCurrent = false;
    bool backupMoved = false;
    bool installAttempted = false;

    auto report = [&](int percent, const std::wstring& text) {
        AppendLog(text);
        if (progress.report) {
            progress.report(percent, text);
        }
    };

    try {
        UpdateInfo info;
        if (!LoadEmbeddedInfo(info)) {
            Fail(L"内置安装信息损坏，无法读取病毒库版本。");
        }
        result.version = WideFromUtf8(info.version);
        AppendLog(L"=== NDAS 病毒库安装开始 ===");
        AppendLog(L"目标目录：" + root + (options.testMode ? L"（测试模式）" : L""));
        AppendLog(L"目标版本：" + result.version + L"，产品代码：" + WideFromUtf8(info.productCode));

        report(3, L"正在准备安装包…");
        msiPath = TempDirectory() + L"\\NDAS-Signatures-" + result.version + L".msi";
        WriteEmbeddedMsi(msiPath);
        std::wstring msiLog = TempDirectory() + L"\\NDAS-Signatures-" + result.version + L"-msi.log";

        if (!options.testMode && !IsNdasInstalled()) {
            Fail(L"未检测到 NDAS 安装（" + ProgramFilesPath() + L"\\NDAS）。请先安装 NDAS。");
        }

        std::string installedVersion;
        bool sameVersion = GetInstalledSignatureVersion(root, installedVersion) &&
                           installedVersion == info.version;

        if (!options.testMode) {
            report(10, L"正在停止 NDAS 保护服务…");
            std::wstring guardPath = FindGuardPath();
            if (!guardPath.empty()) {
                guardPresent = true;
                std::wstring detail;
                if (RunGuardCommand(guardPath, L"--disarm", 30000, detail)) {
                    guardDisarmed = true;
                    AppendLog(L"NdasGuard 已 disarm。");
                } else {
                    AppendLog(L"NdasGuard disarm 失败：" + detail);
                }
            }
            std::wstring serviceError;
            ServiceResult stopped = StopNdasService(60000, serviceError);
            if (stopped == ServiceResult::Failed) {
                Fail(L"停止 NDAS 服务失败：" + serviceError);
            }
            int killed = KillProcessesByImageName(L"NDAS.exe");
            AppendLog(L"结束 NDAS.exe 进程：" + std::to_wstring(killed));
        }

        report(15, (sameVersion ? L"正在重新安装 NDAS 病毒库 " : L"正在安装 NDAS 病毒库 ") +
                       result.version + L"…");
        hadCurrent = DirExists(current);
        if (!options.testMode && hadCurrent) {
            if (!MoveDirectory(current, backup)) {
                Fail(L"备份当前病毒库目录失败。");
            }
            backupMoved = true;
            AppendLog(L"旧病毒库已备份至 " + backup);
        }

        std::wstring arguments;
        if (options.testMode) {
            arguments = L"/a " + QuoteArgument(msiPath) + L" /qn /norestart /l*v " +
                        QuoteArgument(msiLog) + L" TARGETDIR=" + QuoteArgument(root);
        } else {
            bool installed = IsProductInstalled(info.productCode);
            arguments = L"/i " + QuoteArgument(msiPath) + L" /qn /norestart /l*v " +
                        QuoteArgument(msiLog) + L" REINSTALLMODE=amus SIGROOT=" +
                        QuoteArgument(root);
            if (installed) {
                arguments += L" REINSTALL=ALL";
            }
        }
        AppendLog(L"msiexec " + arguments);

        report(25, L"正在安装 NDAS 病毒库 " + result.version + L"…");
        installAttempted = true;
        DWORD exitCode = 1;
        std::wstring msiError;
        if (!RunMsiexec(arguments, 15 * 60 * 1000, exitCode, msiError)) {
            Fail(L"Windows Installer 执行失败：" + msiError);
        }
        AppendLog(L"msiexec 退出码：" + std::to_wstring(exitCode));
        if (exitCode != 0 && exitCode != 3010 && exitCode != 1641) {
            Fail(L"安装失败（Windows Installer 退出码 " + std::to_wstring(exitCode) + L"）。");
        }

        std::wstring installRoot = options.testMode ? testInstallRoot : current;
        report(85, L"正在校验病毒库文件…");
        ManifestInfo manifest;
        LoadManifest(installRoot + L"\\manifest.json", manifest);
        if (manifest.version != info.version) {
            Fail(L"安装后的病毒库版本与安装包不一致。");
        }
        VerifyFiles(installRoot, manifest, [&](int percent) {
            report(85 + percent * 8 / 100, L"正在校验病毒库文件…");
        });

        if (!options.testMode) {
            report(95, L"正在启动 NDAS 保护服务…");
            std::wstring startError;
            ServiceResult started = StartNdasService(60000, startError);
            if (started == ServiceResult::Failed) {
                Fail(L"启动 NDAS 服务失败：" + startError);
            }
            if (guardPresent) {
                std::wstring guardPath = FindGuardPath();
                std::wstring detail;
                if (!guardPath.empty() &&
                    RunGuardCommand(guardPath, L"--arm", 30000, detail)) {
                    AppendLog(L"NdasGuard 已重新 arm。");
                } else {
                    AppendLog(L"NdasGuard arm 失败：" + detail);
                }
            }
            CleanupBackups(root, 2);
        }

        DeleteFileW(msiPath.c_str());

        result.ok = true;
        result.status = sameVersion ? (L"已安装此更新（版本 " + result.version + L"）")
                                    : L"NDAS 病毒库安装成功";
        result.detail = L"病毒库版本：" + result.version;
        if (info.hashes != 0) {
            result.detail += L"\n哈希 " + FormatNumber(info.hashes) + L" · 域名 " +
                             FormatNumber(info.domains) + L" · IP " + FormatNumber(info.ips);
        }
        if (!options.testMode) {
            result.detail += L"\n安装记录：应用和功能中的「NDAS 病毒库 " + result.version + L"」";
        }
        report(100, result.status);
        AppendLog(L"安装成功。");
        return result;
    } catch (const UpdateFailure& failure) {
        AppendLog(L"失败：" + failure.message);
        bool rolledBack = false;

        if (!options.testMode) {
            if (installAttempted) {
                UpdateInfo info;
                if (LoadEmbeddedInfo(info) && IsProductInstalled(info.productCode)) {
                    DWORD code = 1;
                    std::wstring ignored;
                    std::wstring arguments = L"/x " + QuoteArgument(WideFromUtf8(info.productCode)) +
                                             L" /qn /norestart";
                    if (RunMsiexec(arguments, 120000, code, ignored)) {
                        AppendLog(L"已移除本次注册的 MSI 产品记录（退出码 " +
                                  std::to_wstring(code) + L"）。");
                    }
                }
            }
            if (backupMoved) {
                DeleteTreeQuiet(current);
                rolledBack = MoveDirectory(backup, current);
                AppendLog(rolledBack ? L"已回滚到原有病毒库。" : L"回滚失败！");
            } else if (!hadCurrent) {
                // 首次安装失败：清理半成品目录。
                DeleteTreeQuiet(current);
            }
            std::wstring ignored;
            StartNdasService(60000, ignored);
            std::wstring guardPath = FindGuardPath();
            if (guardPresent && !guardPath.empty()) {
                std::wstring detail;
                RunGuardCommand(guardPath, L"--arm", 30000, detail);
            }
        }
        if (!msiPath.empty()) {
            DeleteFileW(msiPath.c_str());
        }
        result.ok = false;
        result.status = L"安装失败";
        result.detail = failure.message;
        if (rolledBack) {
            result.detail += L"\n已恢复到原有病毒库。";
        }
        report(100, result.status);
        return result;
    }
}
