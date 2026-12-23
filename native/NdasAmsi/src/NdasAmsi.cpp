// NdasAmsi.cpp — NDAS AMSI provider (in-proc COM server implementing IAntimalwareProvider).
//
// 宿主进程（PowerShell / wscript / Office VBA / .NET 等）调用 AmsiScanBuffer 时会加载本 DLL。
// 约束：in-proc，必须极快、绝不抛异常。这里只做两件事：
//   1. 通过 IAmsiStream 读出解码后的脚本内容（上限 8MB）；
//   2. 经命名管道 NDAS.Amsi.v1 同步问 NDAS 服务要判定（短超时，失败一律 NOT_DETECTED）。
// 判定逻辑全部在服务端（Aegis.Service AmsiPipeServer → ScriptContentScanner）。

#include <windows.h>
#include <unknwn.h>
#include <objbase.h>
#include <amsi.h>

#include <cstring>
#include <string>
#include <vector>

namespace {

// {811EE127-60E7-4675-87F9-BBAF36BA1004}
const GUID kProviderClsid = {0x811ee127, 0x60e7, 0x4675, {0x87, 0xf9, 0xbb, 0xaf, 0x36, 0xba, 0x10, 0x04}};

const wchar_t kPipeName[] = L"\\\\.\\pipe\\NDAS.Amsi.v1";
constexpr ULONGLONG kMaxContentBytes = 8ull * 1024 * 1024;
constexpr DWORD kPipeTimeoutMs = 800;
constexpr size_t kMaxResponseBytes = 256 * 1024;

volatile LONG g_serverLocks = 0;

std::string Base64Encode(const unsigned char* data, size_t size)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((size + 2) / 3) * 4);
    size_t i = 0;
    while (i + 2 < size)
    {
        const unsigned v = (static_cast<unsigned>(data[i]) << 16) |
                           (static_cast<unsigned>(data[i + 1]) << 8) |
                           static_cast<unsigned>(data[i + 2]);
        out.push_back(table[(v >> 18) & 63]);
        out.push_back(table[(v >> 12) & 63]);
        out.push_back(table[(v >> 6) & 63]);
        out.push_back(table[v & 63]);
        i += 3;
    }

    if (i + 1 == size)
    {
        const unsigned v = static_cast<unsigned>(data[i]) << 16;
        out.push_back(table[(v >> 18) & 63]);
        out.push_back(table[(v >> 12) & 63]);
        out.push_back('=');
        out.push_back('=');
    }
    else if (i + 2 == size)
    {
        const unsigned v = (static_cast<unsigned>(data[i]) << 16) |
                           (static_cast<unsigned>(data[i + 1]) << 8);
        out.push_back(table[(v >> 18) & 63]);
        out.push_back(table[(v >> 12) & 63]);
        out.push_back(table[(v >> 6) & 63]);
        out.push_back('=');
    }

    return out;
}

std::string JsonEscape(const std::wstring& value)
{
    std::string out;
    out.reserve(value.size());
    for (const wchar_t ch : value)
    {
        if (ch == L'"' || ch == L'\\')
        {
            out.push_back('\\');
            out.push_back(static_cast<char>(ch));
        }
        else if (ch >= 0x20 && ch < 0x7f)
        {
            out.push_back(static_cast<char>(ch));
        }
        else
        {
            out.push_back('?');
        }
    }

    return out;
}

// 等待重叠 IO 完成；immediate 表示调用方 API 已经返回 TRUE（同步完成）。
DWORD WaitOverlappedIo(HANDLE pipe, HANDLE event, OVERLAPPED& ov, DWORD& transferred, BOOL immediate)
{
    if (immediate)
    {
        return GetOverlappedResult(pipe, &ov, &transferred, FALSE) ? ERROR_SUCCESS : GetLastError();
    }

    if (GetLastError() != ERROR_IO_PENDING)
    {
        return GetLastError();
    }

    if (WaitForSingleObject(event, kPipeTimeoutMs) != WAIT_OBJECT_0)
    {
        CancelIo(pipe);
        return ERROR_TIMEOUT;
    }

    return GetOverlappedResult(pipe, &ov, &transferred, FALSE) ? ERROR_SUCCESS : GetLastError();
}

std::string PipeExchange(const std::string& request)
{
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 2 && pipe == INVALID_HANDLE_VALUE; ++attempt)
    {
        pipe = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED, nullptr);
        if (pipe != INVALID_HANDLE_VALUE)
        {
            break;
        }

        if (GetLastError() != ERROR_PIPE_BUSY || !WaitNamedPipeW(kPipeName, 200))
        {
            return {};
        }
    }

    if (pipe == INVALID_HANDLE_VALUE)
    {
        return {};
    }

    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event == nullptr)
    {
        CloseHandle(pipe);
        return {};
    }

    std::string response;
    bool ok = false;

    OVERLAPPED ov = {};
    ov.hEvent = event;
    DWORD transferred = 0;
    const BOOL wrote = WriteFile(pipe, request.data(), static_cast<DWORD>(request.size()), nullptr, &ov);
    if (WaitOverlappedIo(pipe, event, ov, transferred, wrote) == ERROR_SUCCESS &&
        transferred == request.size())
    {
        char buffer[8192];
        for (;;)
        {
            ResetEvent(event);
            OVERLAPPED rov = {};
            rov.hEvent = event;
            transferred = 0;
            const BOOL read = ReadFile(pipe, buffer, sizeof(buffer), nullptr, &rov);
            if (WaitOverlappedIo(pipe, event, rov, transferred, read) != ERROR_SUCCESS || transferred == 0)
            {
                break;
            }

            response.append(buffer, transferred);
            if (response.find('\n') != std::string::npos)
            {
                ok = true;
                break;
            }

            if (response.size() > kMaxResponseBytes)
            {
                break;
            }
        }
    }

    CloseHandle(event);
    CloseHandle(pipe);
    return ok ? response : std::string();
}

std::wstring ReadStringAttribute(IAmsiStream* stream, AMSI_ATTRIBUTE attribute)
{
    wchar_t buffer[512] = {};
    ULONG ret = 0;
    if (SUCCEEDED(stream->GetAttribute(attribute, sizeof(buffer), reinterpret_cast<BYTE*>(buffer), &ret)) &&
        ret >= sizeof(wchar_t))
    {
        size_t count = ret / sizeof(wchar_t);
        if (count > 511)
        {
            count = 511;
        }

        buffer[count] = 0;
        return buffer;
    }

    return std::wstring();
}

// 读出解码后的脚本内容；优先 CONTENT_ADDRESS，否则按 CONTENT_SIZE + Read 分块读。
bool ReadStreamContent(IAmsiStream* stream, std::vector<unsigned char>& content)
{
    ULONG ret = 0;
    PVOID address = nullptr;
    ULONGLONG size = 0;

    if (SUCCEEDED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof(address),
                                       reinterpret_cast<BYTE*>(&address), &ret)) &&
        address != nullptr &&
        SUCCEEDED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(size),
                                       reinterpret_cast<BYTE*>(&size), &ret)))
    {
        if (size > kMaxContentBytes)
        {
            size = kMaxContentBytes;
        }

        if (size > 0)
        {
            const auto* begin = static_cast<const unsigned char*>(address);
            content.assign(begin, begin + size);
            return true;
        }

        return false;
    }

    if (FAILED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(size),
                                    reinterpret_cast<BYTE*>(&size), &ret)) ||
        size == 0)
    {
        return false;
    }

    if (size > kMaxContentBytes)
    {
        size = kMaxContentBytes;
    }

    content.resize(static_cast<size_t>(size));
    ULONGLONG position = 0;
    while (position < size)
    {
        const ULONGLONG remaining = size - position;
        const ULONG toRead = static_cast<ULONG>(remaining > (1u << 20) ? (1u << 20) : remaining);
        ULONG read = 0;
        if (FAILED(stream->Read(position, toRead, content.data() + position, &read)) || read == 0)
        {
            break;
        }

        position += read;
    }

    content.resize(static_cast<size_t>(position));
    return !content.empty();
}

class AmsiProvider final : public IAntimalwareProvider
{
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override
    {
        if (ppvObject == nullptr)
        {
            return E_POINTER;
        }

        if (IsEqualIID(riid, IID_IUnknown))
        {
            *ppvObject = static_cast<IUnknown*>(static_cast<IAntimalwareProvider*>(this));
            AddRef();
            return S_OK;
        }

        if (IsEqualIID(riid, __uuidof(IAntimalwareProvider)))
        {
            *ppvObject = static_cast<IAntimalwareProvider*>(this);
            AddRef();
            return S_OK;
        }

        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override
    {
        return static_cast<ULONG>(InterlockedIncrement(&_refCount));
    }

    ULONG STDMETHODCALLTYPE Release() override
    {
        const LONG count = InterlockedDecrement(&_refCount);
        if (count == 0)
        {
            delete this;
        }

        return static_cast<ULONG>(count);
    }

    HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) override
    {
        if (result == nullptr)
        {
            return E_POINTER;
        }

        *result = AMSI_RESULT_NOT_DETECTED;
        if (stream == nullptr)
        {
            return E_INVALIDARG;
        }

        try
        {
            std::vector<unsigned char> content;
            if (!ReadStreamContent(stream, content))
            {
                return S_OK;
            }

            ULONGLONG session = 0;
            ULONG ret = 0;
            stream->GetAttribute(AMSI_ATTRIBUTE_SESSION, sizeof(session),
                                 reinterpret_cast<BYTE*>(&session), &ret);

            std::string request = "{\"app\":\"";
            request += JsonEscape(ReadStringAttribute(stream, AMSI_ATTRIBUTE_APP_NAME));
            request += "\",\"name\":\"";
            request += JsonEscape(ReadStringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME));
            request += "\",\"session\":";
            request += std::to_string(session);
            request += ",\"content\":\"";
            request += Base64Encode(content.data(), content.size());
            request += "\"}\n";

            const std::string response = PipeExchange(request);
            if (response.find("\"verdict\":\"detected\"") != std::string::npos)
            {
                *result = AMSI_RESULT_DETECTED;
            }
        }
        catch (...)
        {
            // Never let an exception escape into the host process.
        }

        return S_OK;
    }

    void STDMETHODCALLTYPE CloseSession(ULONGLONG /*session*/) override
    {
    }

    HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) override
    {
        if (displayName == nullptr)
        {
            return E_POINTER;
        }

        *displayName = nullptr;
        const wchar_t* name = L"NDAS 安全中心";
        const size_t bytes = (wcslen(name) + 1) * sizeof(wchar_t);
        const auto copy = static_cast<LPWSTR>(CoTaskMemAlloc(bytes));
        if (copy == nullptr)
        {
            return E_OUTOFMEMORY;
        }

        memcpy(copy, name, bytes);
        *displayName = copy;
        return S_OK;
    }

private:
    long _refCount = 1;
};

class ClassFactory final : public IClassFactory
{
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override
    {
        if (ppvObject == nullptr)
        {
            return E_POINTER;
        }

        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory))
        {
            *ppvObject = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }

        *ppvObject = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override
    {
        return static_cast<ULONG>(InterlockedIncrement(&_refCount));
    }

    ULONG STDMETHODCALLTYPE Release() override
    {
        return static_cast<ULONG>(InterlockedDecrement(&_refCount));
    }

    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppvObject) override
    {
        if (outer != nullptr)
        {
            return CLASS_E_NOAGGREGATION;
        }

        auto* provider = new (std::nothrow) AmsiProvider();
        if (provider == nullptr)
        {
            return E_OUTOFMEMORY;
        }

        const HRESULT hr = provider->QueryInterface(riid, ppvObject);
        provider->Release();
        return hr;
    }

    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override
    {
        if (lock)
        {
            InterlockedIncrement(&g_serverLocks);
        }
        else
        {
            InterlockedDecrement(&g_serverLocks);
        }

        return S_OK;
    }

private:
    long _refCount = 1;
};

ClassFactory g_factory;

} // namespace

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv)
{
    if (ppv == nullptr)
    {
        return E_POINTER;
    }

    *ppv = nullptr;
    if (!IsEqualCLSID(rclsid, kProviderClsid))
    {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    return g_factory.QueryInterface(riid, ppv);
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow()
{
    return g_serverLocks == 0 ? S_OK : S_FALSE;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(module);
    }

    return TRUE;
}
