#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>

#include <cstdint>
#include <string>

#include "resource.h"
#include "updater.h"

#pragma comment(lib, "comctl32.lib")

namespace {

constexpr UINT WM_APP_PROGRESS = WM_APP + 1;
constexpr UINT WM_APP_DONE = WM_APP + 2;

HBRUSH g_background = nullptr;
HFONT g_titleFont = nullptr;
HFONT g_textFont = nullptr;
HWND g_installDialog = nullptr;
UpdateOptions g_options;
UpdateResult g_result;
volatile LONG g_done = 0;

bool IsElevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    bool elevated = GetTokenInformation(token, TokenElevation, &elevation,
                                        sizeof(elevation), &returned) != 0 &&
                    elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) {
        return std::wstring();
    }
    int length = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()),
                                     nullptr, 0);
    if (length <= 0) {
        return std::wstring();
    }
    std::wstring out(static_cast<size_t>(length), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), length);
    return out;
}

std::wstring FormatBytes(uint64_t bytes) {
    wchar_t buffer[64];
    if (bytes >= (1ull << 30)) {
        swprintf_s(buffer, L"%.1f GB", static_cast<double>(bytes) / (1ull << 30));
    } else if (bytes >= (1ull << 20)) {
        swprintf_s(buffer, L"%.1f MB", static_cast<double>(bytes) / (1ull << 20));
    } else {
        swprintf_s(buffer, L"%llu KB", bytes / 1024);
    }
    return buffer;
}

uint64_t FreeBytesOnVolume(const std::wstring& path) {
    ULARGE_INTEGER freeBytes{};
    if (!GetDiskFreeSpaceExW(path.c_str(), &freeBytes, nullptr, nullptr)) {
        return 0;
    }
    return freeBytes.QuadPart;
}

std::wstring BuildConfirmText() {
    UpdateInfo info;
    if (!LoadEmbeddedInfo(info)) {
        return L"无法读取内置的安装信息，安装包可能已损坏。";
    }
    std::string installed;
    bool hasInstalled = GetInstalledSignatureVersion(g_options.signatureRoot, installed);
    std::wstring version = Utf8ToWide(info.version);
    bool sameVersion = hasInstalled && installed == info.version;

    std::wstring text = L"检测到病毒库更新：\r\n\r\n";
    text += L"当前版本：" + (hasInstalled ? Utf8ToWide(installed) : std::wstring(L"未安装")) + L"\r\n";
    text += L"目标版本：" + version + L"\r\n";
    text += L"安装包大小：" + FormatBytes(info.msiBytes) + L"\r\n";
    text += L"磁盘可用空间：" + FormatBytes(FreeBytesOnVolume(g_options.signatureRoot)) + L"\r\n";
    if (sameVersion) {
        text += L"已安装相同版本，仍将重新安装。\r\n";
    }
    text += L"\r\n是否安装 NDAS-" + version + L"？";
    return text;
}

DWORD WINAPI WorkerThread(void*) {
    UpdateProgressSink sink;
    sink.report = [](int percent, const std::wstring& text) {
        auto* copy = new std::wstring(text);
        if (!PostMessageW(g_installDialog, WM_APP_PROGRESS, static_cast<WPARAM>(percent),
                          reinterpret_cast<LPARAM>(copy))) {
            delete copy;
        }
    };
    g_result = RunOfflineUpdate(g_options, sink);
    InterlockedExchange(&g_done, 1);
    PostMessageW(g_installDialog, WM_APP_DONE, 0, 0);
    return 0;
}

void SetStatusText(HWND dialog, const std::wstring& text) {
    SetDlgItemTextW(dialog, IDC_STATUS, text.c_str());
}

void SetProgress(HWND dialog, int percent) {
    SendDlgItemMessageW(dialog, IDC_PROGRESS, PBM_SETPOS, static_cast<WPARAM>(percent), 0);
}

void ShowResult(HWND dialog) {
    std::wstring text = g_result.status;
    if (!g_result.detail.empty()) {
        text += L"\n" + g_result.detail;
    }
    SetStatusText(dialog, text);
    SetProgress(dialog, 100);
    SetDlgItemTextW(dialog, IDC_CLOSE, L"关闭");
    EnableWindow(GetDlgItem(dialog, IDC_CLOSE), TRUE);
    SetFocus(GetDlgItem(dialog, IDC_CLOSE));
    if (!g_result.ok) {
        SetWindowTextW(dialog, L"NDAS 病毒库独立安装程序 - 安装失败");
    }
}

void InitializeDialogCommon(HWND dialog) {
    HICON icon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_APP));
    SendMessageW(dialog, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(icon));
    SendDlgItemMessageW(dialog, IDC_APPICON, STM_SETICON, reinterpret_cast<WPARAM>(icon), 0);
    SendDlgItemMessageW(dialog, IDC_TITLE, WM_SETFONT, reinterpret_cast<WPARAM>(g_titleFont), TRUE);
    SendDlgItemMessageW(dialog, IDC_SUBTITLE, WM_SETFONT, reinterpret_cast<WPARAM>(g_textFont), TRUE);
}

INT_PTR CALLBACK ConfirmProc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_INITDIALOG:
        InitializeDialogCommon(dialog);
        SendDlgItemMessageW(dialog, IDC_INFO, WM_SETFONT, reinterpret_cast<WPARAM>(g_textFont),
                            TRUE);
        SetDlgItemTextW(dialog, IDC_INFO, BuildConfirmText().c_str());
        SetFocus(GetDlgItem(dialog, IDOK));
        return FALSE;  // 让系统设置默认焦点/按钮
    case WM_COMMAND:
        if (LOWORD(wParam) == IDOK) {
            EndDialog(dialog, IDOK);
            return TRUE;
        }
        if (LOWORD(wParam) == IDCANCEL) {
            EndDialog(dialog, IDCANCEL);
            return TRUE;
        }
        break;
    case WM_CLOSE:
        EndDialog(dialog, IDCANCEL);
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        HDC context = reinterpret_cast<HDC>(wParam);
        SetTextColor(context, RGB(32, 32, 32));
        SetBkColor(context, RGB(255, 255, 255));
        return reinterpret_cast<INT_PTR>(g_background);
    }
    case WM_ERASEBKGND: {
        RECT rect;
        GetClientRect(dialog, &rect);
        FillRect(reinterpret_cast<HDC>(wParam), &rect, g_background);
        return TRUE;
    }
    }
    return FALSE;
}

INT_PTR CALLBACK InstallProc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
    case WM_INITDIALOG: {
        g_installDialog = dialog;
        InitializeDialogCommon(dialog);
        SendDlgItemMessageW(dialog, IDC_STATUS, WM_SETFONT, reinterpret_cast<WPARAM>(g_textFont),
                            TRUE);
        EnableWindow(GetDlgItem(dialog, IDC_CLOSE), FALSE);
        SetProgress(dialog, 0);
        SetStatusText(dialog, L"正在准备安装…");
        HANDLE thread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
        return TRUE;
    }
    case WM_APP_PROGRESS: {
        auto* text = reinterpret_cast<std::wstring*>(lParam);
        SetStatusText(dialog, *text);
        SetProgress(dialog, static_cast<int>(wParam));
        delete text;
        return TRUE;
    }
    case WM_APP_DONE:
        ShowResult(dialog);
        return TRUE;
    case WM_COMMAND:
        if (LOWORD(wParam) == IDC_CLOSE) {
            if (InterlockedCompareExchange(&g_done, 1, 1) == 1) {
                EndDialog(dialog, g_result.ok ? 0 : 1);
            }
            return TRUE;
        }
        break;
    case WM_CLOSE:
        if (InterlockedCompareExchange(&g_done, 1, 1) == 1) {
            EndDialog(dialog, g_result.ok ? 0 : 1);
        }
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        HDC context = reinterpret_cast<HDC>(wParam);
        SetTextColor(context, RGB(32, 32, 32));
        SetBkColor(context, RGB(255, 255, 255));
        return reinterpret_cast<INT_PTR>(g_background);
    }
    case WM_ERASEBKGND: {
        RECT rect;
        GetClientRect(dialog, &rect);
        FillRect(reinterpret_cast<HDC>(wParam), &rect, g_background);
        return TRUE;
    }
    }
    return FALSE;
}

int RunQuiet() {
    UpdateResult result = RunOfflineUpdate(g_options, UpdateProgressSink{});
    return result.ok ? 0 : 7;
}

void ParseCommandLine() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv != nullptr) {
        for (int i = 1; i < argc; ++i) {
            std::wstring arg = argv[i];
            if (arg == L"/quiet" || arg == L"-q") {
                g_options.quiet = true;
            } else if ((arg == L"/target" || arg == L"-t") && i + 1 < argc) {
                g_options.signatureRoot = argv[++i];
                g_options.testMode = true;
            }
        }
        LocalFree(argv);
    }
    if (g_options.signatureRoot.empty()) {
        g_options.signatureRoot = DefaultSignatureRoot();
    }
}

}  // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int) {
    ParseCommandLine();

    if (g_options.quiet) {
        return RunQuiet();
    }

    if (!IsElevated()) {
        MessageBoxW(nullptr, L"请以管理员身份运行此程序。", L"NDAS 病毒库独立安装程序",
                    MB_ICONERROR | MB_OK);
        return 2;
    }

    INITCOMMONCONTROLSEX controls{};
    controls.dwSize = sizeof(controls);
    controls.dwICC = ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&controls);

    g_background = CreateSolidBrush(RGB(255, 255, 255));
    g_titleFont = CreateFontW(-19, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET,
                              OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                              DEFAULT_PITCH, L"Segoe UI");
    g_textFont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                             DEFAULT_PITCH, L"Segoe UI");

    INT_PTR confirm = DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_CONFIRM), nullptr,
                                      ConfirmProc, 0);
    int exitCode = 0;
    if (confirm == IDOK) {
        INT_PTR install = DialogBoxParamW(instance, MAKEINTRESOURCEW(IDD_INSTALL), nullptr,
                                          InstallProc, 0);
        exitCode = install == 0 ? 0 : 1;
    }

    DeleteObject(g_background);
    DeleteObject(g_titleFont);
    DeleteObject(g_textFont);
    return exitCode;
}
