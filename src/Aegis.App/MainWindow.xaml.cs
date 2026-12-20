using System.Runtime.InteropServices;
using System.Text;
using Aegis.App.Services;
using Aegis.App.Views;
using Aegis.Core.Infrastructure;
using Aegis.Core.Models;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage;

namespace Aegis.App;

public sealed partial class MainWindow : Window
{
    private const int SW_HIDE = 0;
    private const int SW_RESTORE = 9;
    private const int WM_DROPFILES = 0x0233;
    private const int WM_COPYDATA = 0x004A;
    private const int WM_COPYGLOBALDATA = 0x0049;
    private const int MSGFLT_ALLOW = 1;
    private const int GWLP_WNDPROC = -4;

    private delegate IntPtr WindowProc(IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam);

    private bool _suppressNavigation;
    private TrayIconService? _trayIcon;
    private AppWindow? _appWindow;
    private bool _exitRequested;
    private bool _trayHintShown;
    private IntPtr _previousWindowProc;
    private WindowProc? _windowProcDelegate;

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", EntryPoint = "ChangeWindowMessageFilterEx", SetLastError = true)]
    private static extern bool ChangeWindowMessageFilterEx(IntPtr hwnd, uint message, uint action, IntPtr changeFilterStruct);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    private static extern IntPtr SetWindowLongPtr(IntPtr hWnd, int index, IntPtr newValue);

    [DllImport("user32.dll", EntryPoint = "CallWindowProcW")]
    private static extern IntPtr CallWindowProc(IntPtr previous, IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam);

    [DllImport("shell32.dll", EntryPoint = "DragAcceptFiles")]
    private static extern void DragAcceptFiles(IntPtr hWnd, bool accept);

    [DllImport("shell32.dll", EntryPoint = "DragQueryFileW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint DragQueryFile(IntPtr hDrop, uint fileIndex, StringBuilder? buffer, uint bufferLength);

    [DllImport("shell32.dll", EntryPoint = "DragFinish")]
    private static extern void DragFinish(IntPtr hDrop);

    [DllImport("ole32.dll", EntryPoint = "RevokeDragDrop")]
    private static extern int RevokeDragDrop(IntPtr hWnd);

    public MainWindow()
    {
        InitializeComponent();
        Title = "NDAS 安全中心";
        TryResize();
        TrySetIcon();
        InitializeTrayIcon();
        EnableElevatedFileDrop();
        Closed += OnClosed;
    }

    private void RootGrid_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            if (e.DragUIOverride is { } overlay)
            {
                overlay.Caption = "拖放到这里开始扫描";
                overlay.IsCaptionVisible = true;
            }

            return;
        }

        e.AcceptedOperation = DataPackageOperation.None;
    }

    private async void RootGrid_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        IReadOnlyList<IStorageItem> items;
        try
        {
            items = await e.DataView.GetStorageItemsAsync();
        }
        catch
        {
            return;
        }

        var paths = items
            .Select(item => item.Path)
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        StartDroppedPaths(paths);
    }

    private void StartDroppedPaths(IReadOnlyList<string> paths)
    {
        if (paths.Count == 0)
        {
            return;
        }

        if (!App.Services.IsInitialized)
        {
            ShowGlobalMessage(InfoBarSeverity.Warning, "尚未就绪",
                App.Services.InitializationError ?? "安全引擎正在初始化，请稍后再拖入。");
            return;
        }

        var started = 0;
        var failed = new List<string>();
        foreach (var path in paths)
        {
            try
            {
                App.Services.StartScan(ScanProfileKind.Custom, path);
                started++;
            }
            catch
            {
                failed.Add(Path.GetFileName(path));
            }
        }

        if (started > 0)
        {
            NavigateTo("scan");
            ShowGlobalMessage(InfoBarSeverity.Informational, "已开始扫描",
                $"拖入的 {started} 个目标已加入扫描队列。");
        }

        if (failed.Count > 0)
        {
            ShowGlobalMessage(InfoBarSeverity.Warning, "部分目标未加入扫描",
                string.Join("、", failed.Take(5)));
        }
    }

    /// <summary>
    /// 以管理员身份运行时 UIPI 会挡住资源管理器（中完整性）的 OLE 拖放，WinUI 也不支持提权拖放。
    /// 退化为传统 WM_DROPFILES 通道：放行消息过滤 + DragAcceptFiles + 子类化窗口过程。
    /// </summary>
    private void EnableElevatedFileDrop()
    {
        if (!ElevationHelper.IsElevated)
        {
            return;
        }

        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            RootGrid.AllowDrop = false;
            RevokeDragDrop(handle);
            ChangeWindowMessageFilterEx(handle, WM_DROPFILES, MSGFLT_ALLOW, IntPtr.Zero);
            ChangeWindowMessageFilterEx(handle, WM_COPYDATA, MSGFLT_ALLOW, IntPtr.Zero);
            ChangeWindowMessageFilterEx(handle, WM_COPYGLOBALDATA, MSGFLT_ALLOW, IntPtr.Zero);
            DragAcceptFiles(handle, true);
            _windowProcDelegate = ElevatedWindowProc;
            _previousWindowProc = SetWindowLongPtr(handle, GWLP_WNDPROC,
                Marshal.GetFunctionPointerForDelegate(_windowProcDelegate));
        }
        catch
        {
            // Legacy drop support is best-effort.
        }
    }

    private IntPtr ElevatedWindowProc(IntPtr hWnd, uint message, IntPtr wParam, IntPtr lParam)
    {
        if (message == WM_DROPFILES)
        {
            List<string> paths;
            try
            {
                paths = ReadDropPaths(wParam);
            }
            catch
            {
                paths = new List<string>();
            }
            finally
            {
                DragFinish(wParam);
            }

            if (paths.Count > 0)
            {
                DispatcherQueue.TryEnqueue(() => StartDroppedPaths(paths));
            }

            return IntPtr.Zero;
        }

        return CallWindowProc(_previousWindowProc, hWnd, message, wParam, lParam);
    }

    private static List<string> ReadDropPaths(IntPtr hDrop)
    {
        var paths = new List<string>();
        var count = DragQueryFile(hDrop, uint.MaxValue, null, 0);
        for (uint i = 0; i < count; i++)
        {
            var length = DragQueryFile(hDrop, i, null, 0);
            if (length == 0)
            {
                continue;
            }

            var buffer = new StringBuilder((int)length + 1);
            if (DragQueryFile(hDrop, i, buffer, (uint)buffer.Capacity) > 0)
            {
                paths.Add(buffer.ToString());
            }
        }

        return paths.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private void Nav_Loaded(object sender, RoutedEventArgs e)
    {
        if (ContentFrame.Content is not null)
        {
            return;
        }

        _suppressNavigation = true;
        try
        {
            Nav.SelectedItem = Nav.MenuItems.OfType<NavigationViewItem>().FirstOrDefault(item => item.Tag as string == "dashboard");
            ContentFrame.Navigate(typeof(DashboardPage));
        }
        finally
        {
            _suppressNavigation = false;
        }
    }

    private void Nav_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (_suppressNavigation || args.SelectedItem is not NavigationViewItem item || item.Tag is not string tag)
        {
            return;
        }

        var pageType = ResolvePage(tag);
        if (pageType is not null)
        {
            ContentFrame.Navigate(pageType);
        }
    }

    public void NavigateTo(string tag, object? parameter = null)
    {
        var pageType = ResolvePage(tag);
        if (pageType is null)
        {
            return;
        }

        var item = Nav.MenuItems
            .Concat(Nav.FooterMenuItems)
            .OfType<NavigationViewItem>()
            .FirstOrDefault(candidate => string.Equals(candidate.Tag as string, tag, StringComparison.OrdinalIgnoreCase));

        _suppressNavigation = true;
        try
        {
            if (item is not null)
            {
                Nav.SelectedItem = item;
            }

            ContentFrame.Navigate(pageType, parameter);
        }
        finally
        {
            _suppressNavigation = false;
        }
    }

    public void ShowGlobalMessage(InfoBarSeverity severity, string title, string message)
    {
        GlobalInfo.Severity = severity;
        GlobalInfo.Title = title;
        GlobalInfo.Message = message;
        GlobalInfo.IsOpen = true;
    }

    public void ApplyTheme(AppThemePreference theme)
    {
        ThemeManager.ApplyDefenderPalette(theme == AppThemePreference.Defender);

        if (Content is FrameworkElement root)
        {
            root.RequestedTheme = theme switch
            {
                AppThemePreference.Light => ElementTheme.Light,
                AppThemePreference.Dark or AppThemePreference.Defender => ElementTheme.Dark,
                _ => ElementTheme.Default
            };
        }

        if (ContentFrame.Content?.GetType() is { } currentPage)
        {
            ContentFrame.Navigate(currentPage);
        }
    }

    private static Type? ResolvePage(string tag) => tag switch
    {
        "dashboard" => typeof(DashboardPage),
        "scan" => typeof(ScanPage),
        "history" => typeof(ProtectionHistoryPage),
        "providers" => typeof(ProvidersPage),
        "hips" => typeof(HipsPage),
        "update" => typeof(UpdatePage),
        "automation" => typeof(AutomationPage),
        _ => null
    };

    private void TryResize()
    {
        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(handle);
            var appWindow = AppWindow.GetFromWindowId(windowId);
            appWindow.Resize(new SizeInt32(1200, 800));
        }
        catch
        {
            // A fixed size is a convenience; older shells may reject it.
        }
    }

    private void TrySetIcon()
    {
        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(handle);
            var appWindow = AppWindow.GetFromWindowId(windowId);
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Aegis.ico");
            if (File.Exists(iconPath))
            {
                appWindow.SetIcon(iconPath);
            }
        }
        catch
        {
            // The executable icon is still embedded; the window icon is best-effort.
        }
    }

    private void InitializeTrayIcon()
    {
        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            var windowId = Microsoft.UI.Win32Interop.GetWindowIdFromWindow(handle);
            _appWindow = AppWindow.GetFromWindowId(windowId);

            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Aegis.ico");
            _trayIcon = new TrayIconService(iconPath, "NDAS 安全中心（后台运行中）", ShowFromTray, RequestExit);
            _appWindow.Closing += OnAppWindowClosing;
        }
        catch (Exception exception)
        {
            _trayIcon = null;
            LogTrayFailure(exception);
            ShowGlobalMessage(InfoBarSeverity.Warning, "托盘图标不可用", "后台托盘初始化失败，关闭主窗口将直接退出程序。");
        }
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_exitRequested || _trayIcon is null)
        {
            return;
        }

        args.Cancel = true;
        HideToTray(showHint: true);
    }

    private void HideToTray(bool showHint)
    {
        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            ShowWindow(handle, SW_HIDE);

            if (showHint && !_trayHintShown)
            {
                _trayHintShown = true;
                _trayIcon?.ShowNotification("NDAS 仍在后台运行", "双击托盘图标可重新打开主界面，退出请使用托盘菜单。");
            }
        }
        catch
        {
            // The window may already be gone during shutdown.
        }
    }

    public void ShowFromTray()
    {
        try
        {
            var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
            ShowWindow(handle, SW_RESTORE);
            SetForegroundWindow(handle);
            ThreatReminderService.AcknowledgeAll();
        }
        catch
        {
            // Showing the window is best-effort.
        }
    }

    private void RequestExit()
    {
        _exitRequested = true;
        _trayIcon?.Dispose();
        _trayIcon = null;
        Close();
    }

    public void ExitForRelaunch() => RequestExit();

    private static void LogTrayFailure(Exception exception)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.LogsRoot);
            File.AppendAllText(
                Path.Combine(AppPaths.LogsRoot, "ui-errors.log"),
                $"{DateTimeOffset.UtcNow:u} TrayIcon: {exception}{Environment.NewLine}");
        }
        catch
        {
            // Logging is best-effort only.
        }
    }

    public void ApplyStartupMode()
    {
        if (App.PostRemediationScanPending)
        {
            ShowFromTray();
            return;
        }

        if (!Environment.GetCommandLineArgs().Any(argument =>
                string.Equals(argument, "--background", StringComparison.OrdinalIgnoreCase)))
        {
            return;
        }

        HideToTray(showHint: false);
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        _trayIcon?.Dispose();
        _trayIcon = null;
        App.ShutdownSingleInstance();
        _ = DisposeServicesAsync();
    }

    private static async Task DisposeServicesAsync()
    {
        try
        {
            await App.Services.DisposeAsync();
        }
        catch
        {
            // The process is exiting; shutdown errors are not actionable.
        }
    }
}
