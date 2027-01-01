using Aegis.App.Services;
using Aegis.Core.Quarantine;
using Aegis.ML;
using Aegis.Core.Scanning;
using Aegis.Core.Service;
using Aegis.Hips;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;

namespace Aegis.App.Views;

public sealed partial class HipsPage : Page
{
    private bool _subscribed;
    private bool _attached;
    private bool _ready;
    private bool _suppressToggles;
    private bool _suppressTheme;
    private bool _themeReady;
    private bool _settingsLoaded;

    public HipsPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        _attached = true;
        if (!_subscribed)
        {
            App.Services.StateChanged += OnStateChanged;
            _subscribed = true;
        }

        if (!App.Services.IsInitialized)
        {
            try
            {
                await App.Services.InitializeAsync(AppContext.BaseDirectory);
            }
            catch
            {
                // The page renders the initialization error below.
            }
        }

        _ready = true;
        if (!_settingsLoaded)
        {
            _settingsLoaded = true;
            LoadSettingsUI();
            DispatcherQueue.TryEnqueue(() => _themeReady = true);
        }

        RefreshStatus();
        RefreshQuarantine();
    }

    private void BreadcrumbRoot_Click(object sender, RoutedEventArgs e) => App.MainWindow?.NavigateTo("dashboard");

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        _attached = false;
        _ready = false;
        if (_subscribed)
        {
            App.Services.StateChanged -= OnStateChanged;
            _subscribed = false;
        }
    }

    private void OnStateChanged(object? sender, EventArgs e)
    {
        if (_attached)
        {
            DispatcherQueue.TryEnqueue(RefreshStatus);
        }
    }

    private void LoadSettingsUI()
    {
        var services = App.Services;
        var settings = services.Settings;

        _suppressToggles = true;
        try
        {
            HipsToggle.IsOn = settings.HipsEnabled;
            BlockToggle.IsOn = settings.HipsBlockCritical;
            RealtimeToggle.IsOn = settings.RealtimeProtectionEnabled;
            ScanActiveToggle.IsOn = settings.RealtimeScanActiveProcesses;
            AutoTerminateToggle.IsOn = settings.AutoTerminateProcesses;
            BlockInjectionToggle.IsOn = settings.RealtimeBlockInjection;
            BlockRegistryToggle.IsOn = settings.RealtimeBlockRegistry;
            InvestigationModeBox.SelectedIndex = string.Equals(settings.InvestigationRemediateMode, "report",
                StringComparison.OrdinalIgnoreCase) ? 0 : 1;
            AutoDeleteP7bToggle.IsOn = settings.AutoDeleteMaliciousP7b;
            FirewallBlockToggle.IsOn = settings.FirewallAutoBlockEnabled;
            SandboxToggle.IsOn = settings.SandboxEnabled;
            SandboxRemediateToggle.IsOn = settings.SandboxAutoRemediate;
            ExtendedEngineIIToggle.IsOn = settings.ExtendedRuleEngineIIEnabled;
            IoaToggle.IsOn = settings.IoaEnabled;
            IoaAutoTerminateToggle.IsOn = settings.IoaAutoTerminateCritical;
            NotificationsToggle.IsOn = settings.NotificationsEnabled;
            AutoStartToggle.IsOn = settings.AutoStartEnabled;
        }
        finally
        {
            _suppressToggles = false;
        }

        _suppressTheme = true;
        try
        {
            ThemeBox.SelectedIndex = settings.ThemeStyle == AppThemeStyle.Defender ? 1 : 0;
            ColorModeBox.SelectedIndex = settings.ColorMode switch
            {
                AppColorMode.Light => 1,
                AppColorMode.Dark => 2,
                _ => 0
            };
            ColorModeBox.IsEnabled = settings.ThemeStyle == AppThemeStyle.Ndas;
        }
        finally
        {
            _suppressTheme = false;
        }

        MaxFileSizeBox.Value = Math.Round(Math.Clamp(settings.MaxFileSizeBytes, 1024 * 1024, 2L * 1024 * 1024 * 1024) / 1048576d, 0);
        DefaultExclusionsToggle.IsOn = settings.UseDefaultExclusions;
        ExclusionsBox.Text = string.Join(Environment.NewLine, settings.Exclusions);
        AllowedHashesBox.Text = string.Join(Environment.NewLine, settings.AllowedHashes);

        DataRootText.Text = "数据目录：" + services.DataRoot;
        SettingsFileText.Text = "设置文件：" + Path.Combine(services.DataRoot, "settings.json");
        VersionText.Text = $"NDAS {AppServices.ProductVersion} · 引擎 {AegisScanner.EngineVersion}";
        RefreshStatus();
    }

    private void RefreshStatus()
    {
        if (!_attached)
        {
            return;
        }

        var services = App.Services;
        var status = services.HipsStatus;
        UpdateSandboxStatus(services, status);
        RealtimeOffWarning.Visibility = services.IsInitialized && !services.Settings.RealtimeProtectionEnabled
            ? Visibility.Visible
            : Visibility.Collapsed;
        RealtimeStatusText.Text = !services.IsInitialized
            ? "安全引擎正在初始化。"
            : services.Settings.RealtimeProtectionEnabled
                ? services.UseService
                    ? "已启用：由 LocalSystem 防护服务扫描新启动程序、活动程序和桌面/下载新增文件。"
                    : "已启用：新启动程序和活动程序会做启发式扫描。"
                : "实时防护已关闭。";
        AutoStartStatusText.Text = !services.IsInitialized
            ? "—"
            : AutoStartService.IsEnabled()
                ? "已注册登录启动（--background，隐藏到托盘运行）。"
                : "未注册登录启动。";
        UpdateExtendedEngineIIStatus(services, status);
        UpdateIoaStatus(services, status);

        if (!services.IsInitialized)
        {
            StatusText.Text = "不可用";
            MonitorText.Text = services.HipsStartError ?? services.InitializationError ?? "安全引擎正在初始化。";
            EventCountText.Text = "0";
            CriticalCountText.Text = "0";
            LastErrorText.Text = services.HipsLastError ?? "—";
            return;
        }

        StatusText.Text = status?.HipsRunning == true
            ? "监控中"
            : services.Settings.HipsEnabled ? "未运行" : "已停用";
        MonitorText.Text = status is null
            ? "HIPS 尚未初始化。"
            : $"进程 {(status.ProcessMonitoringActive ? "开" : "关")} · 文件 {(status.FileMonitoringActive ? "开" : "关")} · 注册表 {(status.RegistryMonitoringActive ? "开" : "关")}"
              + (services.UseService ? " · LocalSystem 服务" : string.Empty);
        LastErrorText.Text = status?.LastError is { Length: > 0 } error
            ? "错误：" + error
            : services.HipsStartError ?? (services.UseService ? "由 NDAS 防护服务（LocalSystem）提供保护。" : "行为监控只记录本机事件。");
        UpdateAgentStatus(services, status);
        SignatureSourceText.Text = services.Signatures is null
            ? "病毒库：尚未加载"
            : "病毒库：" + services.Signatures.Version;

        var recent = services.HipsEvents;
        EventCountText.Text = services.HipsEventCount.ToString("N0");
        CriticalCountText.Text = recent.Count(hipsEvent => hipsEvent.Severity == HipsSeverity.Critical).ToString("N0");
    }

    private void UpdateExtendedEngineIIStatus(AppServices services, Aegis.Core.Service.ServiceStatus? status)
    {
        if (!services.IsInitialized)
        {
            ExtendedEngineIIStatusText.Text = "—";
            return;
        }

        var active = services.UseService
            ? status?.ExtendedRuleEngineIIActive == true
            : services.ExtendedRuleEngineIIActive;
        var loadedRules = services.UseService
            ? status?.YaraRuleCount ?? 0
            : services.Signatures?.YaraRuleCount ?? 0;
        var configured = services.Settings.ExtendedRuleEngineIIEnabled;
        ExtendedEngineIIStatusText.Text =
            $"当前运行：{(active ? "开启" : "关闭")} · 已加载 {loadedRules:N0} 条 YARA 规则" +
            (configured != active ? " · 重启 NDAS 后按新设置加载" : string.Empty);
    }

    private void UpdateIoaStatus(AppServices services, Aegis.Core.Service.ServiceStatus? status)
    {
        if (!services.IsInitialized)
        {
            IoaStatusText.Text = "行为检测：安全引擎正在初始化。";
            SysmonInstallButton.Visibility = Visibility.Collapsed;
            return;
        }

        if (!services.UseService || status?.IoaEnabled is not { } ioaEnabled)
        {
            IoaStatusText.Text = "行为检测：需要安装并运行新版 NDAS 防护服务（旧版服务不支持）。";
            SysmonInstallButton.Visibility = Visibility.Collapsed;
            return;
        }

        var parts = new List<string>();
        parts.Add(status.IoaSysmonState switch
        {
            "running" => "Sysmon 运行中" + (status.IoaSysmonVersion is { Length: > 0 } version ? " v" + version : string.Empty),
            "stopped" => "Sysmon 已安装但未运行",
            _ => "Sysmon 未安装"
        });
        if (!ioaEnabled)
        {
            parts.Add("行为检测已关闭");
        }
        else if (!status.IoaActive)
        {
            parts.Add("事件订阅未激活");
        }

        parts.Add($"IOA 规则 {status.IoaRuleCount} 条");
        parts.Add($"累计命中 {status.IoaTotalHits}");
        if (status.IoaLastError is { Length: > 0 } error)
        {
            parts.Add("错误：" + error);
        }

        IoaStatusText.Text = "行为检测：" + string.Join(" · ", parts);
        SysmonInstallButton.Visibility = ioaEnabled && status.IoaSysmonState != "running"
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private async void IoaToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || IoaToggle.IsOn == App.Services.Settings.IoaEnabled)
        {
            return;
        }

        var enabled = IoaToggle.IsOn;
        try
        {
            await App.Services.SetIoaEnabledAsync(enabled);
            ShowIoaInfo(InfoBarSeverity.Informational, enabled ? "行为检测已开启" : "行为检测已关闭",
                enabled ? "服务会在后台下载/安装 Sysmon 并订阅行为事件。" : "不再消费 Sysmon 行为事件。");
        }
        catch (Exception exception)
        {
            ShowIoaInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(IoaToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void IoaAutoTerminateToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready ||
            IoaAutoTerminateToggle.IsOn == App.Services.Settings.IoaAutoTerminateCritical)
        {
            return;
        }

        var enabled = IoaAutoTerminateToggle.IsOn;
        try
        {
            await App.Services.SetIoaAutoTerminateCriticalAsync(enabled);
            ShowIoaInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "IOA 高危自动终止已开启" : "已切回仅告警",
                enabled
                    ? "Critical 级 IOA 命中会尝试终止进程；系统目录和 NDAS 自身会被跳过。"
                    : "IOA 命中只记录事件，不终止进程。");
        }
        catch (Exception exception)
        {
            ShowIoaInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(IoaAutoTerminateToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void SysmonInstallButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            SysmonInstallButton.IsEnabled = false;
            ShowIoaInfo(InfoBarSeverity.Informational, "正在安装 Sysmon",
                "服务正在从微软官网下载并安装 Sysmon，请稍候…");
            var status = await App.Services.RetrySysmonInstallAsync();
            if (status?.IoaSysmonState == "running")
            {
                ShowIoaInfo(InfoBarSeverity.Success, "Sysmon 已就绪", "行为检测已可使用。");
            }
            else
            {
                ShowIoaInfo(InfoBarSeverity.Error, "Sysmon 安装未完成",
                    status?.LastError ?? status?.IoaLastError
                    ?? "请查看日志 %ProgramData%\\NDAS\\logs\\sysmon-install.log。");
            }
        }
        catch (Exception exception)
        {
            ShowIoaInfo(InfoBarSeverity.Error, "Sysmon 安装失败", exception.Message);
        }
        finally
        {
            SysmonInstallButton.IsEnabled = true;
            RefreshStatus();
        }
    }

    private void UpdateSandboxStatus(AppServices services, Aegis.Core.Service.ServiceStatus? status)
    {
        if (!services.IsInitialized)
        {
            SandboxStatusText.Text = "沙箱分析：安全引擎正在初始化。";
            return;
        }

        if (!services.UseService)
        {
            SandboxStatusText.Text = "沙箱分析：需要安装并运行 NDAS 防护服务（由 LocalSystem 服务执行）。";
            return;
        }

        if (status is null)
        {
            SandboxStatusText.Text = "沙箱分析：—";
            return;
        }

        if (!status.SandboxSupported)
        {
            SandboxStatusText.Text = "沙箱分析：需要将 NDAS 防护服务升级到 0.0.4.0a。";
            return;
        }

        if (!status.SandboxEnabled)
        {
            SandboxStatusText.Text = "沙箱分析：已关闭。";
            return;
        }

        if (!status.SandboxAvailable)
        {
            SandboxStatusText.Text = "沙箱分析：组件不可用"
                                     + (status.SandboxLastError is { Length: > 0 } error ? "（" + error + "）" : "。");
            return;
        }

        var parts = new List<string> { "引擎 " + status.SandboxEngineVersion };
        if (status.SandboxAnalyzing)
        {
            parts.Add("正在分析");
        }
        else if (status.SandboxQueueDepth > 0)
        {
            parts.Add($"排队 {status.SandboxQueueDepth}");
        }

        parts.Add($"已分析 {status.SandboxAnalyzed:N0}");
        parts.Add($"判定恶意 {status.SandboxMalicious:N0}");
        var text = "沙箱分析：" + string.Join(" · ", parts);
        if (status.SandboxLastAt is { } lastAt)
        {
            var path = string.IsNullOrWhiteSpace(status.SandboxLastPath)
                ? string.Empty
                : " " + Path.GetFileName(status.SandboxLastPath);
            text += $"\n最近 {lastAt.ToLocalTime():MM-dd HH:mm}{path} · {status.SandboxLastVerdict}（评分 {status.SandboxLastScore}）";
        }

        if (status.SandboxLastError is { Length: > 0 } lastError)
        {
            text += "\n错误：" + lastError;
        }

        SandboxStatusText.Text = text;
    }

    private async void SandboxToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || SandboxToggle.IsOn == App.Services.Settings.SandboxEnabled)
        {
            return;
        }

        var enabled = SandboxToggle.IsOn;
        try
        {
            await App.Services.SetSandboxEnabledAsync(enabled);
            ShowSandboxInfo(InfoBarSeverity.Informational,
                enabled ? "高熵样本沙箱分析已开启" : "高熵样本沙箱分析已关闭",
                enabled
                    ? "实时/闲时扫描发现高熵未知 PE 时，会排队交给内置 Speakeasy 模拟器做行为分析。"
                    : "高熵未知样本不再提交沙箱，只按本地启发式处理。");
        }
        catch (Exception exception)
        {
            ShowSandboxInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(SandboxToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void SandboxRemediateToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready ||
            SandboxRemediateToggle.IsOn == App.Services.Settings.SandboxAutoRemediate)
        {
            return;
        }

        var enabled = SandboxRemediateToggle.IsOn;
        try
        {
            await App.Services.SetSandboxAutoRemediateAsync(enabled);
            ShowSandboxInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "沙箱自动处置已开启" : "沙箱结果只告警",
                enabled
                    ? "沙箱判定恶意后会自动锁定文件、终止关联进程并封禁已知恶意网络指标。"
                    : "沙箱判定恶意时只记录事件，不自动锁定/终止。");
        }
        catch (Exception exception)
        {
            ShowSandboxInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(SandboxRemediateToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void ExtendedEngineIIToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready ||
            ExtendedEngineIIToggle.IsOn == App.Services.Settings.ExtendedRuleEngineIIEnabled)
        {
            return;
        }

        var enabled = ExtendedEngineIIToggle.IsOn;
        try
        {
            await App.Services.SetExtendedRuleEngineIIEnabledAsync(enabled);
            ShowExtendedEngineIIInfo(InfoBarSeverity.Warning, "重启 NDAS 后生效",
                enabled
                    ? "增强型规则引擎 II 已启用：重启 NDAS 后将加载扩展规则包，进程至少占用 5 GB 内存。"
                    : "增强型规则引擎 II 已关闭：重启 NDAS 后只加载基础规则集。");
        }
        catch (Exception exception)
        {
            ShowExtendedEngineIIInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(ExtendedEngineIIToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void HipsToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || HipsToggle.IsOn == App.Services.Settings.HipsEnabled)
        {
            return;
        }

        var enabled = HipsToggle.IsOn;
        try
        {
            await App.Services.SetHipsEnabledAsync(enabled);
            ShowInfo(InfoBarSeverity.Success, enabled ? "HIPS 已启用" : "HIPS 已停用",
                enabled ? "正在监控进程、文件和自启动项。" : "行为事件不再产生。");
        }
        catch (Exception exception)
        {
            ShowInfo(InfoBarSeverity.Error, "切换失败", exception.Message);
            RevertToggle(HipsToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void BlockToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || BlockToggle.IsOn == App.Services.Settings.HipsBlockCritical)
        {
            return;
        }

        var enabled = BlockToggle.IsOn;
        try
        {
            await App.Services.SetHipsBlockCriticalAsync(enabled);
            ShowInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "高危自动终止已开启" : "已切回仅告警",
                enabled ? "Critical 规则会尝试终止进程；系统目录和 NDAS 自身会被跳过。" : "HIPS 只记录事件，不终止进程。");
        }
        catch (Exception exception)
        {
            ShowInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(BlockToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void RealtimeToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || RealtimeToggle.IsOn == App.Services.Settings.RealtimeProtectionEnabled)
        {
            return;
        }

        var enabled = RealtimeToggle.IsOn;
        try
        {
            await App.Services.SetRealtimeProtectionEnabledAsync(enabled);
            ShowRealtimeInfo(enabled ? InfoBarSeverity.Success : InfoBarSeverity.Informational,
                enabled ? "实时防护已启用" : "实时防护已关闭",
                enabled ? "新启动程序和活动程序会做启发式扫描。" : "不再实时扫描进程。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "切换失败", exception.Message);
            RevertToggle(RealtimeToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void ScanActiveToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || ScanActiveToggle.IsOn == App.Services.Settings.RealtimeScanActiveProcesses)
        {
            return;
        }

        var enabled = ScanActiveToggle.IsOn;
        try
        {
            await App.Services.SetRealtimeScanActiveProcessesAsync(enabled);
            ShowRealtimeInfo(InfoBarSeverity.Informational, enabled ? "活动程序扫描已开启" : "活动程序扫描已关闭",
                enabled ? "会扫描新启动和当前活动的用户程序。" : "只监控行为，不主动扫描进程。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(ScanActiveToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void AutoTerminateToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || AutoTerminateToggle.IsOn == App.Services.Settings.AutoTerminateProcesses)
        {
            return;
        }

        var enabled = AutoTerminateToggle.IsOn;
        try
        {
            await App.Services.SetAutoTerminateProcessesAsync(enabled);
            ShowRealtimeInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "恶意进程自动终止已开启" : "已切回仅告警",
                enabled ? "进程扫描命中强证据（哈希/路径 IOC/YARA）时会终止对应进程；系统关键进程与排除项会被跳过。" : "发现恶意程序时只告警并锁定文件，不终止进程。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(AutoTerminateToggle, !enabled);
        }

        RefreshStatus();
    }

    private void UpdateAgentStatus(AppServices services, ServiceStatus? status)
    {
        ScriptEngineStatusText.Text = $"智能引擎 Lite（脚本专杀）：{ScriptEngine.Status}";

        if (!services.UseService)
        {
            AgentStatusText.Text = "智能引擎 Pro：需要安装并运行 NDAS 防护服务。";
            AgentInfo.IsOpen = false;
            return;
        }

        if (status is null)
        {
            AgentStatusText.Text = "智能引擎 Pro：—";
            AgentInfo.IsOpen = false;
            return;
        }

        var state = status.AgentState switch
        {
            AgentStates.Running => "运行中",
            AgentStates.Starting => "启动中",
            AgentStates.Restarting => "已停止，正在自动重启（扫描暂停）",
            AgentStates.Stopped => "已停止（扫描暂停）",
            AgentStates.Failed => "启动失败，扫描已停止",
            AgentStates.Unavailable => "不可用",
            _ => "未知"
        };
        AgentStatusText.Text =
            $"智能引擎 Pro（不可关闭）：{state} · 模型 {(status.AgentModelLoaded ? "已加载" : "规则模式")} · 决策 {status.AgentDecisionCount:N0} 次 · 队列 {status.AgentQueuedEvents} · 丢弃 {status.AgentDroppedEvents:N0}";
        if (status.ActiveCaseCount > 0)
        {
            AgentStatusText.Text += $" · 进行中的病毒链追查 {status.ActiveCaseCount} 个";
        }

        var failing = status.AgentState is AgentStates.Failed or AgentStates.Restarting or AgentStates.Stopped;
        AgentInfo.IsOpen = failing;
        if (failing)
        {
            AgentInfo.Title = "防护已暂停";
            AgentInfo.Message = string.IsNullOrWhiteSpace(status.AgentLastError)
                ? "智能引擎 Pro 不可用，所有自动扫描已停止。"
                : "智能引擎 Pro 不可用，所有自动扫描已停止：" + status.AgentLastError;
        }
    }

    private async void InvestigationModeBox_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressToggles || !_ready)
        {
            return;
        }

        var mode = InvestigationModeBox.SelectedIndex == 0 ? "report" : "auto";
        if (string.Equals(mode, App.Services.Settings.InvestigationRemediateMode, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        try
        {
            await App.Services.SetInvestigationRemediateModeAsync(mode);
        }
        catch (Exception exception)
        {
            _suppressToggles = true;
            try
            {
                InvestigationModeBox.SelectedIndex = string.Equals(App.Services.Settings.InvestigationRemediateMode,
                    "report", StringComparison.OrdinalIgnoreCase) ? 0 : 1;
            }
            finally
            {
                _suppressToggles = false;
            }

            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
        }

        RefreshStatus();
    }

    private async void AutoDeleteP7bToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || AutoDeleteP7bToggle.IsOn == App.Services.Settings.AutoDeleteMaliciousP7b)
        {
            return;
        }

        var enabled = AutoDeleteP7bToggle.IsOn;
        try
        {
            await App.Services.SetAutoDeleteMaliciousP7bAsync(enabled);
            ShowRealtimeInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "恶意 p7b 自动删除已开启" : "p7b 仅告警",
                enabled ? "仅在策略签名无效/不受信任或包含 Enabled:Disabled 时备份并删除；可信签名策略与目录占位不动。" : "发现恶意 SiPolicy.p7b 时只告警，不删除文件。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(AutoDeleteP7bToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void FirewallBlockToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || FirewallBlockToggle.IsOn == App.Services.Settings.FirewallAutoBlockEnabled)
        {
            return;
        }

        var enabled = FirewallBlockToggle.IsOn;
        try
        {
            await App.Services.SetFirewallAutoBlockAsync(enabled);
            ShowRealtimeInfo(enabled ? InfoBarSeverity.Warning : InfoBarSeverity.Informational,
                enabled ? "网络指标自动封禁已开启" : "网络指标自动封禁已关闭",
                enabled ? "扫描命中恶意域名/IP 后，防护服务会写入 hosts 回环并创建 NDAS-IOC-* 防火墙规则；关闭后会自动删除 NDAS 自己创建的条目。" : "已删除 NDAS 自己创建的网络封禁条目，不再自动写 hosts/防火墙。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(FirewallBlockToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void BlockInjectionToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || BlockInjectionToggle.IsOn == App.Services.Settings.RealtimeBlockInjection)
        {
            return;
        }

        var enabled = BlockInjectionToggle.IsOn;
        try
        {
            await App.Services.SetRealtimeBlockInjectionAsync(enabled);
            ShowRealtimeInfo(InfoBarSeverity.Warning, enabled ? "注入/侧载拦截已开启" : "注入/侧载拦截已关闭",
                enabled ? "发现用户目录 DLL 注入/侧载时会尝试终止目标进程。" : "只告警，不终止进程。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(BlockInjectionToggle, !enabled);
        }
    }

    private async void BlockRegistryToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || BlockRegistryToggle.IsOn == App.Services.Settings.RealtimeBlockRegistry)
        {
            return;
        }

        var enabled = BlockRegistryToggle.IsOn;
        try
        {
            await App.Services.SetRealtimeBlockRegistryAsync(enabled);
            ShowRealtimeInfo(InfoBarSeverity.Warning, enabled ? "注册表自启动保护已开启" : "注册表自启动保护已关闭",
                enabled ? "可疑 Run/RunOnce 值会被回滚。" : "只告警，不回滚注册表。");
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(BlockRegistryToggle, !enabled);
        }
    }

    private async void NotificationsToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || NotificationsToggle.IsOn == App.Services.Settings.NotificationsEnabled)
        {
            return;
        }

        try
        {
            await App.Services.SetNotificationsEnabledAsync(NotificationsToggle.IsOn);
        }
        catch (Exception exception)
        {
            ShowRealtimeInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(NotificationsToggle, !NotificationsToggle.IsOn);
        }
    }

    private async void AutoStartToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_suppressToggles || !_ready || AutoStartToggle.IsOn == App.Services.Settings.AutoStartEnabled)
        {
            return;
        }

        var enabled = AutoStartToggle.IsOn;
        try
        {
            await App.Services.SetAutoStartEnabledAsync(enabled);
            var actual = AutoStartService.IsEnabled();
            ShowAutoStartInfo(actual == enabled ? InfoBarSeverity.Success : InfoBarSeverity.Warning,
                enabled ? "自动启动已设置" : "自动启动已关闭",
                actual == enabled ? "登录时会在后台托盘启动 NDAS 安全服务。" : "注册表写入失败，请检查权限。");
        }
        catch (Exception exception)
        {
            ShowAutoStartInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
            RevertToggle(AutoStartToggle, !enabled);
        }

        RefreshStatus();
    }

    private async void SaveScan_Click(object sender, RoutedEventArgs e)
    {
        if (double.IsNaN(MaxFileSizeBox.Value))
        {
            ShowScanInfo(InfoBarSeverity.Warning, "值无效", "请填写 1–2048 之间的单文件大小上限。");
            return;
        }

        try
        {
            var megabytes = Math.Clamp(MaxFileSizeBox.Value, 1, 2048);
            var bytes = (long)(megabytes * 1024 * 1024);
            var exclusions = ExclusionsBox.Text
                .Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Trim())
                .Where(line => line.Length > 0)
                .ToArray();
            var allowedHashes = AllowedHashesBox.Text
                .Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries)
                .Select(line => line.Trim())
                .Where(line => line.Length > 0)
                .ToArray();

            await App.Services.SaveScanSettingsAsync(bytes, DefaultExclusionsToggle.IsOn, exclusions, allowedHashes);
            ShowScanInfo(InfoBarSeverity.Success, "扫描设置已保存",
                $"单文件上限 {megabytes:F0} MiB，排除项 {App.Services.Settings.Exclusions.Count} 条，允许哈希 {App.Services.Settings.AllowedHashes.Count} 条。");
        }
        catch (Exception exception)
        {
            ShowScanInfo(InfoBarSeverity.Error, "保存失败", exception.Message);
        }
    }

    private void RefreshQuarantine()
    {
        var rows = App.Services.Quarantine.GetEntries()
            .Select(QuarantineRow.From)
            .ToArray();
        QuarantineList.ItemsSource = rows;
        QuarantineList.Visibility = rows.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyQuarantinePanel.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineCountText.Text = $"{rows.Length} 项";
    }

    private async void RestoreQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not QuarantineRow row)
        {
            return;
        }

        if (!await ConfirmAsync("还原隔离文件",
                $"将 {row.FileName} 还原到：{row.OriginalPath}？原位置已有同名文件时会失败。", "还原"))
        {
            return;
        }

        try
        {
            await App.Services.Quarantine.RestoreAsync(row.Id);
            ShowQuarantineInfo(InfoBarSeverity.Success, "已还原", row.FileName + " 已还原到原位置。");
        }
        catch (Exception exception)
        {
            ShowQuarantineInfo(InfoBarSeverity.Error, "还原失败", exception.Message);
        }

        RefreshQuarantine();
    }

    private async void DeleteQuarantine_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not QuarantineRow row)
        {
            return;
        }

        if (!await ConfirmAsync("永久删除隔离文件",
                $"永久删除 {row.FileName}？此操作不可撤销，无法还原。", "永久删除"))
        {
            return;
        }

        try
        {
            await App.Services.Quarantine.DeleteAsync(row.Id);
            ShowQuarantineInfo(InfoBarSeverity.Informational, "已删除", row.FileName + " 已从隔离区永久删除。");
        }
        catch (Exception exception)
        {
            ShowQuarantineInfo(InfoBarSeverity.Error, "删除失败", exception.Message);
        }

        RefreshQuarantine();
    }

    private async Task<bool> ConfirmAsync(string title, string message, string primaryText)
    {
        var dialog = new ContentDialog
        {
            Title = title,
            Content = message,
            PrimaryButtonText = primaryText,
            CloseButtonText = "取消",
            DefaultButton = ContentDialogButton.Close,
            XamlRoot = XamlRoot
        };
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }

    private async void Theme_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressTheme || !_themeReady || !App.Services.IsInitialized)
        {
            return;
        }

        var style = ThemeBox.SelectedIndex == 1 ? AppThemeStyle.Defender : AppThemeStyle.Ndas;
        ColorModeBox.IsEnabled = style == AppThemeStyle.Ndas;
        if (style == App.Services.Settings.ThemeStyle)
        {
            return;
        }

        try
        {
            await App.Services.SetThemeStyleAsync(style);
        }
        catch (Exception exception)
        {
            ShowThemeInfo(InfoBarSeverity.Error, "主题切换失败", exception.Message);
        }
    }

    private async void ColorMode_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_suppressTheme || !_themeReady || !App.Services.IsInitialized)
        {
            return;
        }

        var mode = ColorModeBox.SelectedIndex switch
        {
            1 => AppColorMode.Light,
            2 => AppColorMode.Dark,
            _ => AppColorMode.System
        };
        if (mode == App.Services.Settings.ColorMode)
        {
            return;
        }

        try
        {
            await App.Services.SetColorModeAsync(mode);
        }
        catch (Exception exception)
        {
            ShowThemeInfo(InfoBarSeverity.Error, "明暗模式切换失败", exception.Message);
        }
    }

    private void ShowThemeInfo(InfoBarSeverity severity, string title, string message)
    {
        ThemeInfo.Severity = severity;
        ThemeInfo.Title = title;
        ThemeInfo.Message = message;
        ThemeInfo.IsOpen = true;
    }

    private void RevertToggle(ToggleSwitch toggle, bool value)
    {
        _suppressToggles = true;
        try
        {
            toggle.IsOn = value;
        }
        finally
        {
            _suppressToggles = false;
        }
    }

    private void ShowInfo(InfoBarSeverity severity, string title, string message)
    {
        HipsInfo.Severity = severity;
        HipsInfo.Title = title;
        HipsInfo.Message = message;
        HipsInfo.IsOpen = true;
    }

    private void ShowSandboxInfo(InfoBarSeverity severity, string title, string message)
    {
        SandboxInfo.Severity = severity;
        SandboxInfo.Title = title;
        SandboxInfo.Message = message;
        SandboxInfo.IsOpen = true;
    }

    private void ShowRealtimeInfo(InfoBarSeverity severity, string title, string message)
    {
        RealtimeInfo.Severity = severity;
        RealtimeInfo.Title = title;
        RealtimeInfo.Message = message;
        RealtimeInfo.IsOpen = true;
    }

    private void ShowScanInfo(InfoBarSeverity severity, string title, string message)
    {
        ScanInfo.Severity = severity;
        ScanInfo.Title = title;
        ScanInfo.Message = message;
        ScanInfo.IsOpen = true;
    }

    private void ShowAutoStartInfo(InfoBarSeverity severity, string title, string message)
    {
        AutoStartInfo.Severity = severity;
        AutoStartInfo.Title = title;
        AutoStartInfo.Message = message;
        AutoStartInfo.IsOpen = true;
    }

    private void ShowQuarantineInfo(InfoBarSeverity severity, string title, string message)
    {
        QuarantineInfo.Severity = severity;
        QuarantineInfo.Title = title;
        QuarantineInfo.Message = message;
        QuarantineInfo.IsOpen = true;
    }

    private void ShowExtendedEngineIIInfo(InfoBarSeverity severity, string title, string message)
    {
        ExtendedEngineIIInfo.Severity = severity;
        ExtendedEngineIIInfo.Title = title;
        ExtendedEngineIIInfo.Message = message;
        ExtendedEngineIIInfo.IsOpen = true;
    }

    private void ShowIoaInfo(InfoBarSeverity severity, string title, string message)
    {
        IoaInfo.Severity = severity;
        IoaInfo.Title = title;
        IoaInfo.Message = message;
        IoaInfo.IsOpen = true;
    }
}

public sealed class QuarantineRow
{
    public required string Id { get; init; }
    public required string FileName { get; init; }
    public required string Detail { get; init; }
    public required string OriginalPath { get; init; }

    public static QuarantineRow From(QuarantineEntry entry) => new()
    {
        Id = entry.Id,
        FileName = entry.FileName,
        Detail = $"{VerdictText(entry.Verdict)} · {entry.ThreatName ?? "未知威胁"} · 评分 {entry.Score} · " +
                 $"{entry.QuarantinedAt.ToLocalTime():MM-dd HH:mm}",
        OriginalPath = entry.OriginalPath
    };

    private static string VerdictText(Aegis.Core.Models.ThreatVerdict verdict) => verdict switch
    {
        Aegis.Core.Models.ThreatVerdict.Malicious => "恶意",
        Aegis.Core.Models.ThreatVerdict.Pua => "PUA",
        Aegis.Core.Models.ThreatVerdict.Attention => "重点关注",
        Aegis.Core.Models.ThreatVerdict.Suspicious => "可疑",
        _ => verdict.ToString()
    };
}

