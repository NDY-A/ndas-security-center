using Aegis.App.Services;
using Aegis.Core.Models;
using Aegis.Core.Scanning;
using Aegis.Core.Service;
using Aegis.Hips;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace Aegis.App.Views;

public sealed partial class ProtectionHistoryPage : Page
{
    private bool _subscribed;
    private readonly Dictionary<string, ScanJob> _watchedJobs = new(StringComparer.Ordinal);

    public ProtectionHistoryPage()
    {
        InitializeComponent();
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        RefreshHistory();
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        if (!_subscribed)
        {
            App.Services.StateChanged += OnStateChanged;
            App.Services.Coordinator.JobCompleted += OnJobCompleted;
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
                // 页面会展示初始化错误。
            }
        }

        RefreshHistory();
    }

    private void OnUnloaded(object sender, RoutedEventArgs e)
    {
        if (_subscribed)
        {
            App.Services.StateChanged -= OnStateChanged;
            App.Services.Coordinator.JobCompleted -= OnJobCompleted;
            _subscribed = false;
        }

        foreach (var job in _watchedJobs.Values)
        {
            job.Changed -= OnActiveJobChanged;
        }

        _watchedJobs.Clear();
    }

    private void OnStateChanged(object? sender, EventArgs e) =>
        DispatcherQueue.TryEnqueue(RefreshHistory);

    private void OnJobCompleted(object? sender, ScanJob job) =>
        DispatcherQueue.TryEnqueue(RefreshHistory);

    private void OnActiveJobChanged(object? sender, EventArgs e) =>
        DispatcherQueue.TryEnqueue(RefreshHistory);

    private void SyncActiveJobSubscriptions()
    {
        var running = App.Services.Coordinator.GetRunning();
        var ids = running.Select(job => job.Id).ToHashSet(StringComparer.Ordinal);
        foreach (var id in _watchedJobs.Keys.Where(id => !ids.Contains(id)).ToArray())
        {
            _watchedJobs[id].Changed -= OnActiveJobChanged;
            _watchedJobs.Remove(id);
        }

        foreach (var job in running)
        {
            if (!_watchedJobs.ContainsKey(job.Id))
            {
                job.Changed += OnActiveJobChanged;
                _watchedJobs[job.Id] = job;
            }
        }
    }

    private void RefreshHistory()
    {
        var services = App.Services;
        if (!services.IsInitialized)
        {
            FindingsSummaryText.Text = services.InitializationError ?? "安全引擎正在初始化。";
            FindingsList.ItemsSource = null;
            FindingsList.Visibility = Visibility.Collapsed;
            EmptyFindingsPanel.Visibility = Visibility.Visible;
            EventsSummaryText.Text = "还没有主动防护事件。";
            EventsList.ItemsSource = null;
            EventsList.Visibility = Visibility.Collapsed;
            EmptyEventsPanel.Visibility = Visibility.Visible;
            return;
        }

        SyncActiveJobSubscriptions();

        var findings = new List<ScanResultRow>();
        var runningCount = 0;
        foreach (var job in services.Coordinator.GetRunning())
        {
            runningCount++;
            var seenAt = job.StartedAt ?? job.SubmittedAt;
            foreach (var finding in job.LiveDetections)
            {
                findings.Add(CreateRow(finding, seenAt));
            }
        }

        var scanCount = 0;
        foreach (var job in services.Coordinator.GetRecent(100)
                     .Where(job => job.Summary is not null)
                     .OrderByDescending(job => job.Summary!.CompletedAt))
        {
            var summary = job.Summary!;
            scanCount++;
            foreach (var finding in summary.Detections)
            {
                findings.Add(CreateRow(finding, summary.CompletedAt));
            }
        }

        // 服务端执行的扫描（快速扫描等）：发现项来自 ServiceStatus.ScanFindings。
        foreach (var serviceFinding in services.ServiceScanFindings)
        {
            findings.Add(CreateRow(FromServiceFinding(serviceFinding), serviceFinding.DetectedAt));
        }

        var serviceScan = services.ServiceScan;
        if (serviceScan is not null)
        {
            if (serviceScan.Active)
            {
                runningCount++;
            }
            else if (serviceScan.State is ScanStates.Completed or ScanStates.Cancelled or ScanStates.Failed)
            {
                scanCount++;
            }
        }

        var scanFindingCount = findings.Count;
        // 实时防护日志里的报毒直接并入扫描发现区（带隔离 / 删除 / 允许操作）。
        var knownPaths = findings
            .Select(row => row.Result.FilePath)
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var realtimeRows = HipsFindingProjection.FromEvents(services.HipsEvents)
            .Where(finding => !knownPaths.Contains(finding.FilePath))
            .Select(finding => CreateRow(finding, finding.ScannedAt))
            .ToList();
        findings.InsertRange(0, realtimeRows);

        FindingsList.ItemsSource = findings;
        FindingsList.Visibility = findings.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyFindingsPanel.Visibility = findings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        var totalScans = scanCount + runningCount;
        FindingsSummaryText.Text = DescribeFindingsSummary(totalScans, runningCount, scanCount,
            scanFindingCount, realtimeRows.Count);

        var eventRows = services.HipsEvents.Select(HipsEventRow.From).ToArray();
        EventsList.ItemsSource = eventRows;
        EventsList.Visibility = eventRows.Length > 0 ? Visibility.Visible : Visibility.Collapsed;
        EmptyEventsPanel.Visibility = eventRows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        EventsSummaryText.Text = eventRows.Length == 0
            ? "还没有主动防护事件。"
            : $"共 {eventRows.Length} 条事件。";
    }

    private static string DescribeFindingsSummary(int totalScans, int runningCount, int scanCount,
        int scanFindingCount, int realtimeCount)
    {
        var parts = new List<string>();
        if (totalScans > 0)
        {
            var scanText = scanFindingCount > 0
                ? $"最近 {totalScans} 次扫描共 {scanFindingCount} 个发现项"
                : runningCount > 0
                    ? $"正在进行 {runningCount} 次扫描，尚未发现威胁"
                    : $"最近 {scanCount} 次扫描未发现威胁";
            if (scanFindingCount > 0 && runningCount > 0)
            {
                scanText += "（扫描进行中，实时更新）";
            }

            parts.Add(scanText);
        }

        if (realtimeCount > 0)
        {
            parts.Add($"实时防护日志报毒 {realtimeCount} 项");
        }

        return parts.Count == 0 ? "尚未运行扫描。" : string.Join("；", parts) + "。";
    }

    private static FileScanResult FromServiceFinding(ServiceScanFinding finding)
    {
        var verdict = finding.Verdict switch
        {
            "malicious" => ThreatVerdict.Malicious,
            "pua" => ThreatVerdict.Pua,
            "attention" => ThreatVerdict.Attention,
            "suspicious" => ThreatVerdict.Suspicious,
            _ => ThreatVerdict.Suspicious
        };
        IReadOnlyList<Detection> detections = string.IsNullOrWhiteSpace(finding.RuleId) &&
                                               string.IsNullOrWhiteSpace(finding.DetectionName)
            ? Array.Empty<Detection>()
            : new[]
            {
                new Detection
                {
                    RuleId = finding.RuleId,
                    Name = string.IsNullOrWhiteSpace(finding.DetectionName) ? "服务端扫描" : finding.DetectionName,
                    Description = finding.Description,
                    Score = finding.Score,
                    Severity = verdict == ThreatVerdict.Malicious ? ThreatSeverity.High : ThreatSeverity.Medium,
                    Source = DetectionSource.Heuristic
                }
            };
        return new FileScanResult
        {
            FilePath = finding.FilePath,
            FileName = finding.FileName,
            Size = finding.Size,
            Sha256 = finding.Sha256,
            Kind = FileKind.Unknown,
            Verdict = verdict,
            Score = finding.Score,
            ThreatName = finding.ThreatName,
            Detections = detections,
            Notes = Array.Empty<string>(),
            ScanDuration = TimeSpan.Zero,
            ScannedAt = finding.DetectedAt
        };
    }

    private static ScanResultRow CreateRow(FileScanResult finding, DateTimeOffset completedAt)
    {
        var row = ScanResultRow.From(finding, completedAt);
        if (App.Services.Settings.AllowedHashes.Contains(finding.Sha256, StringComparer.OrdinalIgnoreCase))
        {
            row.MarkHandled("已允许");
        }
        else if (!File.Exists(finding.FilePath))
        {
            row.MarkHandled("文件已不存在");
        }

        return row;
    }

    private void BreadcrumbRoot_Click(object sender, RoutedEventArgs e) =>
        App.MainWindow?.NavigateTo("dashboard");

    private void ShowInfo(InfoBarSeverity severity, string title, string message)
    {
        HistoryInfo.Severity = severity;
        HistoryInfo.Title = title;
        HistoryInfo.Message = message;
        HistoryInfo.IsOpen = true;
    }

    private async void QuarantineFinding_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ScanResultRow row)
        {
            return;
        }

        if (!await ConfirmAsync("隔离文件",
                $"将 {row.Result.FileName} 移入 NDAS 隔离区？可在“威胁和防护设置 > 隔离区”还原。", "隔离"))
        {
            return;
        }

        try
        {
            // 实时防护锁定的文件先让服务解除锁定，才能移入隔离区。
            await App.Services.UnblockFileAsync(row.Result.FilePath);
            await App.Services.Quarantine.QuarantineAsync(row.Result);
            row.MarkHandled("已隔离");
            ShowInfo(InfoBarSeverity.Success, "已隔离", row.Result.FileName + " 已移入隔离区。");
        }
        catch (Exception exception)
        {
            ShowInfo(InfoBarSeverity.Error, "隔离失败", exception.Message);
        }
    }

    private async void DeleteFinding_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ScanResultRow row)
        {
            return;
        }

        if (!await ConfirmAsync("永久删除文件",
                $"永久删除 {row.Result.FileName}？此操作不可撤销，文件不会进入回收站。", "永久删除"))
        {
            return;
        }

        try
        {
            // 实时防护锁定的文件先让服务解除锁定，才能删除。
            await App.Services.UnblockFileAsync(row.Result.FilePath);
            var attributes = File.GetAttributes(row.Result.FilePath);
            if ((attributes & FileAttributes.ReadOnly) != 0)
            {
                File.SetAttributes(row.Result.FilePath, attributes & ~FileAttributes.ReadOnly);
            }

            File.Delete(row.Result.FilePath);
            row.MarkHandled("已删除");
            ShowInfo(InfoBarSeverity.Informational, "已删除", row.Result.FileName + " 已永久删除。");
        }
        catch (Exception exception)
        {
            ShowInfo(InfoBarSeverity.Error, "删除失败", exception.Message);
        }
    }

    private async void AllowFinding_Click(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is not ScanResultRow row)
        {
            return;
        }

        if (!await ConfirmAsync("允许此文件",
                $"将 {row.Result.FileName} 的 SHA-256 加入白名单？之后扫描和实时防护都会跳过此文件。", "允许"))
        {
            return;
        }

        try
        {
            var sha256 = row.Result.Sha256;
            if (string.IsNullOrWhiteSpace(sha256))
            {
                // 被实时防护锁定的文件先解除锁定，才能读取并计算 SHA-256。
                await App.Services.UnblockFileAsync(row.Result.FilePath);
                sha256 = HipsFindingProjection.TryGetSha256(row.Result.FilePath);
            }

            if (string.IsNullOrWhiteSpace(sha256))
            {
                ShowInfo(InfoBarSeverity.Warning, "无法允许", "这个发现项没有可用的 SHA-256。");
                return;
            }

            await App.Services.AllowHashAsync(sha256);
            row.MarkHandled("已允许");
            ShowInfo(InfoBarSeverity.Success, "已加入白名单", row.Result.FileName + " 以后会被扫描和实时防护跳过。");
        }
        catch (Exception exception)
        {
            ShowInfo(InfoBarSeverity.Error, "加入白名单失败", exception.Message);
        }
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
}
