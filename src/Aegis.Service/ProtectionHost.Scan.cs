using Aegis.Core.Models;
using Aegis.Core.Scanning;
using Aegis.Core.Service;

namespace Aegis.Service;

public sealed partial class ProtectionHost
{
    private const int MaxScanFindings = 200;
    private readonly object _scanFindingLock = new();
    private readonly List<ServiceScanFinding> _scanFindings = new();
    private readonly IKernelBridge _kernelBridge = new NullKernelBridge();
    private ScanCoordinator? _uiScanCoordinator;

    /// <summary>服务端快速扫描：由 UI 通过 IPC（quick-scan）触发，不再在 UI 进程里跑。</summary>
    public bool StartQuickScan(out string error)
    {
        error = string.Empty;
        if (_disposed)
        {
            error = "服务正在停止。";
            return false;
        }

        var scanner = Volatile.Read(ref _scanner);
        if (scanner is null)
        {
            error = "扫描引擎尚未初始化。";
            return false;
        }

        var coordinator = GetUiScanCoordinator();
        if (coordinator.GetRunning().Count > 0)
        {
            error = "已有扫描在进行中。";
            return false;
        }

        try
        {
            coordinator.Start(scanner, ScanRequest.Quick(BuildServiceQuickScanOptions()));
            return true;
        }
        catch (Exception exception)
        {
            error = exception.Message;
            return false;
        }
    }

    public void CancelScan()
    {
        var coordinator = _uiScanCoordinator;
        if (coordinator is null)
        {
            return;
        }

        foreach (var job in coordinator.GetRunning())
        {
            job.Cancel();
        }
    }

    private ScanCoordinator GetUiScanCoordinator()
    {
        lock (_scanFindingLock)
        {
            if (_uiScanCoordinator is null)
            {
                _uiScanCoordinator = new ScanCoordinator();
                _uiScanCoordinator.JobCompleted += OnQuickScanJobCompleted;
            }

            return _uiScanCoordinator;
        }
    }

    private ScanOptions BuildServiceQuickScanOptions() => new()
    {
        MaxFileSizeBytes = _scanOptions.MaxFileSizeBytes,
        MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 2, 4),
        RunHeuristics = true,
        QueryCloud = false,
        CloudPolicy = CloudQueryPolicy.Never,
        UseDefaultExclusions = true,
        UserExclusions = _exclusions,
        AllowedHashes = _settings.AllowedHashes.ToArray(),
        IncludeHiddenFiles = true
    };

    private void OnQuickScanJobCompleted(object? sender, ScanJob job)
    {
        if (job.Summary is not { } summary || summary.Detections.Count == 0)
        {
            return;
        }

        var mapped = summary.Detections
            .Select(result => ToServiceScanFinding(result, "quick"))
            .ToList();
        lock (_scanFindingLock)
        {
            _scanFindings.AddRange(mapped);
            if (_scanFindings.Count > MaxScanFindings)
            {
                _scanFindings.RemoveRange(0, _scanFindings.Count - MaxScanFindings);
            }
        }
    }

    private static ServiceScanFinding ToServiceScanFinding(FileScanResult result, string source)
    {
        var first = result.Detections.FirstOrDefault();
        return new ServiceScanFinding
        {
            FilePath = result.FilePath,
            FileName = result.FileName,
            Size = result.Size,
            Sha256 = result.Sha256,
            Verdict = result.Verdict.ToString().ToLowerInvariant(),
            Score = result.Score,
            ThreatName = result.ThreatName,
            RuleId = first?.RuleId ?? string.Empty,
            DetectionName = first?.Name ?? string.Empty,
            Description = first?.Description ?? string.Empty,
            Source = source,
            DetectedAt = result.ScannedAt
        };
    }

    private ServiceScanState BuildScanState()
    {
        var coordinator = _uiScanCoordinator;
        if (coordinator is null)
        {
            return new ServiceScanState { State = ScanStates.Idle };
        }

        var running = coordinator.GetRunning().FirstOrDefault();
        if (running is not null)
        {
            return new ServiceScanState
            {
                Active = true,
                State = ScanStates.Running,
                Kind = "quick",
                StartedAt = running.StartedAt ?? running.SubmittedAt,
                FilesScanned = running.Progress?.FilesScanned ?? 0,
                Detections = running.Progress?.Detections ?? 0,
                CurrentPath = running.Progress?.CurrentPath,
                SignatureVersion = Volatile.Read(ref _snapshot)?.Version
            };
        }

        var last = coordinator.GetRecent(1).FirstOrDefault();
        if (last is null)
        {
            return new ServiceScanState { State = ScanStates.Idle };
        }

        var state = last.State switch
        {
            ScanJobState.Completed => ScanStates.Completed,
            ScanJobState.Cancelled => ScanStates.Cancelled,
            ScanJobState.Failed => ScanStates.Failed,
            _ => ScanStates.Idle
        };
        var summary = last.Summary;
        return new ServiceScanState
        {
            Active = false,
            State = state,
            Kind = "quick",
            StartedAt = last.StartedAt,
            CompletedAt = last.CompletedAt,
            FilesScanned = summary?.FilesScanned ?? last.Progress?.FilesScanned ?? 0,
            Detections = summary?.Detections.Count ?? 0,
            MaliciousCount = summary?.MaliciousCount ?? 0,
            PuaCount = summary?.PuaCount ?? 0,
            AttentionCount = summary?.AttentionCount ?? 0,
            SuspiciousCount = summary?.SuspiciousCount ?? 0,
            SignatureVersion = summary?.SignatureVersion,
            DurationSeconds = summary?.Duration.TotalSeconds
                              ?? (last.CompletedAt is { } done && last.StartedAt is { } begin
                                  ? (done - begin).TotalSeconds
                                  : 0),
            Error = last.Error
        };
    }

    private List<ServiceScanFinding> SnapshotScanFindings()
    {
        var coordinator = _uiScanCoordinator;
        var running = coordinator?.GetRunning().FirstOrDefault();
        if (running is null)
        {
            lock (_scanFindingLock)
            {
                return _scanFindings.ToList();
            }
        }

        // 快速扫描进行中：把已命中的实时发现一并给出，界面可以边扫边刷新结果列表。
        var live = running.LiveDetections
            .Select(result => ToServiceScanFinding(result, "quick"))
            .ToList();
        lock (_scanFindingLock)
        {
            live.AddRange(_scanFindings);
        }

        return live;
    }
}
