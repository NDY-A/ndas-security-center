using Aegis.Core.Ioa;
using Aegis.Ioa;

namespace Aegis.Service;

public sealed class IoaMonitor : IDisposable
{
    private readonly object _lock = new();
    private readonly IoaEngine _engine = new();
    private readonly string _sysmonDir;
    private readonly string _installLogPath;
    private SysmonEventSource? _source;
    private Timer? _retryTimer;
    private Task? _ensureTask;
    private bool _enabled;
    private bool _disposed;
    private long _hits;
    private DateTimeOffset? _lastHitAt;
    private string? _lastError;
    private SysmonDetectResult _sysmon;

    public event Action<IoaHit>? Hit;

    public IoaMonitor(string dataRoot, string logsRoot)
    {
        _sysmonDir = Path.Combine(dataRoot, "sysmon");
        _installLogPath = Path.Combine(logsRoot, "sysmon-install.log");
        _sysmon = SysmonManager.Detect(_sysmonDir);
    }

    public int RuleCount => _engine.RuleCount;

    public long HitCount => Interlocked.Read(ref _hits);

    public bool Active
    {
        get
        {
            lock (_lock)
            {
                return _source is { IsRunning: true };
            }
        }
    }

    public DateTimeOffset? LastHitAt
    {
        get
        {
            lock (_lock)
            {
                return _lastHitAt;
            }
        }
    }

    public string? LastError
    {
        get
        {
            lock (_lock)
            {
                return _lastError;
            }
        }
    }

    public SysmonDetectResult Sysmon
    {
        get
        {
            lock (_lock)
            {
                return _sysmon;
            }
        }
    }

    public void UpdateRules(IoaRuleSet rules) => _engine.UpdateRules(rules);

    public void Apply(bool enabled)
    {
        lock (_lock)
        {
            _enabled = enabled;
        }

        if (!enabled)
        {
            StopSource();
            return;
        }

        Refresh();
    }

    public Task EnsureSysmonAsync(CancellationToken cancellationToken = default)
        => EnsureInternalAsync(force: true, cancellationToken);

    private void Refresh()
    {
        lock (_lock)
        {
            if (_disposed || !_enabled)
            {
                return;
            }

            var detect = SysmonManager.Detect(_sysmonDir);
            _sysmon = detect;
            if (detect.State == SysmonState.InstalledRunning)
            {
                StartSource();
                return;
            }
        }

        _ = EnsureInternalAsync(force: false, CancellationToken.None);
    }

    private Task EnsureInternalAsync(bool force, CancellationToken cancellationToken)
    {
        lock (_lock)
        {
            if (_ensureTask is { IsCompleted: false } && !force)
            {
                return _ensureTask;
            }

            var task = Task.Run(() => EnsureCoreAsync(cancellationToken), CancellationToken.None);
            _ensureTask = task;
            return task;
        }
    }

    private async Task EnsureCoreAsync(CancellationToken cancellationToken)
    {
        try
        {
            var result = await SysmonManager.EnsureInstalledAsync(_sysmonDir, _installLogPath, cancellationToken)
                .ConfigureAwait(false);
            lock (_lock)
            {
                _sysmon = result.Detect;
                if (!result.Success)
                {
                    _lastError = "Sysmon 安装失败：" + result.Message;
                }
                else if (_lastError is not null && _lastError.StartsWith("Sysmon", StringComparison.Ordinal))
                {
                    _lastError = null;
                }
            }

            if (result.Success)
            {
                lock (_lock)
                {
                    if (!_disposed && _enabled && _sysmon.State == SysmonState.InstalledRunning)
                    {
                        StartSource();
                    }
                }
            }
            else
            {
                ScheduleInstallRetry();
            }
        }
        catch (OperationCanceledException)
        {
            // Service shutdown or explicit cancellation.
        }
        catch (Exception exception)
        {
            lock (_lock)
            {
                _lastError = "Sysmon 安装异常：" + exception.Message;
            }

            ScheduleInstallRetry();
        }
    }

    private void ScheduleInstallRetry()
    {
        lock (_lock)
        {
            if (_disposed || !_enabled)
            {
                return;
            }

            _retryTimer?.Dispose();
            _retryTimer = new Timer(_ => RetryTick(), null, TimeSpan.FromSeconds(120), Timeout.InfiniteTimeSpan);
        }
    }

    private void StartSource()
    {
        lock (_lock)
        {
            if (_disposed || !_enabled || _source is { IsRunning: true })
            {
                return;
            }

            _source?.Dispose();
            var source = new SysmonEventSource(OnBehaviorEvent, OnSourceError);
            if (source.Start())
            {
                _source = source;
                _lastError = null;
                _retryTimer?.Dispose();
                _retryTimer = null;
                return;
            }

            source.Dispose();
            _source = null;
            _retryTimer?.Dispose();
            _retryTimer = new Timer(_ => RetryTick(), null, TimeSpan.FromSeconds(30), Timeout.InfiniteTimeSpan);
        }
    }

    private void RetryTick()
    {
        lock (_lock)
        {
            if (_disposed || !_enabled)
            {
                return;
            }
        }

        Refresh();
    }

    private void StopSource()
    {
        SysmonEventSource? source;
        lock (_lock)
        {
            source = _source;
            _source = null;
            _retryTimer?.Dispose();
            _retryTimer = null;
        }

        source?.Dispose();
    }

    private void OnBehaviorEvent(BehaviorEvent behaviorEvent)
    {
        IReadOnlyList<IoaHit> hits;
        try
        {
            hits = _engine.Evaluate(behaviorEvent);
        }
        catch (Exception exception)
        {
            lock (_lock)
            {
                _lastError = "IOA 规则求值失败：" + exception.Message;
            }

            return;
        }

        foreach (var hit in hits)
        {
            Interlocked.Increment(ref _hits);
            lock (_lock)
            {
                _lastHitAt = hit.Timestamp;
            }

            try
            {
                Hit?.Invoke(hit);
            }
            catch (Exception)
            {
                // A consumer failure must not stop event processing.
            }
        }
    }

    private void OnSourceError(string message)
    {
        lock (_lock)
        {
            _lastError = message;
            if (_disposed || !_enabled || _source is { IsRunning: true })
            {
                return;
            }
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _enabled = false;
        }

        StopSource();
    }
}
