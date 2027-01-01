using System.Diagnostics.Eventing.Reader;

namespace Aegis.Ioa;

public sealed class SysmonEventSource : IDisposable
{
    private readonly Action<BehaviorEvent> _onEvent;
    private readonly Action<string> _onError;
    private readonly string _channel;
    private readonly string _xpath;
    private EventLogWatcher? _watcher;
    private bool _disposed;

    public SysmonEventSource(Action<BehaviorEvent> onEvent, Action<string> onError,
        string channel = SysmonQueries.ChannelName, string? xpath = null)
    {
        _onEvent = onEvent;
        _onError = onError;
        _channel = channel;
        _xpath = xpath ?? SysmonQueries.BuildXPath();
    }

    public bool IsRunning => _watcher is not null;

    public bool Start()
    {
        if (_disposed || _watcher is not null)
        {
            return _watcher is not null;
        }

        try
        {
            var query = new EventLogQuery(_channel, PathType.LogName, _xpath)
            {
                TolerateQueryErrors = false
            };
            var watcher = new EventLogWatcher(query);
            watcher.EventRecordWritten += OnEventRecordWritten;
            watcher.Enabled = true;
            _watcher = watcher;
            return true;
        }
        catch (EventLogNotFoundException exception)
        {
            _onError("找不到 Sysmon 事件日志：" + exception.Message);
        }
        catch (UnauthorizedAccessException exception)
        {
            _onError("没有读取 Sysmon 事件日志的权限：" + exception.Message);
        }
        catch (Exception exception)
        {
            _onError("订阅 Sysmon 事件日志失败：" + exception.Message);
        }

        return false;
    }

    public void Stop()
    {
        var watcher = _watcher;
        _watcher = null;
        if (watcher is null)
        {
            return;
        }

        try
        {
            watcher.EventRecordWritten -= OnEventRecordWritten;
            watcher.Enabled = false;
            watcher.Dispose();
        }
        catch (Exception)
        {
            // Disposal failures are non-fatal; the watcher is already detached.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
    }

    private void OnEventRecordWritten(object? sender, EventRecordWrittenEventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        if (e.EventException is not null)
        {
            _onError("读取 Sysmon 事件失败：" + e.EventException.Message);
            return;
        }

        var record = e.EventRecord;
        if (record is null)
        {
            return;
        }

        try
        {
            var xml = record.ToXml();
            if (SysmonEventParser.TryParse(xml, out var behaviorEvent) && behaviorEvent is not null)
            {
                _onEvent(behaviorEvent);
            }
        }
        catch (Exception exception)
        {
            _onError("解析 Sysmon 事件失败：" + exception.Message);
        }
        finally
        {
            record.Dispose();
        }
    }
}
