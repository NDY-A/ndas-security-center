using Aegis.Core.Infrastructure;

namespace Aegis.Service;

public sealed class RealtimeFileMonitor : IDisposable
{
    private const int MaxErrors = 20;
    private readonly Action<string> _onPath;
    private readonly Dictionary<string, FileSystemWatcher> _watchers = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<string> _errors = new();
    private readonly object _lock = new();
    private readonly Timer _refreshTimer;
    private bool _disposed;

    public RealtimeFileMonitor(Action<string> onPath)
    {
        _onPath = onPath;
        _refreshTimer = new Timer(_ => Refresh(), null, TimeSpan.Zero, TimeSpan.FromSeconds(30));
        Refresh();
    }

    public IReadOnlyList<string> WatchedPaths
    {
        get
        {
            lock (_lock)
            {
                return _watchers.Keys.ToArray();
            }
        }
    }

    public IReadOnlyList<string> Errors
    {
        get
        {
            lock (_lock)
            {
                return _errors.ToArray();
            }
        }
    }

    public void RefreshNow() => Refresh();

    private void AddError(string message)
    {
        lock (_lock)
        {
            if (_errors.Count >= MaxErrors)
            {
                _errors.RemoveAt(0);
            }

            _errors.Add(message);
        }
    }

    private void Refresh()
    {
        if (_disposed)
        {
            return;
        }

        var targets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var usersRoot = Path.Combine(Path.GetPathRoot(Environment.GetFolderPath(Environment.SpecialFolder.Windows)) ?? "C:\\", "Users");
        if (Directory.Exists(usersRoot))
        {
            // 监控整个 C:\Users（所有用户、所有子目录；公用用户 Public 也在其中）。
            targets.Add(usersRoot);
        }

        // 公共数据目录：落盘文件同样做实时扫描（NDAS 自身数据与 WscGuard 已在
        // 服务端 ShouldScan 的排除列表中，不会自激）。
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (!string.IsNullOrWhiteSpace(programData))
        {
            AddIfExists(targets, programData);
        }

        // 桌面/下载可能被重定向到其它盘（例如 E:\桌面、E:\下载），必须继续监控；
        // 早期把监控范围换成 C:\Users 时漏掉了重定向目录，导致落在 E: 的文件不检测。
        foreach (var profile in UserProfileResolver.Resolve())
        {
            if (!string.IsNullOrWhiteSpace(profile.Desktop))
            {
                AddIfExists(targets, profile.Desktop);
            }

            if (!string.IsNullOrWhiteSpace(profile.Downloads))
            {
                AddIfExists(targets, profile.Downloads);
            }

            if (!string.IsNullOrWhiteSpace(profile.ProfilePath))
            {
                AddIfExists(targets, Path.Combine(profile.ProfilePath, "Desktop"));
                AddIfExists(targets, Path.Combine(profile.ProfilePath, "Downloads"));
            }
        }

        lock (_lock)
        {
            foreach (var path in _watchers.Keys.Except(targets, StringComparer.OrdinalIgnoreCase).ToArray())
            {
                try
                {
                    _watchers[path].EnableRaisingEvents = false;
                    _watchers[path].Dispose();
                }
                catch
                {
                    // Best-effort teardown.
                }

                _watchers.Remove(path);
            }

            foreach (var path in targets.Except(_watchers.Keys, StringComparer.OrdinalIgnoreCase))
            {
                Add(path);
            }
        }
    }

    private static void AddIfExists(HashSet<string> targets, string path)
    {
        if (Directory.Exists(path))
        {
            targets.Add(path);
        }
    }

    private void Add(string path)
    {
        try
        {
            var watcher = new FileSystemWatcher(path)
            {
                IncludeSubdirectories = true,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                InternalBufferSize = 64 * 1024,
                EnableRaisingEvents = true
            };
            watcher.Created += (_, args) => OnPath(args.FullPath);
            watcher.Renamed += (_, args) => OnPath(args.FullPath);
            watcher.Changed += (_, args) => OnPath(args.FullPath);
            watcher.Error += (_, args) =>
            {
                AddError("监控 " + path + " 出错：" + args.GetException().Message);
                var root = path;
                _ = Task.Run(() => Compensate(root));
            };
            _watchers[path] = watcher;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            AddError("无法监控 " + path + "：" + exception.Message);
        }
    }

    // Watcher buffer overflow (or other watcher errors) can silently drop events;
    // re-enumerate recently modified files under the affected root so nothing that
    // landed during the gap stays unscanned.
    private void Compensate(string root)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            var since = DateTime.UtcNow.AddMinutes(-10);
            var deadline = DateTime.UtcNow.AddSeconds(30);
            var queued = 0;
            var options = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = true,
                AttributesToSkip = FileAttributes.ReparsePoint,
            };
            foreach (var file in Directory.EnumerateFiles(root, "*", options))
            {
                if (_disposed || queued >= 2000 || DateTime.UtcNow > deadline)
                {
                    break;
                }

                try
                {
                    if (File.GetLastWriteTimeUtc(file) >= since)
                    {
                        queued++;
                        OnPath(file);
                    }
                }
                catch
                {
                    // File may vanish mid-enumeration.
                }
            }
        }
        catch
        {
            // Compensation is best-effort.
        }
    }

    private void OnPath(string path)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            if (Directory.Exists(path))
            {
                return;
            }

            _onPath(path);
        }
        catch
        {
            // Watch callbacks must not throw.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _refreshTimer.Dispose();
        lock (_lock)
        {
            foreach (var watcher in _watchers.Values)
            {
                try
                {
                    watcher.EnableRaisingEvents = false;
                    watcher.Dispose();
                }
                catch
                {
                    // Best-effort teardown.
                }
            }

            _watchers.Clear();
        }
    }
}
