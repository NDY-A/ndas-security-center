using System.Runtime.InteropServices;

namespace Aegis.Service;

/// <summary>
/// USN Journal based backfill for realtime file monitoring. FileSystemWatcher can drop
/// events (buffer overflow, directory churn during bulk extraction), so every minute we
/// ask each NTFS volume whether its USN journal advanced and, when the change volume is
/// large enough to plausibly hide dropped events, sweep the watched roots for files
/// created or rewritten since the previous sweep. Files already scanned via watcher
/// events are de-duplicated by ProtectionHost.Enqueue (2-minute per-path window).
/// </summary>
public sealed class UsnBackfillMonitor : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint FileShareReadWrite = 0x3;
    private const uint OpenExisting = 3;
    private const uint FsctlQueryUsnJournal = 0x000900F4;
    private const int UsnJournalDataSize = 56;
    private const long NextUsnOffset = 16;
    private const long MinJournalAdvanceBytes = 4096;
    private const int SweepTimeBudgetSeconds = 15;
    private const int MaxFilesPerSweep = 1000;
    private static readonly TimeSpan SweepCooldown = TimeSpan.FromSeconds(90);
    private static readonly TimeSpan SweepWindowMargin = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan MaxFileAge = TimeSpan.FromMinutes(30);
    private static readonly string[] SkippedDirectoryNames =
    {
        "WindowsApps", "node_modules", ".git", "Package Cache", "$Recycle.Bin",
        "System Volume Information", "Microsoft", "Windows Defender"
    };

    private readonly Action<string> _onPath;
    private readonly Func<IReadOnlyList<string>> _rootsProvider;
    private readonly Dictionary<string, VolumeState> _volumes = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _lock = new();
    private readonly Timer _timer;
    private DateTime _lastSweepUtc;
    private int _tickCounter;
    private int _sweeping;
    private bool _disposed;

    private sealed class VolumeState
    {
        public IntPtr Handle = IntPtr.Zero;
        public long LastNextUsn = -1;
        public DateTime LastSweepUtc = DateTime.MinValue;
    }

    public UsnBackfillMonitor(Action<string> onPath, Func<IReadOnlyList<string>> rootsProvider)
    {
        _onPath = onPath;
        _rootsProvider = rootsProvider;
        _lastSweepUtc = DateTime.UtcNow;
        _timer = new Timer(_ => Tick(), null, TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(60));
    }

    public int JournalUnavailableVolumes
    {
        get
        {
            lock (_lock)
            {
                return _volumes.Values.Count(v => v.LastNextUsn < 0);
            }
        }
    }

    private void Tick()
    {
        if (_disposed)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _sweeping, 1, 0) != 0)
        {
            return;
        }

        try
        {
            _tickCounter++;
            var roots = _rootsProvider();
            if (roots.Count == 0)
            {
                return;
            }

            var byVolume = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            foreach (var root in roots)
            {
                var volume = Path.GetPathRoot(root);
                if (string.IsNullOrEmpty(volume))
                {
                    continue;
                }

                if (!byVolume.TryGetValue(volume, out var list))
                {
                    list = new List<string>();
                    byVolume[volume] = list;
                }

                list.Add(root);
            }

            var sweepStart = DateTime.UtcNow;
            foreach (var (volume, volumeRoots) in byVolume)
            {
                var probe = ProbeVolume(volume);
                // probe true = journal advanced enough to hide dropped events;
                // false = quiet; null = journal unavailable (non-NTFS / no access),
                // fall back to an unconditional sweep every third tick.
                var shouldSweep = probe == true || (probe is null && _tickCounter % 3 == 0);
                if (!shouldSweep)
                {
                    continue;
                }

                VolumeState? state;
                lock (_lock)
                {
                    _volumes.TryGetValue(volume, out state);
                }

                if (state is not null && sweepStart - state.LastSweepUtc < SweepCooldown)
                {
                    continue;
                }

                if (state is not null)
                {
                    state.LastSweepUtc = sweepStart;
                }

                SweepRoots(volumeRoots);
            }

            _lastSweepUtc = sweepStart;
        }
        catch
        {
            // Backfill must never take the service down.
        }
        finally
        {
            Interlocked.Exchange(ref _sweeping, 0);
        }
    }

    private bool? ProbeVolume(string volume)
    {
        VolumeState state;
        lock (_lock)
        {
            if (!_volumes.TryGetValue(volume, out state!))
            {
                state = new VolumeState();
                _volumes[volume] = state;
            }
        }

        try
        {
            if (state.Handle == IntPtr.Zero)
            {
                var device = volume.TrimEnd('\\');
                state.Handle = CreateFileW(
                    "\\\\.\\" + device,
                    GenericRead,
                    FileShareReadWrite,
                    IntPtr.Zero,
                    OpenExisting,
                    0,
                    IntPtr.Zero);
            }

            if (state.Handle == IntPtr.Zero || state.Handle == new IntPtr(-1))
            {
                return null;
            }

            var buffer = new byte[UsnJournalDataSize];
            if (!DeviceIoControl(state.Handle, FsctlQueryUsnJournal, null, 0, buffer, buffer.Length, out _, IntPtr.Zero))
            {
                return null;
            }

            var nextUsn = BitConverter.ToInt64(buffer, (int)NextUsnOffset);
            var previous = state.LastNextUsn;
            state.LastNextUsn = nextUsn;
            if (previous < 0)
            {
                // First successful probe: baseline only.
                return false;
            }

            var advance = Math.Abs(nextUsn - previous);
            return advance >= MinJournalAdvanceBytes;
        }
        catch
        {
            return null;
        }
    }

    private void SweepRoots(List<string> roots)
    {
        var since = _lastSweepUtc - SweepWindowMargin;
        var newest = DateTime.UtcNow - MaxFileAge;
        var deadline = DateTime.UtcNow.AddSeconds(SweepTimeBudgetSeconds);
        var queued = 0;
        foreach (var root in roots)
        {
            if (_disposed || queued >= MaxFilesPerSweep || DateTime.UtcNow > deadline)
            {
                break;
            }

            SweepDirectory(root, since, newest, deadline, ref queued);
        }
    }

    private void SweepDirectory(string dir, DateTime since, DateTime newest, DateTime deadline, ref int queued)
    {
        if (_disposed || queued >= MaxFilesPerSweep || DateTime.UtcNow > deadline)
        {
            return;
        }

        DirectoryInfo info;
        try
        {
            info = new DirectoryInfo(dir);
            if (!info.Exists)
            {
                return;
            }
        }
        catch
        {
            return;
        }

        // A directory's mtime only advances when a child entry is created, renamed or
        // deleted; if it is unchanged its direct children cannot contain new landings.
        // (Content rewrites of existing files do not bump the directory mtime, those are
        // still caught by the watcher itself.)
        if (info.LastWriteTimeUtc >= since)
        {
            try
            {
                foreach (var file in info.EnumerateFiles())
                {
                    if (_disposed || queued >= MaxFilesPerSweep || DateTime.UtcNow > deadline)
                    {
                        return;
                    }

                    try
                    {
                        if (file.LastWriteTimeUtc >= since && file.LastWriteTimeUtc >= newest)
                        {
                            queued++;
                            _onPath(file.FullName);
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
                // Inaccessible directory.
            }
        }

        try
        {
            foreach (var sub in info.EnumerateDirectories())
            {
                if (_disposed || queued >= MaxFilesPerSweep || DateTime.UtcNow > deadline)
                {
                    return;
                }

                try
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

                    if (Array.IndexOf(SkippedDirectoryNames, sub.Name) >= 0)
                    {
                        continue;
                    }
                }
                catch
                {
                    continue;
                }

                SweepDirectory(sub.FullName, since, newest, deadline, ref queued);
            }
        }
        catch
        {
            // Inaccessible directory listing.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _timer.Dispose();
        lock (_lock)
        {
            foreach (var state in _volumes.Values)
            {
                if (state.Handle != IntPtr.Zero && state.Handle != new IntPtr(-1))
                {
                    try
                    {
                        CloseHandle(state.Handle);
                    }
                    catch
                    {
                        // Best-effort teardown.
                    }
                }

                state.Handle = IntPtr.Zero;
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(
        IntPtr hDevice,
        uint dwIoControlCode,
        byte[]? lpInBuffer,
        int nInBufferSize,
        byte[] lpOutBuffer,
        int nOutBufferSize,
        out int lpBytesReturned,
        IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
