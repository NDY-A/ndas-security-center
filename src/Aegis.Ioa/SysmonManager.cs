using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using Aegis.Core.Heuristics;
using Microsoft.Win32;

namespace Aegis.Ioa;

public enum SysmonState
{
    NotInstalled,
    InstalledStopped,
    InstalledRunning
}

public sealed record SysmonDetectResult(SysmonState State, string? Version, string? ExePath, string? Error);

public sealed record SysmonInstallResult(bool Success, string Message, SysmonDetectResult Detect);

public static class SysmonManager
{
    public const string ServiceName = "Sysmon64";
    public const string DriverName = "SysmonDrv";
    public const string DownloadUrl = "https://download.sysinternals.com/files/Sysmon.zip";
    public const string ExeFileName = "sysmon64.exe";
    public const string ConfigFileName = "ioa-config.xml";
    private const long MaxDownloadBytes = 20 * 1024 * 1024;
    private const int InstallTimeoutMs = 90_000;
    private const string ConfigResourceName = "Aegis.Ioa.SysmonConfig.xml";

    public static SysmonDetectResult Detect(string? ndasSysmonDir = null)
    {
        var exePath = FindExePath(ndasSysmonDir, out var version);
        try
        {
            using var controller = new ServiceController(ServiceName);
            var state = controller.Status == ServiceControllerStatus.Running
                ? SysmonState.InstalledRunning
                : SysmonState.InstalledStopped;
            return new SysmonDetectResult(state, version, exePath, null);
        }
        catch (InvalidOperationException)
        {
            return new SysmonDetectResult(SysmonState.NotInstalled, version, exePath, null);
        }
        catch (Exception exception)
        {
            return new SysmonDetectResult(SysmonState.NotInstalled, version, exePath, exception.Message);
        }
    }

    public static async Task<SysmonInstallResult> EnsureInstalledAsync(string sysmonDir, string logPath,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(sysmonDir);
        var detect = Detect(sysmonDir);
        if (detect.State == SysmonState.InstalledRunning)
        {
            return new SysmonInstallResult(true, "Sysmon 已在运行。", detect);
        }

        if (detect.State == SysmonState.InstalledStopped)
        {
            if (TryStartService(out var startError))
            {
                detect = Detect(sysmonDir);
                if (detect.State == SysmonState.InstalledRunning)
                {
                    return new SysmonInstallResult(true, "已启动已安装的 Sysmon 服务。", detect);
                }
            }

            return new SysmonInstallResult(false, "Sysmon 服务存在但无法启动：" + (startError ?? "未知错误"), detect);
        }

        var exePath = Path.Combine(sysmonDir, ExeFileName);
        try
        {
            if (!File.Exists(exePath))
            {
                Log(logPath, "下载 " + DownloadUrl);
                await DownloadSysmonAsync(sysmonDir, cancellationToken).ConfigureAwait(false);
            }

            VerifySignature(exePath);

            var configPath = Path.Combine(sysmonDir, ConfigFileName);
            await WriteConfigAsync(configPath, cancellationToken).ConfigureAwait(false);

            Log(logPath, "运行 sysmon64.exe -accepteula -i " + configPath);
            var (exitCode, output) = await RunAsync(exePath,
                $"-accepteula -i \"{configPath}\"", InstallTimeoutMs, cancellationToken).ConfigureAwait(false);
            if (exitCode != 0)
            {
                throw new InvalidOperationException(
                    $"sysmon64 安装退出码 {exitCode}：{Truncate(output.Replace("\r", " ").Replace("\n", " "), 300)}");
            }

            detect = Detect(sysmonDir);
            if (detect.State == SysmonState.InstalledStopped)
            {
                TryStartService(out _);
                detect = Detect(sysmonDir);
            }

            if (detect.State == SysmonState.InstalledRunning)
            {
                Log(logPath, "Sysmon 安装成功，版本 " + (detect.Version ?? "未知"));
                return new SysmonInstallResult(true, "Sysmon 已安装并启动。", detect);
            }

            throw new InvalidOperationException("sysmon64 安装命令已执行，但 Sysmon64 服务未在运行。");
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            Log(logPath, "安装失败：" + exception.Message);
            return new SysmonInstallResult(false, exception.Message, Detect(sysmonDir));
        }
    }

    private static async Task DownloadSysmonAsync(string sysmonDir, CancellationToken cancellationToken)
    {
        using var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(15),
            PooledConnectionLifetime = TimeSpan.FromMinutes(5)
        };
        using var httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(120)
        };
        if (httpClient.DefaultRequestHeaders.UserAgent.Count == 0)
        {
            httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("NDAS/0.1 (+local-endpoint-security)");
        }

        var zipPath = Path.Combine(sysmonDir, "sysmon.zip");
        try
        {
            using (var response = await httpClient.GetAsync(DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                       .ConfigureAwait(false))
            {
                response.EnsureSuccessStatusCode();
                if (response.Content.Headers.ContentLength is > MaxDownloadBytes)
                {
                    throw new InvalidDataException("Sysmon.zip 大小异常。");
                }

                await using var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                await using var target = File.Create(zipPath);
                var buffer = new byte[81920];
                long total = 0;
                int read;
                while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > MaxDownloadBytes)
                    {
                        throw new InvalidDataException("Sysmon.zip 超过大小上限。");
                    }

                    await target.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                }
            }

            using var zip = ZipFile.OpenRead(zipPath);
            var entry = zip.Entries.FirstOrDefault(candidate =>
                string.Equals(candidate.Name, ExeFileName, StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                throw new InvalidDataException("Sysmon.zip 中没有 sysmon64.exe。");
            }

            entry.ExtractToFile(Path.Combine(sysmonDir, ExeFileName), overwrite: true);
        }
        finally
        {
            try
            {
                File.Delete(zipPath);
            }
            catch (Exception)
            {
                // The temporary archive is harmless if it cannot be deleted now.
            }
        }
    }

    private static void VerifySignature(string exePath)
    {
        var state = AuthenticodeVerifier.Verify(exePath);
        if (state != AuthenticodeState.Valid)
        {
            throw new InvalidOperationException("Sysmon 数字签名校验失败（状态：" + state + "）。");
        }

        string subject;
        try
        {
            var certificate = X509Certificate.CreateFromSignedFile(exePath);
            subject = certificate.Subject;
        }
        catch (Exception exception)
        {
            throw new InvalidOperationException("读取 Sysmon 签名者失败：" + exception.Message, exception);
        }

        if (!subject.Contains("Microsoft Corporation", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Sysmon 签名者不是 Microsoft：" + subject);
        }
    }

    private static async Task WriteConfigAsync(string configPath, CancellationToken cancellationToken)
    {
        await using var resource = typeof(SysmonManager).Assembly.GetManifestResourceStream(ConfigResourceName)
            ?? throw new InvalidOperationException("缺少内置 Sysmon 配置资源。");
        await using var file = File.Create(configPath);
        await resource.CopyToAsync(file, cancellationToken).ConfigureAwait(false);
    }

    private static bool TryStartService(out string? error)
    {
        error = null;
        try
        {
            using var controller = new ServiceController(ServiceName);
            if (controller.Status == ServiceControllerStatus.Running)
            {
                return true;
            }

            controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
            return true;
        }
        catch (Exception exception)
        {
            error = exception.Message;
            return false;
        }
    }

    private static async Task<(int ExitCode, string Output)> RunAsync(string fileName, string arguments,
        int timeoutMs, CancellationToken cancellationToken)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = Path.GetDirectoryName(fileName) ?? string.Empty
        };
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("无法启动 " + fileName);
        var outputTask = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var errorTask = process.StandardError.ReadToEndAsync(cancellationToken);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(timeoutMs);
        try
        {
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception)
            {
                // Best effort kill.
            }

            throw new System.TimeoutException("sysmon64.exe 执行超时。");
        }

        var output = await outputTask.ConfigureAwait(false) + "\n" + await errorTask.ConfigureAwait(false);
        return (process.ExitCode, output);
    }

    private static string? FindExePath(string? ndasSysmonDir, out string? version)
    {
        version = null;
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(ndasSysmonDir))
        {
            candidates.Add(Path.Combine(ndasSysmonDir, ExeFileName));
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceName);
            if (key?.GetValue("ImagePath") is string imagePath && !string.IsNullOrWhiteSpace(imagePath))
            {
                var path = imagePath.Trim().Trim('"');
                var exeIndex = path.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (exeIndex > 0)
                {
                    path = path[..(exeIndex + 4)];
                }

                candidates.Add(path);
            }
        }
        catch (Exception)
        {
            // Registry lookup is best effort.
        }

        var windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windowsDir))
        {
            candidates.Add(Path.Combine(windowsDir, ExeFileName));
        }

        foreach (var candidate in candidates)
        {
            try
            {
                if (!File.Exists(candidate))
                {
                    continue;
                }

                var info = FileVersionInfo.GetVersionInfo(candidate);
                version = info.FileVersion ?? info.ProductVersion;
                return candidate;
            }
            catch (Exception)
            {
                // Try the next candidate.
            }
        }

        return null;
    }

    private static void Log(string logPath, string message)
    {
        try
        {
            var folder = Path.GetDirectoryName(logPath);
            if (!string.IsNullOrEmpty(folder))
            {
                Directory.CreateDirectory(folder);
            }

            File.AppendAllText(logPath, $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss}] {message}{Environment.NewLine}");
        }
        catch (Exception)
        {
            // Logging is best effort.
        }
    }

    private static string Truncate(string value, int max)
    {
        return value.Length <= max ? value : value[..max];
    }
}
