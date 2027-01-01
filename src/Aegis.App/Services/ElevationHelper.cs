using System.Diagnostics;
using System.Security.Principal;
using System.Text.Json;
using Aegis.Core.Infrastructure;
using Aegis.Core.Service;

namespace Aegis.App.Services;

public sealed class AdminOperationRequest
{
    public string Command { get; set; } = "configure";
    public ServiceConfiguration? Settings { get; set; }
    public string? Path { get; set; }
}

public sealed class AdminOperationResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public ServiceStatus? Status { get; set; }
}

public static class ElevationHelper
{
    public static bool IsElevated
    {
        get
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }
    }

    public static bool TryLaunchContainRequest()
    {
        var executable = ResolveExecutable();
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                Arguments = "--contain-request",
                UseShellExecute = true,
                Verb = "runas",
                WorkingDirectory = AppContext.BaseDirectory
            });
            return true;
        }
        catch
        {
            // The user declined the UAC prompt.
            return false;
        }
    }

    /// <summary>
    /// 临时 UAC：以管理员身份拉起一个只执行单条服务命令的 NDAS 助手进程（--admin-op），
    /// 不等同于把整个界面提权重启；结果经临时文件回传。
    /// </summary>
    public static async Task<ServiceStatus> RunElevatedServiceCommandAsync(
        string command, ServiceConfiguration? configuration, CancellationToken cancellationToken = default,
        string? path = null)
    {
        var requestPath = Path.Combine(Path.GetTempPath(), $"ndas-admin-{Guid.NewGuid():N}.request.json");
        var responsePath = requestPath + ".response.json";
        try
        {
            var request = new AdminOperationRequest { Command = command, Settings = configuration, Path = path };
            await File.WriteAllTextAsync(requestPath, JsonSerializer.Serialize(request, JsonDefaults.Web), cancellationToken)
                .ConfigureAwait(false);

            Process? process;
            try
            {
                process = Process.Start(new ProcessStartInfo
                {
                    FileName = ResolveExecutable(),
                    Arguments = $"--admin-op \"{requestPath}\" \"{responsePath}\"",
                    UseShellExecute = true,
                    Verb = "runas",
                    WorkingDirectory = AppContext.BaseDirectory
                });
            }
            catch (System.ComponentModel.Win32Exception exception) when (exception.NativeErrorCode == 1223)
            {
                // ERROR_CANCELLED: the user declined the UAC prompt.
                throw new OperationCanceledException("已取消管理员授权。");
            }

            if (process is null)
            {
                throw new InvalidOperationException("无法启动管理员授权进程。");
            }

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(120));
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
                catch
                {
                    // The helper may have exited between the timeout and the kill.
                }

                throw new InvalidOperationException("等待管理员授权超时。");
            }

            if (!File.Exists(responsePath))
            {
                throw new InvalidOperationException("管理员授权进程没有返回结果。");
            }

            var response = JsonSerializer.Deserialize<AdminOperationResponse>(
                await File.ReadAllTextAsync(responsePath, cancellationToken).ConfigureAwait(false), JsonDefaults.Web);
            if (response is null)
            {
                throw new InvalidOperationException("管理员授权结果无法解析。");
            }

            if (!response.Ok || response.Status is null)
            {
                throw new InvalidOperationException(response.Error ?? "管理员操作失败。");
            }

            return response.Status;
        }
        finally
        {
            TryDelete(requestPath);
            TryDelete(responsePath);
        }
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Temp cleanup is best-effort.
        }
    }

    private static string ResolveExecutable()
    {
        var executable = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(executable) || !File.Exists(executable))
        {
            executable = Path.Combine(AppContext.BaseDirectory, "NDAS.exe");
        }

        if (!File.Exists(executable))
        {
            throw new FileNotFoundException("找不到 NDAS 可执行文件。", executable);
        }

        return executable;
    }

    public static void RestartElevated()
    {
        var executable = ResolveExecutable();

        // --relaunch: the elevated instance asks the current instance to exit and takes over.
        Process.Start(new ProcessStartInfo
        {
            FileName = executable,
            Arguments = "--relaunch",
            UseShellExecute = true,
            Verb = "runas",
            WorkingDirectory = AppContext.BaseDirectory
        });
    }
}
