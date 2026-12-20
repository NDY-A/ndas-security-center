using System.Diagnostics;
using System.Security.Principal;

namespace Aegis.App.Services;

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
