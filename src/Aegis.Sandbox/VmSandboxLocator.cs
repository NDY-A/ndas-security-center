namespace Aegis.Sandbox;

public sealed record VmSandboxComponentInfo(
    bool Available,
    string? WindowsSandboxPath,
    string? AgentPath,
    string EngineVersion,
    string? Error);

/// <summary>
/// Locates the Windows Sandbox backend: the OS feature executable plus the
/// guest-side behavior agent that ships inside the sandbox component directory
/// (vm\ndas_vm_agent.ps1). When unavailable the coordinator falls back to the
/// user-mode Speakeasy emulator.
/// </summary>
public static class VmSandboxLocator
{
    public const string AgentFileName = "ndas_vm_agent.ps1";
    public const string EngineVersion = "windows-sandbox";

    public static VmSandboxComponentInfo Locate(string? overrideDirectory = null)
    {
        var sandboxExe = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsSandbox.exe");
        var agent = FindAgent(overrideDirectory);

        if (!File.Exists(sandboxExe))
        {
            return new VmSandboxComponentInfo(false, null, agent, string.Empty,
                "Windows 沙盒未启用（WindowsSandbox.exe 不存在）。请以管理员开启“Windows 沙盒”可选功能后重启。");
        }

        if (agent is null)
        {
            return new VmSandboxComponentInfo(false, sandboxExe, null, string.Empty,
                "缺少 VM 沙盒行为收集 Agent（Sandbox\\vm\\" + AgentFileName + "）。");
        }

        return new VmSandboxComponentInfo(true, sandboxExe, agent, EngineVersion, null);
    }

    private static string? FindAgent(string? overrideDirectory)
    {
        foreach (var directory in EnumerateAgentDirectories(overrideDirectory))
        {
            if (string.IsNullOrWhiteSpace(directory))
            {
                continue;
            }

            var candidate = Path.Combine(directory, AgentFileName);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }

        return null;
    }

    private static IEnumerable<string?> EnumerateAgentDirectories(string? overrideDirectory)
    {
        if (!string.IsNullOrWhiteSpace(overrideDirectory))
        {
            yield return overrideDirectory;
            yield return Path.Combine(overrideDirectory, "vm");
        }

        var fromEnvironment = Environment.GetEnvironmentVariable("NDAS_SANDBOX_DIR");
        if (!string.IsNullOrWhiteSpace(fromEnvironment))
        {
            yield return Path.Combine(fromEnvironment, "vm");
            yield return fromEnvironment;
        }

        var baseDirectory = AppContext.BaseDirectory
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        yield return Path.Combine(baseDirectory, "Sandbox", "vm");

        var parent = Path.GetFullPath(Path.Combine(baseDirectory, "..", "Sandbox"));
        yield return Path.Combine(parent, "vm");

        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (!string.IsNullOrWhiteSpace(programFiles))
        {
            yield return Path.Combine(programFiles, "NDAS", "Sandbox", "vm");
        }
    }
}
