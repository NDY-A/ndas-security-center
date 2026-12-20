using System.Diagnostics;
using System.Security;
using System.Text;
using System.Text.Json;
using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Sandbox;

/// <summary>
/// Windows Sandbox detonation backend. The sample never executes on the host:
/// a disposable Hyper-V backed Windows environment runs the guest agent
/// (vm\ndas_vm_agent.ps1) with networking optionally enabled, the agent writes
/// a behavior report back through the mapped folder, and this engine scores it
/// with the same signal pipeline as the Speakeasy emulator.
/// </summary>
public sealed class VmSandboxEngine : ISandboxEngine
{
    private const int MaxReportBytes = 20 * 1024 * 1024;
    private static readonly TimeSpan StartupGrace = TimeSpan.FromSeconds(90);
    // The guest agent needs extra wall time for its baseline/enumeration passes
    // on top of the requested sample runtime.
    private static readonly TimeSpan FinishGrace = TimeSpan.FromSeconds(150);
    private static readonly string[] SandboxImageNames =
    {
        "WindowsSandbox", "WindowsSandboxClient", "WindowsSandboxServer",
        "WindowsSandboxRemoteSession", "vmmemWindowsSandbox"
    };

    private static readonly JsonSerializerOptions ManifestJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly string _workRoot;
    private readonly string _reportsRoot;
    private readonly VmSandboxComponentInfo _component;

    public VmSandboxEngine(string dataRoot, VmSandboxComponentInfo component)
    {
        _component = component;
        _workRoot = Path.Combine(dataRoot, "work");
        _reportsRoot = Path.Combine(dataRoot, "reports");
    }

    public string EngineVersion => _component.EngineVersion;

    public async Task<SandboxResult> AnalyzeAsync(
        SandboxCandidate candidate,
        SandboxOptions options,
        SignatureSnapshot signatures,
        CancellationToken cancellationToken)
    {
        var jobId = Guid.NewGuid().ToString("N");
        var workDirectory = Path.Combine(_workRoot, jobId);
        var started = Stopwatch.StartNew();
        var reportPath = Path.Combine(workDirectory, "report.json");
        try
        {
            if (!_component.Available || _component.WindowsSandboxPath is null || _component.AgentPath is null)
            {
                return ErrorResult(candidate, _component.Error ?? "VM 沙箱组件不可用。", started.Elapsed);
            }

            Directory.CreateDirectory(workDirectory);
            var source = candidate.AnalysisPath ?? candidate.SourcePath;
            var staged = Path.Combine(workDirectory, "sample.bin");
            var actualHash = await SandboxEngine.CopyAndHashAsync(source, staged, cancellationToken)
                .ConfigureAwait(false);
            if (!string.Equals(actualHash, candidate.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return ErrorResult(candidate, "文件在扫描后发生变化，已跳过沙箱分析。", started.Elapsed);
            }

            var agentTarget = Path.Combine(workDirectory, VmSandboxLocator.AgentFileName);
            File.Copy(_component.AgentPath, agentTarget, overwrite: true);

            var runSeconds = Math.Clamp(options.MaxRuntimeSeconds + 30, 90, 300);
            var originalName = candidate.IsArchiveChild
                ? Path.GetFileName(candidate.ArchiveEntryName ?? "sample.exe")
                : Path.GetFileName(candidate.SourcePath);
            if (string.IsNullOrWhiteSpace(originalName))
            {
                originalName = "sample.exe";
            }

            var manifest = JsonSerializer.Serialize(new VmJobManifest(
                originalName, runSeconds, options.VmSandboxNetworking, candidate.Sha256), ManifestJsonOptions);
            File.WriteAllText(Path.Combine(workDirectory, "job.json"), manifest, new UTF8Encoding(false));

            var wsbPath = Path.Combine(workDirectory, "job.wsb");
            File.WriteAllText(wsbPath, BuildConfiguration(workDirectory, options.VmSandboxNetworking),
                new UTF8Encoding(false));

            var preexisting = SnapshotSandboxProcessIds();
            var preexistingComputeSystems = SnapshotSandboxComputeSystems();
            using var process = StartSandbox(wsbPath);
            if (process is null)
            {
                return ErrorResult(candidate, "无法启动 Windows 沙盒进程。", started.Elapsed);
            }

            // WindowsSandbox.exe is only a launcher: it exits as soon as the
            // sandbox client takes over, so its exit is NOT a failure signal.
            // Follow the sandbox client/VM processes instead and wait for the
            // guest agent's report until the deadline.
            var launchedAt = DateTime.UtcNow;
            var lastSandboxSeen = launchedAt;
            var deadline = launchedAt + StartupGrace + TimeSpan.FromSeconds(runSeconds) + FinishGrace;
            byte[]? report = null;
            while (DateTime.UtcNow < deadline)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (File.Exists(reportPath))
                {
                    report = TryReadReport(reportPath);
                    if (report is not null)
                    {
                        break;
                    }
                }

                var hasNewSandboxProcesses = HasNewSandboxProcesses(preexisting);
                if (hasNewSandboxProcesses)
                {
                    lastSandboxSeen = DateTime.UtcNow;
                }
                else if (process.HasExited &&
                         DateTime.UtcNow - lastSandboxSeen > TimeSpan.FromSeconds(45))
                {
                    // Launcher gone and no sandbox client/VM appeared for 45s:
                    // the detonation failed to boot.
                    break;
                }

                await Task.Delay(500, cancellationToken).ConfigureAwait(false);
            }

            KillSandboxProcesses(preexisting);
            KillSandboxComputeSystems(preexistingComputeSystems);
            try
            {
                process.WaitForExit(5000);
            }
            catch
            {
                // The launcher may already be gone.
            }

            cancellationToken.ThrowIfCancellationRequested();
            if (report is null)
            {
                TryStoreAgentLog(candidate, workDirectory);
                return ErrorResult(candidate,
                    "VM 沙箱没有生成行为报告（可能启动失败、超时或 Agent 崩溃）。", started.Elapsed);
            }

            TryStoreReport(candidate, report);
            ParsedSandboxReport parsed;
            try
            {
                parsed = SandboxReportParser.Parse(report);
            }
            catch (Exception exception)
            {
                return ErrorResult(candidate, "VM 沙箱报告解析失败：" + exception.Message, started.Elapsed);
            }

            var duration = started.Elapsed;
            return SandboxScorer.Score(parsed, signatures,
                candidate.IsArchiveChild ? candidate.ArchiveEntryName ?? originalName : originalName,
                candidate.Sha256, duration, EngineVersion);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception exception)
        {
            return ErrorResult(candidate, "VM 沙箱分析失败：" + exception.Message, started.Elapsed);
        }
        finally
        {
            TryStoreArtifacts(candidate, workDirectory);
            TryDeleteDirectory(workDirectory);
            if (candidate.CleanupDirectory is { Length: > 0 } cleanup)
            {
                TryDeleteDirectory(cleanup);
            }

            TryPruneReports();
        }
    }

    private static string BuildConfiguration(string hostFolder, bool networking)
    {
        var lines = new[]
        {
            "<Configuration>",
            "  <Networking>" + (networking ? "Enable" : "Disable") + "</Networking>",
            "  <MappedFolders>",
            "    <MappedFolder>",
            "      <HostFolder>" + SecurityElement.Escape(hostFolder) + "</HostFolder>",
            "      <SandboxFolder>C:\\NDAS\\job</SandboxFolder>",
            "      <ReadOnly>false</ReadOnly>",
            "    </MappedFolder>",
            "  </MappedFolders>",
            "  <LogonCommand>",
            "    <Command>powershell.exe -NoProfile -ExecutionPolicy Bypass -File \"C:\\NDAS\\job\\" +
                VmSandboxLocator.AgentFileName + "\" -JobDir \"C:\\NDAS\\job\"</Command>",
            "  </LogonCommand>",
            "</Configuration>"
        };
        return string.Join(Environment.NewLine, lines);
    }

    private Process? StartSandbox(string wsbPath)
    {
        try
        {
            var startInfo = new ProcessStartInfo(_component.WindowsSandboxPath!)
            {
                UseShellExecute = true,
                Arguments = "\"" + wsbPath + "\""
            };
            return Process.Start(startInfo);
        }
        catch
        {
            return null;
        }
    }

    private static HashSet<int> SnapshotSandboxProcessIds()
    {
        var set = new HashSet<int>();
        foreach (var name in SandboxImageNames)
        {
            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(name);
            }
            catch
            {
                continue;
            }

            foreach (var process in processes)
            {
                try
                {
                    set.Add(process.Id);
                }
                catch
                {
                    // Process may have exited.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }

        return set;
    }

    /// <summary>
    /// Running Windows Sandbox compute systems, as reported by hcsdiag. The
    /// vmmem process of a lingering VM cannot be terminated with
    /// Process.Kill; the VM must be killed through the Host Compute Service.
    /// </summary>
    private static HashSet<string> SnapshotSandboxComputeSystems()
    {
        var result = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var output = RunCapture("hcsdiag.exe", "list");
            string? currentId = null;
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                if (Guid.TryParse(line, out var id))
                {
                    currentId = id.ToString("D");
                    continue;
                }

                if (currentId is not null &&
                    line.Contains("WindowsSandbox", StringComparison.OrdinalIgnoreCase) &&
                    line.Contains("Running", StringComparison.OrdinalIgnoreCase))
                {
                    result.Add(currentId);
                }
            }
        }
        catch
        {
            // hcsdiag missing or blocked: fall back to process-level teardown.
        }

        return result;
    }

    private static void KillSandboxComputeSystems(HashSet<string> preexisting)
    {
        try
        {
            var output = RunCapture("hcsdiag.exe", "list");
            string? currentId = null;
            var toKill = new List<string>();
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                if (Guid.TryParse(line, out var id))
                {
                    currentId = id.ToString("D");
                    continue;
                }

                if (currentId is not null &&
                    !preexisting.Contains(currentId) &&
                    line.Contains("WindowsSandbox", StringComparison.OrdinalIgnoreCase) &&
                    line.Contains("Running", StringComparison.OrdinalIgnoreCase))
                {
                    toKill.Add(currentId);
                }
            }

            foreach (var id in toKill)
            {
                RunCapture("hcsdiag.exe", "kill " + id);
            }
        }
        catch
        {
            // Best effort: the process-level teardown already ran.
        }
    }

    private static string RunCapture(string fileName, string arguments)
    {
        var startInfo = new ProcessStartInfo(fileName, arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var process = Process.Start(startInfo);
        if (process is null)
        {
            return string.Empty;
        }

        var output = process.StandardOutput.ReadToEnd();
        process.StandardError.ReadToEnd();
        process.WaitForExit(15000);
        return output;
    }

    private static bool HasNewSandboxProcesses(HashSet<int> preexisting)
    {
        foreach (var name in SandboxImageNames)
        {
            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(name);
            }
            catch
            {
                continue;
            }

            foreach (var process in processes)
            {
                try
                {
                    if (!preexisting.Contains(process.Id))
                    {
                        return true;
                    }
                }
                catch
                {
                    // Exited while enumerating.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }

        return false;
    }

    private static void KillSandboxProcesses(HashSet<int> preexisting)
    {
        foreach (var name in SandboxImageNames)
        {
            Process[] processes;
            try
            {
                processes = Process.GetProcessesByName(name);
            }
            catch
            {
                continue;
            }

            foreach (var process in processes)
            {
                try
                {
                    if (!preexisting.Contains(process.Id))
                    {
                        process.Kill(entireProcessTree: true);
                    }
                }
                catch
                {
                    // Best effort: the sandbox may be shutting down already.
                }
                finally
                {
                    process.Dispose();
                }
            }
        }
    }

    private static byte[]? TryReadReport(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return null;
            }

            var info = new FileInfo(path);
            if (info.Length <= 0 || info.Length > MaxReportBytes)
            {
                return null;
            }

            return File.ReadAllBytes(path);
        }
        catch
        {
            return null;
        }
    }

    private void TryStoreArtifacts(SandboxCandidate candidate, string workDirectory)
    {
        try
        {
            if (!Directory.Exists(workDirectory))
            {
                return;
            }

            Directory.CreateDirectory(_reportsRoot);
            var prefix = candidate.Sha256.Length >= 12 ? candidate.Sha256[..12] : candidate.Sha256;
            foreach (var png in Directory.EnumerateFiles(workDirectory, "*.png"))
            {
                var info = new FileInfo(png);
                if (info.Length is <= 0 or > 5 * 1024 * 1024)
                {
                    continue;
                }

                var name = $"{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{prefix}-{Path.GetFileNameWithoutExtension(png)}.png";
                File.Copy(png, Path.Combine(_reportsRoot, name), overwrite: true);
            }
        }
        catch
        {
            // Screenshot retention is best-effort.
        }
    }

    private void TryStoreAgentLog(SandboxCandidate candidate, string workDirectory)
    {
        try
        {
            var logPath = Path.Combine(workDirectory, "agent.log");
            if (!File.Exists(logPath))
            {
                return;
            }

            // The agent bootstrap log is tiny; keep recent failed runs for
            // diagnostics next to the stored reports.
            var info = new FileInfo(logPath);
            if (info.Length > 1024 * 1024)
            {
                return;
            }

            Directory.CreateDirectory(_reportsRoot);
            var prefix = candidate.Sha256.Length >= 12 ? candidate.Sha256[..12] : candidate.Sha256;
            var name = $"{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{prefix}-vm-agent.log";
            File.Copy(logPath, Path.Combine(_reportsRoot, name), overwrite: true);
        }
        catch
        {
            // Diagnostics are best-effort.
        }
    }

    private void TryStoreReport(SandboxCandidate candidate, byte[] json)
    {
        try
        {
            Directory.CreateDirectory(_reportsRoot);
            var prefix = candidate.Sha256.Length >= 12 ? candidate.Sha256[..12] : candidate.Sha256;
            var name = $"{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{prefix}-vm.json";
            File.WriteAllBytes(Path.Combine(_reportsRoot, name), json);
        }
        catch
        {
            // Report retention is best-effort.
        }
    }

    private void TryPruneReports()
    {
        try
        {
            if (!Directory.Exists(_reportsRoot))
            {
                return;
            }

            var cutoff = DateTime.UtcNow - TimeSpan.FromDays(30);
            var files = new DirectoryInfo(_reportsRoot).GetFiles("*.json")
                .OrderByDescending(file => file.LastWriteTimeUtc)
                .ToArray();
            for (var index = 0; index < files.Length; index++)
            {
                if (index >= 50 || files[index].LastWriteTimeUtc < cutoff)
                {
                    try
                    {
                        files[index].Delete();
                    }
                    catch
                    {
                        // Best effort.
                    }
                }
            }
        }
        catch
        {
            // Pruning must never break analysis.
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // The sandbox may still hold mapped-directory handles; pruning is best effort.
        }
    }

    private SandboxResult ErrorResult(SandboxCandidate candidate, string error, TimeSpan duration) => new()
    {
        Sha256 = candidate.Sha256,
        FileName = Path.GetFileName(candidate.SourcePath),
        Verdict = ThreatVerdict.Clean,
        Score = 0,
        ThreatName = null,
        Summary = "VM 沙箱分析失败：" + error,
        Signals = Array.Empty<SandboxSignal>(),
        Indicators = Array.Empty<NetworkIndicator>(),
        Confidence = "Low",
        EngineVersion = EngineVersion,
        Duration = duration,
        CompletedAt = DateTimeOffset.Now,
        Error = error
    };

    private sealed record VmJobManifest(string Sample, int RunSeconds, bool Network, string Sha256);
}
