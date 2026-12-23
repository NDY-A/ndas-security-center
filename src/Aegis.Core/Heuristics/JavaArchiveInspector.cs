using System.IO.Compression;
using System.Text;
using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Core.Heuristics;

public sealed record JavaArchiveAnalysis(
    IReadOnlyList<Detection> Findings,
    IReadOnlyList<NetworkIndicator> Indicators,
    IReadOnlyList<string> Notes);

public static class JavaArchiveInspector
{
    private const int MaxClassStrings = 12000;

    private static readonly HashSet<string> ExecutableEntryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".com", ".pif", ".ps1", ".bat", ".cmd",
        ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk", ".msi", ".msp"
    };

    public static bool LooksLikeZip(ReadOnlySpan<byte> header)
    {
        if (header.Length < 4 || header[0] != (byte)'P' || header[1] != (byte)'K')
        {
            return false;
        }

        return (header[2] == 3 && header[3] == 4) ||
               (header[2] == 5 && header[3] == 6) ||
               (header[2] == 7 && header[3] == 8);
    }

    public static JavaArchiveAnalysis Analyze(string path, SignatureSnapshot signatures,
        CancellationToken cancellationToken = default)
    {
        var findings = new List<Detection>();
        var notes = new List<string>();
        var state = new ArchiveScanState(signatures);

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
            using var archive = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
            InspectArchive(archive, string.Empty, 0, state, cancellationToken);
        }
        catch (InvalidDataException)
        {
            notes.Add("ZIP/JAR 结构无法解析（加密或损坏），已跳过递归检查。");
            return new JavaArchiveAnalysis(findings, state.Indicators, notes);
        }
        catch (IOException)
        {
            notes.Add("读取归档内容失败，已跳过递归检查。");
            return new JavaArchiveAnalysis(findings, state.Indicators, notes);
        }

        findings.AddRange(state.BuildCommonFindings());
        findings.AddRange(BuildClassFindings(state));
        notes.AddRange(state.BuildNotes("ZIP/JAR"));
        return new JavaArchiveAnalysis(findings, state.Indicators, notes);
    }

    internal static void InspectZipBytes(byte[] content, string displayName, int depth, ArchiveScanState state,
        CancellationToken cancellationToken)
    {
        try
        {
            using var nestedStream = new MemoryStream(content, writable: false);
            using var nested = new ZipArchive(nestedStream, ZipArchiveMode.Read, leaveOpen: false);
            InspectArchive(nested, displayName + "!", depth, state, cancellationToken);
        }
        catch (InvalidDataException)
        {
            // Not a valid zip despite the extension; the entry was already hash-checked.
        }
    }

    private static List<Detection> BuildClassFindings(ArchiveScanState state)
    {
        var findings = new List<Detection>();

        if (state.ClassHits.TryGetValue("Heur.Java.RatCombo", out var rat))
        {
            findings.Add(new Detection
            {
                RuleId = "Heur.Java.RatCombo",
                Name = "Heur:Java/RemoteCommandExecution",
                Description = "Java 类同时包含进程执行（Runtime/ProcessBuilder）与命令解释器字符串或原生套接字调用，符合远程命令执行/反弹 shell 特征。",
                Score = 90,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.Heuristic,
                Evidence = string.Join(", ", rat.SampleEntries)
            });
        }

        if (state.ClassHits.TryGetValue("Heur.Java.CommandCradle", out var cradle))
        {
            findings.Add(new Detection
            {
                RuleId = "Heur.Java.CommandCradle",
                Name = "Heur:Java/CommandDownloadCradle",
                Description = "Java 类同时包含系统命令字符串与网络地址，疑似命令下载/执行链。",
                Score = 45,
                Severity = ThreatSeverity.High,
                Source = DetectionSource.Heuristic,
                Evidence = string.Join(", ", cradle.SampleEntries)
            });
        }

        if (state.ClassHits.TryGetValue("Heur.Java.RemoteClassLoader", out var loader))
        {
            findings.Add(new Detection
            {
                RuleId = "Heur.Java.RemoteClassLoader",
                Name = "Heur:Java/RemoteClassLoading",
                Description = "Java 类使用 URLClassLoader/defineClass 并带有网络地址，疑似远程加载字节码。",
                Score = 35,
                Severity = ThreatSeverity.Medium,
                Source = DetectionSource.Heuristic,
                Evidence = string.Join(", ", loader.SampleEntries)
            });
        }

        if (state.ClassHits.TryGetValue("Heur.Java.ProcessExec", out var exec))
        {
            findings.Add(new Detection
            {
                RuleId = "Heur.Java.ProcessExec",
                Name = "Heur:Java/ProcessExec",
                Description = "Java 类包含进程执行调用（Runtime.exec/ProcessBuilder），单独出现不构成判定。",
                Score = 22,
                Severity = ThreatSeverity.Medium,
                Source = DetectionSource.Heuristic,
                Evidence = string.Join(", ", exec.SampleEntries)
            });
        }

        return findings;
    }

    private static void InspectArchive(ZipArchive archive, string prefix, int depth, ArchiveScanState state,
        CancellationToken cancellationToken)
    {
        foreach (var entry in archive.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (state.LimitReached)
            {
                state.HitLimit = true;
                return;
            }

            if (entry.FullName.EndsWith('/') || entry.FullName.EndsWith('\\'))
            {
                continue;
            }

            var displayName = prefix + entry.FullName;
            var extension = Path.GetExtension(entry.FullName);
            var executableByExtension = ExecutableEntryExtensions.Contains(extension);

            // 超出内容缓冲上限的大条目（例：ZIP 里的 151MB MSI）：若头部是嵌套归档，
            // 单趟「边哈希边落盘」，再从临时文件深挖内部。
            if (depth < ArchiveScanState.MaxDepth && entry.Length > state.MaxEntryBytes &&
                TryPeekNestedHeader(entry))
            {
                if (executableByExtension)
                {
                    state.AddExecutableEntry(displayName);
                }

                TryInspectLargeNested(entry, displayName, depth, state, cancellationToken);
                continue;
            }

            if (executableByExtension)
            {
                state.AddExecutableEntry(displayName);
            }

            ArchiveEntryReadResult result;
            try
            {
                using var entryStream = entry.Open();
                result = ArchiveEntryReader.Read(entryStream, state, cancellationToken);
            }
            catch (InvalidDataException)
            {
                state.EntriesFailed++;
                continue;
            }
            catch (IOException)
            {
                state.EntriesFailed++;
                continue;
            }

            if (result.TooLarge)
            {
                state.EntriesSkippedLarge++;
            }

            state.EntriesInspected++;
            state.TryMatchEntryHash(result, displayName);

            var content = result.Content;
            if (content is null || content.Length == 0)
            {
                continue;
            }

            if (!executableByExtension && ArchivePayloadInspector.LooksLikeExecutableContent(result.Header))
            {
                state.AddExecutableEntry(displayName);
            }

            if (extension.Equals(".class", StringComparison.OrdinalIgnoreCase))
            {
                AnalyzeClassFile(content, displayName, state);
                continue;
            }

            ArchivePayloadInspector.Inspect(content, displayName, depth, state, cancellationToken);
        }
    }

    private static bool IsNestedArchiveHeader(ReadOnlySpan<byte> header) =>
        LooksLikeZip(header) || CompoundFile.LooksLikeCompoundFile(header) || CabinetArchive.LooksLikeCab(header);

    private static bool TryPeekNestedHeader(ZipArchiveEntry entry)
    {
        try
        {
            using var stream = entry.Open();
            var header = new byte[8];
            var read = 0;
            while (read < header.Length)
            {
                var count = stream.Read(header, read, header.Length - read);
                if (count <= 0)
                {
                    break;
                }

                read += count;
            }

            return IsNestedArchiveHeader(header.AsSpan(0, read));
        }
        catch (InvalidDataException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static void TryInspectLargeNested(ZipArchiveEntry entry, string displayName, int depth,
        ArchiveScanState state, CancellationToken cancellationToken)
    {
        try
        {
            var tempPath = Path.Combine(Path.GetTempPath(), "ndas-archive-" + Guid.NewGuid().ToString("N") + ".tmp");
            using var spool = new FileStream(tempPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None,
                64 * 1024, FileOptions.DeleteOnClose);

            ArchiveEntryReadResult result;
            using (var input = entry.Open())
            {
                result = ArchiveEntryReader.Read(input, state, cancellationToken, long.MaxValue, spool);
            }

            if (result.TooLarge)
            {
                state.EntriesSkippedLarge++;
            }

            state.EntriesInspected++;
            state.TryMatchEntryHash(result, displayName);

            if (result.Sha256 is null || spool.Length == 0)
            {
                // 超限中止，未读完整个条目，不做嵌套检查。
                return;
            }

            spool.Position = 0;
            if (CompoundFile.LooksLikeCompoundFile(result.Header))
            {
                MsiArchiveInspector.InspectCompound(spool, displayName + "!", depth + 1, state, cancellationToken);
            }
            else if (CabinetArchive.LooksLikeCab(result.Header))
            {
                CabinetArchiveInspector.InspectCab(spool, displayName + "!", depth + 1, state, cancellationToken);
            }
            else if (LooksLikeZip(result.Header))
            {
                using var nested = new ZipArchive(spool, ZipArchiveMode.Read, leaveOpen: true);
                InspectArchive(nested, displayName + "!", depth + 1, state, cancellationToken);
            }
        }
        catch (InvalidDataException)
        {
            state.EntriesFailed++;
        }
        catch (IOException)
        {
            state.EntriesFailed++;
        }
    }

    private static void AnalyzeClassFile(byte[] content, string displayName, ArchiveScanState state)
    {
        if (content.Length < 10 || content[0] != 0xCA || content[1] != 0xFE ||
            content[2] != 0xBA || content[3] != 0xBE)
        {
            return;
        }

        var strings = new HashSet<string>(StringComparer.Ordinal);
        if (!TryReadClassStrings(content, strings))
        {
            return;
        }

        var hasRuntime = strings.Contains("java/lang/Runtime") && strings.Contains("exec");
        var hasProcessBuilder = strings.Contains("java/lang/ProcessBuilder");
        var exec = hasRuntime || hasProcessBuilder;
        var network = strings.Contains("java/net/URL") ||
                      strings.Contains("java/net/HttpURLConnection") ||
                      strings.Contains("HttpURLConnection");
        var socket = strings.Contains("java/net/Socket");
        var command = strings.Contains("cmd.exe") ||
                      strings.Contains("powershell") ||
                      strings.Contains("/bin/sh") ||
                      strings.Contains("sh -c") ||
                      strings.Contains("bash -c");
        var remoteLoader = (strings.Contains("java/net/URLClassLoader") || strings.Contains("URLClassLoader") ||
                            strings.Contains("defineClass")) && network;

        // 仅 exec + URL 是常见的良性“打开链接”模式（如 Runtime.exec 调 xdg-open），
        // 不作为组合判定；要求命令解释器字符串或原生 Socket 才是远程命令执行特征。
        if (exec && (command || socket))
        {
            state.AddClassHit("Heur.Java.RatCombo", displayName);
        }
        else if (command && (network || socket))
        {
            state.AddClassHit("Heur.Java.CommandCradle", displayName);
        }
        else if (remoteLoader)
        {
            state.AddClassHit("Heur.Java.RemoteClassLoader", displayName);
        }
        else if (exec)
        {
            state.AddClassHit("Heur.Java.ProcessExec", displayName);
        }
    }

    private static bool TryReadClassStrings(byte[] data, HashSet<string> strings)
    {
        var position = 8;
        if (!TryReadU2(data, ref position, out var constantPoolCount) || constantPoolCount < 1)
        {
            return false;
        }

        for (var index = 1; index < constantPoolCount; index++)
        {
            if (position >= data.Length || !TryReadU1(data, ref position, out var tag))
            {
                return false;
            }

            switch (tag)
            {
                case 1:
                {
                    if (!TryReadU2(data, ref position, out var length) || position + length > data.Length)
                    {
                        return false;
                    }

                    if (strings.Count < MaxClassStrings && length > 0)
                    {
                        strings.Add(Encoding.UTF8.GetString(data, position, length));
                    }

                    position += length;
                    break;
                }
                case 3:
                case 4:
                    position += 4;
                    break;
                case 5:
                case 6:
                    position += 8;
                    index++;
                    break;
                case 7:
                case 8:
                case 16:
                case 19:
                case 20:
                    position += 2;
                    break;
                case 9:
                case 10:
                case 11:
                case 12:
                case 17:
                case 18:
                    position += 4;
                    break;
                case 15:
                    position += 3;
                    break;
                default:
                    return false;
            }

            if (position > data.Length)
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryReadU1(byte[] data, ref int position, out int value)
    {
        if (position >= data.Length)
        {
            value = 0;
            return false;
        }

        value = data[position++];
        return true;
    }

    private static bool TryReadU2(byte[] data, ref int position, out int value)
    {
        if (position + 2 > data.Length)
        {
            value = 0;
            return false;
        }

        value = (data[position] << 8) | data[position + 1];
        position += 2;
        return true;
    }
}
