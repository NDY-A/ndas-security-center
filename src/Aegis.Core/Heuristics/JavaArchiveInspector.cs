using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Core.Heuristics;

public sealed record JavaArchiveAnalysis(
    IReadOnlyList<Detection> Findings,
    IReadOnlyList<string> Notes);

public static class JavaArchiveInspector
{
    private const int MaxEntries = 4000;
    private const long MaxEntryBytes = 8L * 1024 * 1024;
    private const long MaxHashEntryBytes = 64L * 1024 * 1024;
    private const long MaxTotalDecompressed = 96L * 1024 * 1024;
    private const int MaxDepth = 2;
    private const int MaxClassStrings = 12000;

    private static readonly HashSet<string> ExecutableEntryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".com", ".pif", ".ps1", ".bat", ".cmd",
        ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk", ".msi", ".msp"
    };

    private static readonly HashSet<string> NestedArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".zip", ".war", ".ear"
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
        var state = new ScanState(signatures);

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
            return new JavaArchiveAnalysis(findings, notes);
        }
        catch (IOException)
        {
            notes.Add("读取归档内容失败，已跳过递归检查。");
            return new JavaArchiveAnalysis(findings, notes);
        }

        findings.AddRange(state.BuildFindings());
        notes.AddRange(state.BuildNotes());
        return new JavaArchiveAnalysis(findings, notes);
    }

    private sealed record EntryReadResult(
        byte[]? Content, string? Sha256, string? Md5, string? Sha1, bool TooLarge);

    private sealed class ScanState
    {
        public ScanState(SignatureSnapshot signatures) => Signatures = signatures;

        public SignatureSnapshot Signatures { get; }
        public int EntriesInspected { get; set; }
        public int EntriesSkippedLarge { get; set; }
        public int EntriesFailed { get; set; }
        public long TotalBytes { get; set; }
        public bool HitLimit { get; set; }
        public List<string> ExecutableEntryNames { get; } = new();
        public int ExecutableEntryCount { get; set; }
        public bool HashMatched { get; set; }
        public string? HashEvidence { get; set; }
        public string? HashThreatName { get; set; }
        public Dictionary<string, ClassRuleHit> ClassHits { get; } = new(StringComparer.Ordinal);

        public void AddClassHit(string ruleId, string entryName)
        {
            if (!ClassHits.TryGetValue(ruleId, out var hit))
            {
                hit = new ClassRuleHit();
                ClassHits[ruleId] = hit;
            }

            hit.Count++;
            if (hit.SampleEntries.Count < 3)
            {
                hit.SampleEntries.Add(entryName);
            }
        }

        public sealed class ClassRuleHit
        {
            public int Count { get; set; }
            public List<string> SampleEntries { get; } = new();
        }

        public List<Detection> BuildFindings()
        {
            var findings = new List<Detection>();

            if (HashMatched && !string.IsNullOrWhiteSpace(HashThreatName))
            {
                findings.Add(new Detection
                {
                    RuleId = "Sig.病毒库.ArchiveEntry",
                    Name = HashThreatName!,
                    Description = $"ZIP/JAR 内嵌文件命中病毒库定义：{HashThreatName}。",
                    Score = 100,
                    Severity = ThreatSeverity.Critical,
                    Source = DetectionSource.Hash,
                    Evidence = HashEvidence
                });
            }

            if (ClassHits.TryGetValue("Heur.Java.RatCombo", out var rat))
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

            if (ClassHits.TryGetValue("Heur.Java.CommandCradle", out var cradle))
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

            if (ClassHits.TryGetValue("Heur.Java.RemoteClassLoader", out var loader))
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

            if (ClassHits.TryGetValue("Heur.Java.ProcessExec", out var exec))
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

            if (ExecutableEntryCount > 0)
            {
                findings.Add(new Detection
                {
                    RuleId = "Heur.Archive.ExecutableEntry",
                    Name = "Heur:Archive/ExecutableEntries",
                    Description = "压缩包内包含可执行文件或脚本条目，可能是投放载体。",
                    Score = 25,
                    Severity = ThreatSeverity.Medium,
                    Source = DetectionSource.Heuristic,
                    Evidence = $"{ExecutableEntryCount} 个: " + string.Join(", ", ExecutableEntryNames)
                });
            }

            return findings;
        }

        public List<string> BuildNotes()
        {
            var notes = new List<string>();
            notes.Add($"ZIP/JAR 递归检查 {EntriesInspected} 个条目（解压 {TotalBytes / 1024} KB）。");
            if (EntriesSkippedLarge > 0)
            {
                notes.Add($"{EntriesSkippedLarge} 个大条目超过内容检查上限，已跳过内容分析（哈希已比对）。");
            }

            if (EntriesFailed > 0)
            {
                notes.Add($"{EntriesFailed} 个条目无法解压（可能加密或损坏）。");
            }

            if (HitLimit)
            {
                notes.Add("归档条目数或解压总量达到上限，后续条目未检查。");
            }

            return notes;
        }
    }

    private static void InspectArchive(ZipArchive archive, string prefix, int depth, ScanState state,
        CancellationToken cancellationToken)
    {
        foreach (var entry in archive.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (state.EntriesInspected >= MaxEntries || state.TotalBytes >= MaxTotalDecompressed)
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
            if (ExecutableEntryExtensions.Contains(extension))
            {
                state.ExecutableEntryCount++;
                if (state.ExecutableEntryNames.Count < 5)
                {
                    state.ExecutableEntryNames.Add(displayName);
                }
            }

            EntryReadResult result;
            try
            {
                result = ReadEntry(entry, state);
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

            if (!state.HashMatched && result.Sha256 is not null)
            {
                TryMatchEntryHash(result, displayName, state);
            }

            var content = result.Content;
            if (content is null || content.Length == 0)
            {
                continue;
            }

            if (extension.Equals(".class", StringComparison.OrdinalIgnoreCase))
            {
                AnalyzeClassFile(content, displayName, state);
            }
            else if (depth < MaxDepth &&
                     (NestedArchiveExtensions.Contains(extension) || LooksLikeZip(content)))
            {
                try
                {
                    using var nestedStream = new MemoryStream(content, writable: false);
                    using var nested = new ZipArchive(nestedStream, ZipArchiveMode.Read, leaveOpen: false);
                    InspectArchive(nested, displayName + "!", depth + 1, state, cancellationToken);
                }
                catch (InvalidDataException)
                {
                    // Not a valid zip despite the extension; the entry was already hash-checked.
                }
            }
        }
    }

    private static EntryReadResult ReadEntry(ZipArchiveEntry entry, ScanState state)
    {
        using var stream = entry.Open();
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var buffer = new MemoryStream(entry.Length > 0 && entry.Length <= MaxEntryBytes ? (int)entry.Length : 4096);

        var chunk = new byte[64 * 1024];
        long entryBytes = 0;
        var tooLarge = false;
        while (true)
        {
            var read = stream.Read(chunk, 0, chunk.Length);
            if (read <= 0)
            {
                break;
            }

            entryBytes += read;
            state.TotalBytes += read;
            if (entryBytes > MaxHashEntryBytes || state.TotalBytes >= MaxTotalDecompressed)
            {
                state.HitLimit |= state.TotalBytes >= MaxTotalDecompressed;
                tooLarge = true;
                return new EntryReadResult(null, null, null, null, true);
            }

            sha256.AppendData(chunk, 0, read);
            md5.AppendData(chunk, 0, read);
            sha1.AppendData(chunk, 0, read);

            if (!tooLarge)
            {
                if (buffer.Length + read > MaxEntryBytes)
                {
                    tooLarge = true;
                    buffer.SetLength(0);
                }
                else
                {
                    buffer.Write(chunk, 0, read);
                }
            }
        }

        return new EntryReadResult(
            tooLarge ? null : buffer.ToArray(),
            Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(sha1.GetHashAndReset()).ToLowerInvariant(),
            tooLarge);
    }

    private static void TryMatchEntryHash(EntryReadResult entry, string displayName, ScanState state)
    {
        if (!state.Signatures.TryMatchHash(entry.Sha256!, entry.Md5, entry.Sha1, out var signature, out _) ||
            signature is null)
        {
            return;
        }

        state.HashMatched = true;
        state.HashThreatName = string.IsNullOrWhiteSpace(signature.ThreatName)
            ? signature.DisplayLabel
            : signature.ThreatName;
        state.HashEvidence = displayName + " (" + signature.DisplayLabel + ")";
    }

    private static void AnalyzeClassFile(byte[] content, string displayName, ScanState state)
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
