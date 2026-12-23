using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Core.Heuristics;

public sealed record MsiArchiveAnalysis(
    IReadOnlyList<Detection> Findings,
    IReadOnlyList<NetworkIndicator> Indicators,
    IReadOnlyList<string> Notes);

/// <summary>
/// MSI（OLE2 复合文档）解包检查：枚举流条目做哈希比对，内嵌 CAB 交给 CAB 检查器流式解包，
/// 其余流按内容分派嵌套归档 / 网络 IOC / 可执行条目判定。
/// </summary>
public static class MsiArchiveInspector
{
    public static bool LooksLikeMsi(ReadOnlySpan<byte> header) => CompoundFile.LooksLikeCompoundFile(header);

    public static MsiArchiveAnalysis Analyze(string path, SignatureSnapshot signatures,
        CancellationToken cancellationToken = default)
    {
        var findings = new List<Detection>();
        var notes = new List<string>();
        var state = new ArchiveScanState(signatures);

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.RandomAccess);
            InspectCompound(stream, string.Empty, 0, state, cancellationToken);
        }
        catch (InvalidDataException)
        {
            notes.Add("MSI/复合文档结构无法解析（损坏），已跳过递归检查。");
            return new MsiArchiveAnalysis(findings, state.Indicators, notes);
        }
        catch (IOException)
        {
            notes.Add("读取 MSI 内容失败，已跳过递归检查。");
            return new MsiArchiveAnalysis(findings, state.Indicators, notes);
        }

        findings.AddRange(state.BuildCommonFindings());
        notes.AddRange(state.BuildNotes("MSI"));
        return new MsiArchiveAnalysis(findings, state.Indicators, notes);
    }

    internal static void InspectCompound(Stream stream, string prefix, int depth, ArchiveScanState state,
        CancellationToken cancellationToken)
    {
        var compound = CompoundFile.Open(stream);

        foreach (var entry in compound.Streams)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (state.LimitReached)
            {
                state.HitLimit = true;
                return;
            }

            var displayName = prefix + DecodeStreamName(entry.Name);
            using var entryStream = compound.OpenStream(entry);

            // 大 CAB 载荷流直接交给 CAB 检查器流式解包，不整块读进内存缓冲。
            if (IsCabStream(entryStream))
            {
                entryStream.Position = 0;
                try
                {
                    CabinetArchiveInspector.InspectCab(entryStream, displayName + "!", depth + 1, state,
                        cancellationToken);
                }
                catch (InvalidDataException)
                {
                    state.EntriesFailed++;
                }
                catch (NotSupportedException)
                {
                    state.ExtraNotes.Add("CAB 使用了不支持的压缩方式，已跳过解包。");
                }

                continue;
            }

            ArchiveEntryReadResult result;
            try
            {
                entryStream.Position = 0;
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

            if (ArchivePayloadInspector.IsExecutablePayload(displayName, result))
            {
                state.AddExecutableEntry(displayName);
            }

            var content = result.Content;
            if (content is null || content.Length == 0)
            {
                continue;
            }

            ArchivePayloadInspector.Inspect(content, displayName, depth, state, cancellationToken);
        }
    }

    private static string DecodeStreamName(string name)
    {
        var encoded = false;
        foreach (var ch in name)
        {
            if (ch is >= (char)0x3800 and < (char)0x4841)
            {
                encoded = true;
                break;
            }
        }

        if (!encoded)
        {
            return name;
        }

        var builder = new System.Text.StringBuilder(name.Length);
        foreach (var ch in name)
        {
            if (ch is >= (char)0x3800 and < (char)0x4800)
            {
                var value = ch - 0x3800;
                builder.Append(MimeToChar(value & 0x3F));
                builder.Append(MimeToChar((value >> 6) & 0x3F));
            }
            else if (ch == (char)0x4840)
            {
                // 表流前缀标记，不输出。
            }
            else if (ch is >= (char)0x4800 and < (char)0x4840)
            {
                builder.Append(MimeToChar(ch - 0x4800));
            }
            else
            {
                builder.Append(ch);
            }
        }

        return builder.ToString();
    }

    private static char MimeToChar(int value) => value switch
    {
        < 10 => (char)('0' + value),
        < 36 => (char)('A' + value - 10),
        < 62 => (char)('a' + value - 36),
        62 => '.',
        _ => '_'
    };

    private static bool IsCabStream(Stream stream)
    {
        Span<byte> header = stackalloc byte[4];
        var read = 0;
        while (read < 4)
        {
            var n = stream.Read(header[read..]);
            if (n <= 0)
            {
                break;
            }

            read += n;
        }

        return read == 4 && CabinetArchive.LooksLikeCab(header);
    }
}
