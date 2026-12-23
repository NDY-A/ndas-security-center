using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Core.Heuristics;

public sealed record CabArchiveAnalysis(
    IReadOnlyList<Detection> Findings,
    IReadOnlyList<NetworkIndicator> Indicators,
    IReadOnlyList<string> Notes);

/// <summary>
/// CAB（MSCF）解包检查：按文件夹流式解压（无压缩 / MSZIP），逐文件做哈希比对与嵌套检查。
/// </summary>
public static class CabinetArchiveInspector
{
    public static bool LooksLikeCab(ReadOnlySpan<byte> header) => CabinetArchive.LooksLikeCab(header);

    public static CabArchiveAnalysis Analyze(string path, SignatureSnapshot signatures,
        CancellationToken cancellationToken = default)
    {
        var findings = new List<Detection>();
        var notes = new List<string>();
        var state = new ArchiveScanState(signatures);

        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.RandomAccess);
            InspectCab(stream, string.Empty, 0, state, cancellationToken);
        }
        catch (InvalidDataException)
        {
            notes.Add("CAB 结构无法解析（损坏），已跳过递归检查。");
            return new CabArchiveAnalysis(findings, state.Indicators, notes);
        }
        catch (IOException)
        {
            notes.Add("读取 CAB 内容失败，已跳过递归检查。");
            return new CabArchiveAnalysis(findings, state.Indicators, notes);
        }

        findings.AddRange(state.BuildCommonFindings());
        notes.AddRange(state.BuildNotes("CAB"));
        return new CabArchiveAnalysis(findings, state.Indicators, notes);
    }

    internal static void InspectCab(Stream stream, string prefix, int depth, ArchiveScanState state,
        CancellationToken cancellationToken)
    {
        var cabinet = CabinetArchive.Open(stream);
        var filesByFolder = new List<CabinetFileEntry>[cabinet.FolderCount];
        for (var i = 0; i < filesByFolder.Length; i++)
        {
            filesByFolder[i] = new List<CabinetFileEntry>();
        }

        foreach (var file in cabinet.Files)
        {
            if (file.FolderIndex < 0 || file.FolderIndex >= cabinet.FolderCount)
            {
                state.EntriesFailed++;
                continue;
            }

            filesByFolder[file.FolderIndex].Add(file);
        }

        for (var folderIndex = 0; folderIndex < cabinet.FolderCount; folderIndex++)
        {
            var files = filesByFolder[folderIndex];
            if (files.Count == 0)
            {
                continue;
            }

            if (!cabinet.IsFolderSupported(folderIndex))
            {
                state.EntriesFailed += files.Count;
                state.ExtraNotes.Add("CAB 使用了不支持的压缩方式，已跳过解包。");
                continue;
            }

            files.Sort((a, b) => a.FolderOffset.CompareTo(b.FolderOffset));
            using var folderStream = cabinet.OpenFolderStream(folderIndex);
            long position = 0;

            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (state.LimitReached)
                {
                    state.HitLimit = true;
                    return;
                }

                var displayName = prefix + file.Name;
                if (file.FolderOffset < position)
                {
                    state.EntriesFailed++;
                    continue;
                }

                if (file.FolderOffset > position)
                {
                    if (!Skip(folderStream, file.FolderOffset - position))
                    {
                        state.EntriesFailed++;
                        continue;
                    }

                    position = file.FolderOffset;
                }

                ArchiveEntryReadResult result;
                try
                {
                    result = ArchiveEntryReader.Read(folderStream, state, cancellationToken, file.Size);
                }
                catch (InvalidDataException)
                {
                    state.EntriesFailed++;
                    return;
                }
                catch (IOException)
                {
                    state.EntriesFailed++;
                    return;
                }

                position += result.BytesRead;
                if (result.TooLarge)
                {
                    state.EntriesSkippedLarge++;
                }

                state.EntriesInspected++;
                state.TryMatchEntryHash(result, displayName);

                if (ArchivePayloadInspector.IsExecutablePayload(file.Name, result))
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
    }

    private static bool Skip(Stream stream, long count)
    {
        var buffer = new byte[64 * 1024];
        while (count > 0)
        {
            var read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, count));
            if (read <= 0)
            {
                return false;
            }

            count -= read;
        }

        return true;
    }
}
