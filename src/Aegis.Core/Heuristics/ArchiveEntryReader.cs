using System.Security.Cryptography;

namespace Aegis.Core.Heuristics;

internal sealed record ArchiveEntryReadResult(
    byte[]? Content,
    string? Sha256,
    string? Md5,
    string? Sha1,
    bool TooLarge,
    long BytesRead,
    byte[] Header);

internal static class ArchiveEntryReader
{
    private const int ChunkSize = 64 * 1024;
    private const int HeaderSize = 8;

    public static ArchiveEntryReadResult Read(Stream stream, ArchiveScanState state,
        CancellationToken cancellationToken, long maxBytes = long.MaxValue, Stream? copyTo = null)
    {
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var buffer = new MemoryStream(4096);

        var chunk = new byte[ChunkSize];
        var header = new byte[HeaderSize];
        var headerLength = 0;
        long entryBytes = 0;
        var tooLarge = false;
        while (entryBytes < maxBytes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var want = (int)Math.Min(chunk.Length, maxBytes - entryBytes);
            var read = stream.Read(chunk, 0, want);
            if (read <= 0)
            {
                break;
            }

            if (headerLength < HeaderSize)
            {
                var copy = Math.Min(read, HeaderSize - headerLength);
                Buffer.BlockCopy(chunk, 0, header, headerLength, copy);
                headerLength += copy;
            }

            entryBytes += read;
            state.TotalBytes += read;
            if (entryBytes > state.MaxHashEntryBytes || state.TotalBytes >= state.MaxTotalDecompressed)
            {
                state.HitLimit |= state.TotalBytes >= state.MaxTotalDecompressed;
                return new ArchiveEntryReadResult(null, null, null, null, true, entryBytes,
                    header[..headerLength]);
            }

            sha256.AppendData(chunk, 0, read);
            md5.AppendData(chunk, 0, read);
            sha1.AppendData(chunk, 0, read);
            copyTo?.Write(chunk, 0, read);

            if (!tooLarge)
            {
                if (buffer.Length + read > state.MaxEntryBytes)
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

        return new ArchiveEntryReadResult(
            tooLarge ? null : buffer.ToArray(),
            Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(md5.GetHashAndReset()).ToLowerInvariant(),
            Convert.ToHexString(sha1.GetHashAndReset()).ToLowerInvariant(),
            tooLarge,
            entryBytes,
            header[..headerLength]);
    }
}

/// <summary>
/// 归档内层载荷的公共检查：网络 IOC、可执行条目判定，以及嵌套 MSI/CAB/ZIP 的递归分派。
/// </summary>
internal static class ArchivePayloadInspector
{
    private static readonly HashSet<string> ExecutableEntryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".com", ".pif", ".ps1", ".bat", ".cmd",
        ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk", ".msi", ".msp"
    };

    public static bool IsExecutableName(string name) =>
        ExecutableEntryExtensions.Contains(Path.GetExtension(name));

    public static bool LooksLikeExecutableContent(ReadOnlySpan<byte> content) =>
        content.Length >= 2 && content[0] == (byte)'M' && content[1] == (byte)'Z';

    public static bool IsExecutablePayload(string name, ArchiveEntryReadResult result) =>
        IsExecutableName(name) || LooksLikeExecutableContent(result.Header);

    public static void Inspect(byte[] content, string displayName, int depth, ArchiveScanState state,
        CancellationToken cancellationToken)
    {
        state.ScanIndicators(content);

        if (depth >= ArchiveScanState.MaxDepth)
        {
            return;
        }

        try
        {
            if (JavaArchiveInspector.LooksLikeZip(content))
            {
                JavaArchiveInspector.InspectZipBytes(content, displayName, depth + 1, state, cancellationToken);
                return;
            }

            if (CompoundFile.LooksLikeCompoundFile(content))
            {
                using var nested = new MemoryStream(content, writable: false);
                MsiArchiveInspector.InspectCompound(nested, displayName + "!", depth + 1, state, cancellationToken);
                return;
            }

            if (CabinetArchive.LooksLikeCab(content))
            {
                using var nested = new MemoryStream(content, writable: false);
                CabinetArchiveInspector.InspectCab(nested, displayName + "!", depth + 1, state, cancellationToken);
            }
        }
        catch (InvalidDataException)
        {
            state.EntriesFailed++;
        }
        catch (NotSupportedException)
        {
            state.ExtraNotes.Add("嵌套归档使用了不支持的压缩方式，已跳过解包。");
        }
    }
}
