using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;

namespace Aegis.Core.Heuristics;

internal sealed record CabinetFolder(uint DataOffset, int BlockCount, int Compression);

internal sealed record CabinetFileEntry(string Name, long Size, int FolderIndex, long FolderOffset);

/// <summary>
/// 最小化 CAB（MSCF）只读解析器：支持无压缩与 MSZIP，其余压缩方式抛出 NotSupportedException。
/// </summary>
internal sealed class CabinetArchive
{
    private const ushort FlagReservePresent = 0x0004;
    private const ushort FlagNameIsUtf = 0x0080;
    internal const int CompressionNone = 0;
    internal const int CompressionMsZip = 1;
    private const int MaxNameLength = 1024;

    private readonly Stream _stream;
    private readonly long _streamLength;
    private readonly int _dataReserve;
    private readonly List<CabinetFolder> _folders = new();

    private CabinetArchive(Stream stream, long streamLength, int dataReserve)
    {
        _stream = stream;
        _streamLength = streamLength;
        _dataReserve = dataReserve;
    }

    public IReadOnlyList<CabinetFileEntry> Files { get; private set; } = Array.Empty<CabinetFileEntry>();

    public int FolderCount => _folders.Count;

    public static bool LooksLikeCab(ReadOnlySpan<byte> header) =>
        header.Length >= 4 &&
        header[0] == (byte)'M' && header[1] == (byte)'S' && header[2] == (byte)'C' && header[3] == (byte)'F';

    public bool IsFolderSupported(int index) =>
        _folders[index].Compression is CompressionNone or CompressionMsZip;

    public static CabinetArchive Open(Stream stream)
    {
        if (!stream.CanSeek)
        {
            throw new ArgumentException("CAB 流必须可定位。", nameof(stream));
        }

        var length = stream.Length;
        if (length < 36)
        {
            throw new InvalidDataException("CAB 文件过短。");
        }

        stream.Position = 0;
        var header = new byte[36];
        ReadFully(stream, header, 36);
        if (!LooksLikeCab(header))
        {
            throw new InvalidDataException("不是 CAB 文件。");
        }

        var coffFiles = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(16));
        var folderCount = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(26));
        var fileCount = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(28));
        var flags = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(30));
        var position = 36L;

        var folderReserve = 0;
        var dataReserve = 0;
        if ((flags & FlagReservePresent) != 0)
        {
            var reserve = new byte[4];
            ReadFully(stream, reserve, 4);
            var headerReserve = BinaryPrimitives.ReadUInt16LittleEndian(reserve);
            folderReserve = reserve[2];
            dataReserve = reserve[3];
            position += 4 + headerReserve;
        }

        var archive = new CabinetArchive(stream, length, dataReserve);
        var folderEntrySize = 8 + folderReserve;
        var folderBytes = new byte[folderEntrySize];
        for (var i = 0; i < folderCount; i++)
        {
            stream.Position = position + (long)i * folderEntrySize;
            ReadFully(stream, folderBytes, folderEntrySize);
            var dataOffset = BinaryPrimitives.ReadUInt32LittleEndian(folderBytes.AsSpan(0));
            var blockCount = BinaryPrimitives.ReadUInt16LittleEndian(folderBytes.AsSpan(4));
            var compression = BinaryPrimitives.ReadUInt16LittleEndian(folderBytes.AsSpan(6)) & 0x000F;
            archive._folders.Add(new CabinetFolder(dataOffset, blockCount, compression));
        }

        var files = new List<CabinetFileEntry>(fileCount);
        stream.Position = coffFiles;
        var fixedPart = new byte[16];
        for (var i = 0; i < fileCount; i++)
        {
            ReadFully(stream, fixedPart, 16);
            var size = BinaryPrimitives.ReadUInt32LittleEndian(fixedPart.AsSpan(0));
            var folderOffset = BinaryPrimitives.ReadUInt32LittleEndian(fixedPart.AsSpan(4));
            var folderIndex = BinaryPrimitives.ReadUInt16LittleEndian(fixedPart.AsSpan(8));
            var name = ReadNullTerminatedName(stream, (flags & FlagNameIsUtf) != 0);
            files.Add(new CabinetFileEntry(name, size, folderIndex, folderOffset));
        }

        archive.Files = files;
        return archive;
    }

    public Stream OpenFolderStream(int index)
    {
        var folder = _folders[index];
        if (folder.Compression is not (CompressionNone or CompressionMsZip))
        {
            throw new NotSupportedException("CAB 文件夹使用了不支持的压缩算法：" + folder.Compression);
        }

        return new CabinetFolderStream(_stream, folder, _dataReserve);
    }

    private static string ReadNullTerminatedName(Stream stream, bool utf)
    {
        var bytes = new List<byte>(32);
        while (bytes.Count < MaxNameLength)
        {
            var value = stream.ReadByte();
            if (value < 0)
            {
                throw new InvalidDataException("CAB 文件名不完整。");
            }

            if (value == 0)
            {
                break;
            }

            bytes.Add((byte)value);
        }

        var raw = bytes.ToArray();
        if (utf)
        {
            return Encoding.UTF8.GetString(raw);
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.Latin1.GetString(raw);
        }
    }

    private static void ReadFully(Stream stream, byte[] buffer, int count)
    {
        var total = 0;
        while (total < count)
        {
            var read = stream.Read(buffer, total, count - total);
            if (read <= 0)
            {
                throw new InvalidDataException("CAB 数据不完整。");
            }

            total += read;
        }
    }

    private sealed class CabinetFolderStream : Stream
    {
        private const int WindowSize = 32768;
        private readonly Stream _stream;
        private readonly int _compression;
        private readonly int _dataReserve;
        private long _nextBlockOffset;
        private int _blocksRemaining;
        private byte[] _block = Array.Empty<byte>();
        private int _blockPosition;
        private readonly byte[] _window = new byte[WindowSize];
        private int _windowLength;
        private long _position;

        public CabinetFolderStream(Stream stream, CabinetFolder folder, int dataReserve)
        {
            _stream = stream;
            _compression = folder.Compression;
            _dataReserve = dataReserve;
            _nextBlockOffset = folder.DataOffset;
            _blocksRemaining = folder.BlockCount;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _position;
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var total = 0;
            while (total < buffer.Length)
            {
                if (_blockPosition >= _block.Length && !LoadNextBlock())
                {
                    break;
                }

                var take = Math.Min(buffer.Length - total, _block.Length - _blockPosition);
                _block.AsSpan(_blockPosition, take).CopyTo(buffer[total..]);
                _blockPosition += take;
                total += take;
                _position += take;
            }

            return total;
        }

        private bool LoadNextBlock()
        {
            if (_blocksRemaining <= 0)
            {
                return false;
            }

            _blocksRemaining--;
            _stream.Position = _nextBlockOffset;
            var header = new byte[8];
            ReadFully(_stream, header, 8);
            var cbData = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(4));
            var cbUncomp = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(6));
            var payload = new byte[cbData];
            ReadFully(_stream, payload, cbData);
            _nextBlockOffset += 8 + cbData + _dataReserve;

            byte[] output;
            if (_compression == CompressionNone)
            {
                if (cbUncomp > cbData)
                {
                    throw new InvalidDataException("CAB 数据块长度异常。");
                }

                output = payload[..cbUncomp];
            }
            else
            {
                output = DecompressMsZip(payload, cbUncomp);
            }

            PushWindow(output);
            _block = output;
            _blockPosition = 0;
            return true;
        }

        private byte[] DecompressMsZip(byte[] payload, int expected)
        {
            if (payload.Length < 2 || payload[0] != (byte)'C' || payload[1] != (byte)'K')
            {
                throw new InvalidDataException("MSZIP 块缺少 CK 标记。");
            }

            var raw = payload.AsSpan(2).ToArray();
            var direct = Inflate(raw, expected);
            if (direct is not null && direct.Length == expected)
            {
                return direct;
            }

            if (_windowLength > 0)
            {
                // MSZIP 每块可引用上一块解压出的 32KB 窗口。.NET 的 DeflateStream 不支持预设字典，
                // 这里把窗口拼成一个 stored block 前置到当前块前，让 inflater 自然获得历史窗口。
                var prefixLength = 5 + _windowLength;
                var combined = new byte[prefixLength + raw.Length];
                combined[0] = 0x00; // BFINAL=0, BTYPE=00 (stored)
                BinaryPrimitives.WriteUInt16LittleEndian(combined.AsSpan(1), (ushort)_windowLength);
                BinaryPrimitives.WriteUInt16LittleEndian(combined.AsSpan(3), (ushort)~_windowLength);
                Buffer.BlockCopy(_window, 0, combined, 5, _windowLength);
                Buffer.BlockCopy(raw, 0, combined, prefixLength, raw.Length);
                var viaDictionary = Inflate(combined, _windowLength + expected);
                if (viaDictionary is not null && viaDictionary.Length == _windowLength + expected)
                {
                    return viaDictionary.AsSpan(_windowLength).ToArray();
                }
            }

            throw new InvalidDataException("MSZIP 数据块解压失败。");
        }

        private void PushWindow(byte[] output)
        {
            if (output.Length >= WindowSize)
            {
                Buffer.BlockCopy(output, output.Length - WindowSize, _window, 0, WindowSize);
                _windowLength = WindowSize;
                return;
            }

            var keep = Math.Min(_windowLength, WindowSize - output.Length);
            if (keep < _windowLength)
            {
                Buffer.BlockCopy(_window, _windowLength - keep, _window, 0, keep);
            }

            Buffer.BlockCopy(output, 0, _window, keep, output.Length);
            _windowLength = keep + output.Length;
        }

        private static byte[]? Inflate(byte[] data, int maxOutput)
        {
            try
            {
                using var input = new MemoryStream(data, writable: false);
                using var deflate = new DeflateStream(input, CompressionMode.Decompress);
                using var output = new MemoryStream(Math.Min(Math.Max(maxOutput, 1024), 1 << 20));
                var buffer = new byte[16384];
                int read;
                while ((read = deflate.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (output.Length + read > maxOutput)
                    {
                        return null;
                    }

                    output.Write(buffer, 0, read);
                }

                return output.ToArray();
            }
            catch (InvalidDataException)
            {
                return null;
            }
            catch (IOException)
            {
                return null;
            }
        }
    }
}
