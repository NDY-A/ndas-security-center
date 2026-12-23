using System.Buffers.Binary;
using System.Text;

namespace Aegis.Core.Heuristics;

internal sealed class CompoundFileStream
{
    public CompoundFileStream(string name, long length, uint startSector)
    {
        Name = name;
        Length = length;
        StartSector = startSector;
    }

    public string Name { get; }
    public long Length { get; }
    internal uint StartSector { get; }
}

/// <summary>
/// 最小化 OLE2 复合文档（CFB）只读解析器：枚举流条目并按需提供流内容，供 MSI 归档检查使用。
/// </summary>
internal sealed class CompoundFile
{
    public const int HeaderLength = 512;
    private const uint EndOfChain = 0xFFFFFFFE;
    private const uint FreeSector = 0xFFFFFFFF;
    private const uint NoStream = 0xFFFFFFFF;
    private const int DirectoryEntryLength = 128;
    private const int MiniStreamCutoff = 4096;
    private const int MiniSectorSize = 64;
    private const long MaxDirectoryBytes = 64L * 1024 * 1024;
    private const long MaxMiniStreamBytes = 64L * 1024 * 1024;

    private readonly Stream _stream;
    private readonly long _streamLength;
    private readonly int _sectorSize;
    private readonly uint[] _fat;
    private readonly uint[] _miniFat;
    private readonly byte[] _miniStream;

    private CompoundFile(Stream stream, long streamLength, int sectorSize, uint[] fat, uint[] miniFat,
        byte[] miniStream, List<CompoundFileStream> streams)
    {
        _stream = stream;
        _streamLength = streamLength;
        _sectorSize = sectorSize;
        _fat = fat;
        _miniFat = miniFat;
        _miniStream = miniStream;
        Streams = streams;
    }

    public IReadOnlyList<CompoundFileStream> Streams { get; }

    public static bool LooksLikeCompoundFile(ReadOnlySpan<byte> header) =>
        header.Length >= 8 &&
        header[0] == 0xD0 && header[1] == 0xCF && header[2] == 0x11 && header[3] == 0xE0 &&
        header[4] == 0xA1 && header[5] == 0xB1 && header[6] == 0x1A && header[7] == 0xE1;

    public static CompoundFile Open(Stream stream)
    {
        if (!stream.CanSeek)
        {
            throw new ArgumentException("复合文档流必须可定位。", nameof(stream));
        }

        var length = stream.Length;
        if (length < HeaderLength)
        {
            throw new InvalidDataException("复合文档过短。");
        }

        var header = new byte[HeaderLength];
        stream.Position = 0;
        ReadExactly(stream, header);

        if (!LooksLikeCompoundFile(header))
        {
            throw new InvalidDataException("不是 OLE2 复合文档。");
        }

        if (BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(0x1C)) != 0xFFFE)
        {
            throw new InvalidDataException("复合文档字节序字段异常。");
        }

        var sectorShift = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(0x1E));
        var miniSectorShift = BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(0x20));
        if ((sectorShift != 9 && sectorShift != 12) || miniSectorShift != 6)
        {
            throw new InvalidDataException("复合文档扇区大小异常。");
        }

        var sectorSize = 1 << sectorShift;
        var fatSectorCount = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x2C));
        var firstDirectorySector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x30));
        var firstMiniFatSector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x3C));
        var miniFatSectorCount = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x40));
        var firstDifatSector = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x44));
        var difatSectorCount = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x48));

        var fatSectors = new List<uint>();
        for (var i = 0; i < 109; i++)
        {
            var entry = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(0x4C + i * 4));
            if (entry != FreeSector && entry != EndOfChain)
            {
                fatSectors.Add(entry);
            }
        }

        var difatSector = firstDifatSector;
        for (uint i = 0; i < difatSectorCount && difatSector != EndOfChain && difatSector != FreeSector; i++)
        {
            var buffer = new byte[sectorSize];
            if (!TryReadSector(stream, length, sectorSize, difatSector, buffer))
            {
                throw new InvalidDataException("复合文档 DIFAT 扇区越界。");
            }

            var entriesPerSector = sectorSize / 4;
            for (var j = 0; j < entriesPerSector - 1; j++)
            {
                var entry = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(j * 4));
                if (entry != FreeSector && entry != EndOfChain)
                {
                    fatSectors.Add(entry);
                }
            }

            difatSector = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan((entriesPerSector - 1) * 4));
        }

        if (fatSectorCount > 0 && fatSectors.Count > fatSectorCount)
        {
            fatSectors.RemoveRange((int)fatSectorCount, fatSectors.Count - (int)fatSectorCount);
        }

        if (fatSectors.Count == 0)
        {
            throw new InvalidDataException("复合文档缺少 FAT。");
        }

        var entriesPerFatSector = sectorSize / 4;
        var fat = new uint[fatSectors.Count * entriesPerFatSector];
        var sectorBuffer = new byte[sectorSize];
        for (var i = 0; i < fatSectors.Count; i++)
        {
            if (!TryReadSector(stream, length, sectorSize, fatSectors[i], sectorBuffer))
            {
                throw new InvalidDataException("复合文档 FAT 扇区越界。");
            }

            for (var j = 0; j < entriesPerFatSector; j++)
            {
                fat[i * entriesPerFatSector + j] = BinaryPrimitives.ReadUInt32LittleEndian(sectorBuffer.AsSpan(j * 4));
            }
        }

        var directoryBytes = ReadChain(stream, length, sectorSize, fat, firstDirectorySector, MaxDirectoryBytes);
        var streams = new List<CompoundFileStream>();
        uint rootStart = NoStream;
        long rootSize = 0;
        for (var position = 0; position + DirectoryEntryLength <= directoryBytes.Length; position += DirectoryEntryLength)
        {
            var entry = directoryBytes.AsSpan(position, DirectoryEntryLength);
            var type = entry[0x42];
            if (type == 0)
            {
                continue;
            }

            var nameLength = BinaryPrimitives.ReadUInt16LittleEndian(entry[0x40..]);
            var name = nameLength >= 2 && nameLength <= 64
                ? Encoding.Unicode.GetString(entry[..(nameLength - 2)])
                : string.Empty;
            var startSector = BinaryPrimitives.ReadUInt32LittleEndian(entry[0x74..]);
            long size = (long)BinaryPrimitives.ReadUInt64LittleEndian(entry[0x78..]);
            if (sectorShift == 9)
            {
                // v3 目录条目的流大小只取低 32 位。
                size = (uint)size;
            }

            switch (type)
            {
                case 5:
                    rootStart = startSector;
                    rootSize = size;
                    break;
                case 2:
                    streams.Add(new CompoundFileStream(name, size, startSector));
                    break;
            }
        }

        var miniFat = Array.Empty<uint>();
        if (miniFatSectorCount > 0 && firstMiniFatSector != EndOfChain && firstMiniFatSector != FreeSector)
        {
            var miniFatBytes = ReadChain(stream, length, sectorSize, fat, firstMiniFatSector,
                Math.Min((long)miniFatSectorCount * sectorSize, MaxMiniStreamBytes));
            miniFat = new uint[miniFatBytes.Length / 4];
            for (var i = 0; i < miniFat.Length; i++)
            {
                miniFat[i] = BinaryPrimitives.ReadUInt32LittleEndian(miniFatBytes.AsSpan(i * 4));
            }
        }

        var miniStream = Array.Empty<byte>();
        if (rootSize > 0 && rootSize <= MaxMiniStreamBytes && rootStart != NoStream)
        {
            miniStream = ReadChain(stream, length, sectorSize, fat, rootStart, rootSize);
        }

        return new CompoundFile(stream, length, sectorSize, fat, miniFat, miniStream, streams);
    }

    public Stream OpenStream(CompoundFileStream entry)
    {
        if (entry.Length <= 0)
        {
            return new MemoryStream(Array.Empty<byte>(), writable: false);
        }

        if (entry.Length < MiniStreamCutoff)
        {
            return new MemoryStream(ReadMiniChain(entry.StartSector, entry.Length), writable: false);
        }

        return new SectorChainStream(this, BuildChain(entry.StartSector, entry.Length), entry.Length);
    }

    private uint[] BuildChain(uint startSector, long length)
    {
        var sectorsNeeded = (length + _sectorSize - 1) / _sectorSize;
        var list = new List<uint>((int)Math.Min(sectorsNeeded, 1_000_000));
        var sector = startSector;
        var hops = 0;
        while (sector != EndOfChain && sector != FreeSector && sector < (uint)_fat.Length &&
               list.Count < sectorsNeeded)
        {
            list.Add(sector);
            sector = _fat[sector];
            if (++hops > _fat.Length)
            {
                break;
            }
        }

        return list.ToArray();
    }

    private byte[] ReadMiniChain(uint startSector, long length)
    {
        if (_miniStream.Length == 0)
        {
            return Array.Empty<byte>();
        }

        using var output = new MemoryStream((int)Math.Min(length, 1024 * 1024));
        var mini = startSector;
        long remaining = length;
        var hops = 0;
        while (remaining > 0 && mini < (uint)_miniFat.Length && mini != EndOfChain && mini != FreeSector)
        {
            var offset = (long)mini * MiniSectorSize;
            if (offset >= _miniStream.Length)
            {
                break;
            }

            var take = (int)Math.Min(Math.Min(MiniSectorSize, remaining), _miniStream.Length - offset);
            output.Write(_miniStream, (int)offset, take);
            remaining -= take;
            mini = _miniFat[mini];
            if (++hops > _miniFat.Length)
            {
                break;
            }
        }

        return output.ToArray();
    }

    private static byte[] ReadChain(Stream stream, long streamLength, int sectorSize, uint[] fat,
        uint startSector, long maxBytes)
    {
        using var output = new MemoryStream();
        var buffer = new byte[sectorSize];
        var sector = startSector;
        var hops = 0;
        while (sector != EndOfChain && sector != FreeSector && sector < (uint)fat.Length)
        {
            if (!TryReadSector(stream, streamLength, sectorSize, sector, buffer))
            {
                break;
            }

            var take = (int)Math.Min(sectorSize, maxBytes - output.Length);
            if (take <= 0)
            {
                break;
            }

            output.Write(buffer, 0, take);
            if (output.Length >= maxBytes)
            {
                break;
            }

            sector = fat[sector];
            if (++hops > fat.Length)
            {
                break;
            }
        }

        return output.ToArray();
    }

    private static bool TryReadSector(Stream stream, long streamLength, int sectorSize, uint sector, byte[] buffer)
    {
        var offset = ((long)sector + 1) * sectorSize;
        if (offset < 0 || offset >= streamLength)
        {
            return false;
        }

        stream.Position = offset;
        var total = 0;
        while (total < sectorSize)
        {
            var read = stream.Read(buffer, total, sectorSize - total);
            if (read <= 0)
            {
                break;
            }

            total += read;
        }

        if (total < sectorSize)
        {
            Array.Clear(buffer, total, sectorSize - total);
        }

        return true;
    }

    private static void ReadExactly(Stream stream, byte[] buffer)
    {
        var total = 0;
        while (total < buffer.Length)
        {
            var read = stream.Read(buffer, total, buffer.Length - total);
            if (read <= 0)
            {
                throw new InvalidDataException("复合文档头读取不完整。");
            }

            total += read;
        }
    }

    private sealed class SectorChainStream : Stream
    {
        private readonly CompoundFile _owner;
        private readonly uint[] _sectors;
        private readonly long _length;
        private long _position;

        public SectorChainStream(CompoundFile owner, uint[] sectors, long length)
        {
            _owner = owner;
            _sectors = sectors;
            _length = length;
        }

        public override bool CanRead => true;
        public override bool CanSeek => true;
        public override bool CanWrite => false;
        public override long Length => _length;

        public override long Position
        {
            get => _position;
            set => _position = Math.Clamp(value, 0, _length);
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            var total = 0;
            while (total < buffer.Length && _position < _length)
            {
                var sectorIndex = (int)(_position / _owner._sectorSize);
                if (sectorIndex >= _sectors.Length)
                {
                    break;
                }

                var inSector = (int)(_position % _owner._sectorSize);
                var offset = ((long)_sectors[sectorIndex] + 1) * _owner._sectorSize + inSector;
                if (offset >= _owner._streamLength)
                {
                    break;
                }

                var take = (int)Math.Min(Math.Min(buffer.Length - total, _owner._sectorSize - inSector),
                    _length - _position);
                _owner._stream.Position = offset;
                var read = _owner._stream.Read(buffer.Slice(total, take));
                if (read <= 0)
                {
                    break;
                }

                total += read;
                _position += read;
                if (read < take)
                {
                    break;
                }
            }

            return total;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            var target = origin switch
            {
                SeekOrigin.Begin => offset,
                SeekOrigin.Current => _position + offset,
                SeekOrigin.End => _length + offset,
                _ => throw new ArgumentOutOfRangeException(nameof(origin))
            };
            _position = Math.Clamp(target, 0, _length);
            return _position;
        }

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
