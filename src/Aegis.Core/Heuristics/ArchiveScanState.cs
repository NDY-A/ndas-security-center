using System.Text;
using Aegis.Core.Models;
using Aegis.Core.Signatures;

namespace Aegis.Core.Heuristics;

/// <summary>
/// ZIP / MSI / CAB 递归解包检查共用的状态：条目计数、哈希命中、可执行条目与网络 IOC。
/// 嵌套归档共用同一个 state，上限全局生效。
/// </summary>
internal sealed class ArchiveScanState
{
    public const int DefaultMaxEntries = 4000;
    public const long DefaultMaxEntryBytes = 8L * 1024 * 1024;
    public const long DefaultMaxHashEntryBytes = 256L * 1024 * 1024;
    public const long DefaultMaxTotalDecompressed = 512L * 1024 * 1024;
    public const int MaxDepth = 2;
    private const int MaxIndicatorScanBytes = 256 * 1024;
    private const int MaxIndicators = 24;

    public ArchiveScanState(SignatureSnapshot signatures) => Signatures = signatures;

    public SignatureSnapshot Signatures { get; }
    public int MaxEntries { get; init; } = DefaultMaxEntries;
    public long MaxEntryBytes { get; init; } = DefaultMaxEntryBytes;
    public long MaxHashEntryBytes { get; init; } = DefaultMaxHashEntryBytes;
    public long MaxTotalDecompressed { get; init; } = DefaultMaxTotalDecompressed;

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
    public List<NetworkIndicator> Indicators { get; } = new();
    public List<string> ExtraNotes { get; } = new();

    private readonly HashSet<string> _indicatorKeys = new(StringComparer.OrdinalIgnoreCase);

    public sealed class ClassRuleHit
    {
        public int Count { get; set; }
        public List<string> SampleEntries { get; } = new();
    }

    public bool LimitReached => EntriesInspected >= MaxEntries || TotalBytes >= MaxTotalDecompressed;

    public void AddExecutableEntry(string displayName)
    {
        ExecutableEntryCount++;
        if (ExecutableEntryNames.Count < 5)
        {
            ExecutableEntryNames.Add(displayName);
        }
    }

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

    public void TryMatchEntryHash(ArchiveEntryReadResult entry, string displayName)
    {
        if (HashMatched || string.IsNullOrEmpty(entry.Sha256))
        {
            return;
        }

        if (!Signatures.TryMatchHash(entry.Sha256, entry.Md5, entry.Sha1, out var signature, out _) ||
            signature is null)
        {
            return;
        }

        HashMatched = true;
        HashThreatName = string.IsNullOrWhiteSpace(signature.ThreatName)
            ? signature.DisplayLabel
            : signature.ThreatName;
        HashEvidence = displayName + " (" + signature.DisplayLabel + ")";
    }

    public void AddIndicators(IReadOnlyList<NetworkIndicator> found)
    {
        foreach (var indicator in found)
        {
            if (Indicators.Count >= MaxIndicators)
            {
                return;
            }

            if (_indicatorKeys.Add(indicator.Kind + ":" + indicator.Value))
            {
                Indicators.Add(indicator);
            }
        }
    }

    public void ScanIndicators(ReadOnlySpan<byte> content)
    {
        if (content.Length == 0 || (Signatures.Domains.Count == 0 && Signatures.IpAddresses.Count == 0))
        {
            return;
        }

        var text = Encoding.Latin1.GetString(content[..Math.Min(content.Length, MaxIndicatorScanBytes)]);
        AddIndicators(NetworkIndicatorExtractor.Extract(text, Signatures.Domains, Signatures.IpAddresses));
    }

    public List<Detection> BuildCommonFindings()
    {
        var findings = new List<Detection>();

        if (HashMatched && !string.IsNullOrWhiteSpace(HashThreatName))
        {
            findings.Add(new Detection
            {
                RuleId = "Sig.病毒库.ArchiveEntry",
                Name = HashThreatName!,
                Description = $"归档内嵌文件命中病毒库定义：{HashThreatName}。",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.Hash,
                Evidence = HashEvidence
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

    public List<string> BuildNotes(string subject)
    {
        var notes = new List<string>();
        notes.Add($"{subject} 递归检查 {EntriesInspected} 个条目（解压 {TotalBytes / 1024} KB）。");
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

        notes.AddRange(ExtraNotes);
        return notes;
    }
}
