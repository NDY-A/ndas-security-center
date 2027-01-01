using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Aegis.Core.Models;

namespace Aegis.Hips;

/// <summary>
/// 把实时防护日志（HIPS 事件）里的报毒事件投影成扫描发现，
/// 让它们直接显示在扫描结果区并复用隔离 / 删除 / 允许操作。
/// </summary>
public static class HipsFindingProjection
{
    private const long MaxHashBytes = 256L * 1024 * 1024;
    private static readonly object HashCacheLock = new();
    private static readonly Dictionary<string, (long Length, DateTime ModifiedUtc, string Sha256)> HashCache =
        new(StringComparer.OrdinalIgnoreCase);
    private static readonly Regex ScoreRegex = new(@"评分\s*(\d+)", RegexOptions.Compiled);

    private static readonly HashSet<string> DetectionRuleIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "HIPS.REALTIME.SCAN",
        "HIPS.IDLE.SCAN",
        "HIPS.CONTINUOUS.SCAN",
        "HIPS.PROC.TOOL",
        "HIPS.PROC.MODULE",
        "HIPS.IOC.SPECIAL_PATH",
        "HIPS.SANDBOX.RESULT",
        "HIPS.CONTAINMENT.THREAT",
        "HIPS.INVESTIGATION.REMEDIATED",
        "HIPS.INVESTIGATION.PROPOSED"
    };

    // 这些事件的 High 对应扫描器的 PUA 判决；IOA/PROC 等行为类事件的 High 只算可疑。
    private static readonly HashSet<string> ScannerVerdictRuleIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "HIPS.REALTIME.SCAN",
        "HIPS.IDLE.SCAN",
        "HIPS.CONTINUOUS.SCAN",
        "HIPS.SANDBOX.RESULT"
    };

    public static IReadOnlyList<FileScanResult> FromEvents(IEnumerable<HipsEvent> events)
    {
        var findings = new List<FileScanResult>();
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hipsEvent in events.OrderByDescending(item => item.Timestamp))
        {
            var finding = TryCreate(hipsEvent);
            if (finding is null || !seenPaths.Add(finding.FilePath))
            {
                continue;
            }

            findings.Add(finding);
        }

        return findings;
    }

    public static FileScanResult? TryCreate(HipsEvent hipsEvent)
    {
        if (!IsDetectionEvent(hipsEvent) || !TryResolveFilePath(hipsEvent, out var path))
        {
            return null;
        }

        var score = ParseScore(hipsEvent.Detail);
        long size = 0;
        try
        {
            var info = new FileInfo(path);
            if (info.Exists)
            {
                size = info.Length;
            }
        }
        catch
        {
            // 被服务锁定的文件可能读不到元数据，按 0 处理。
        }

        return new FileScanResult
        {
            FilePath = path,
            FileName = Path.GetFileName(path),
            Size = size,
            Sha256 = TryGetSha256(path),
            Kind = FileKind.Unknown,
            Verdict = VerdictFor(hipsEvent),
            Score = score,
            ThreatName = null,
            Detections = new[]
            {
                new Detection
                {
                    RuleId = hipsEvent.RuleId,
                    Name = hipsEvent.Title,
                    Description = hipsEvent.Detail,
                    Score = score,
                    Severity = SeverityFor(hipsEvent.Severity),
                    Source = DetectionSource.Heuristic
                }
            },
            Notes = Array.Empty<string>(),
            ScanDuration = TimeSpan.Zero,
            ScannedAt = hipsEvent.Timestamp
        };
    }

    /// <summary>文件当前可读时计算 SHA-256（按 路径+大小+修改时间 缓存）；读不到（被锁定等）返回空串。</summary>
    public static string TryGetSha256(string path)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                return string.Empty;
            }

            long length;
            DateTime modifiedUtc;
            try
            {
                length = info.Length;
                modifiedUtc = info.LastWriteTimeUtc;
            }
            catch
            {
                return string.Empty;
            }

            if (length <= 0 || length > MaxHashBytes)
            {
                return string.Empty;
            }

            lock (HashCacheLock)
            {
                if (HashCache.TryGetValue(path, out var cached) &&
                    cached.Length == length && cached.ModifiedUtc == modifiedUtc)
                {
                    return cached.Sha256;
                }
            }

            string sha256;
            using (var stream = File.OpenRead(path))
            {
                sha256 = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            }

            lock (HashCacheLock)
            {
                HashCache[path] = (length, modifiedUtc, sha256);
            }

            return sha256;
        }
        catch
        {
            return string.Empty;
        }
    }

    private static bool IsDetectionEvent(HipsEvent hipsEvent)
    {
        if (hipsEvent.Severity < HipsSeverity.Medium)
        {
            return false;
        }

        return DetectionRuleIds.Contains(hipsEvent.RuleId) ||
               hipsEvent.RuleId.StartsWith("HIPS.IOA.", StringComparison.OrdinalIgnoreCase);
    }

    private static bool TryResolveFilePath(HipsEvent hipsEvent, out string path)
    {
        // 模块注入 / 特殊路径事件里 Target 才是可疑文件本身，其余事件优先取进程映像。
        // IOA 的 DLL 侧载/注入命中（Sysmon EID7）证据里带 imageLoaded：真正的可疑文件是那个 DLL，不是宿主进程。
        if (hipsEvent.RuleId.StartsWith("HIPS.IOA.", StringComparison.OrdinalIgnoreCase) &&
            TryExtractEvidencePath(hipsEvent.Detail, "imageLoaded", out var imageLoaded))
        {
            path = imageLoaded;
        }
        else
        {
            // 模块注入 / 特殊路径事件里 Target 才是可疑文件本身，其余事件优先取进程映像。
            var useTargetFirst = hipsEvent.RuleId.Equals("HIPS.PROC.MODULE", StringComparison.OrdinalIgnoreCase) ||
                                 hipsEvent.RuleId.Equals("HIPS.IOC.SPECIAL_PATH", StringComparison.OrdinalIgnoreCase);
            path = useTargetFirst
                ? hipsEvent.Target ?? string.Empty
                : !string.IsNullOrWhiteSpace(hipsEvent.ProcessPath)
                    ? hipsEvent.ProcessPath!
                    : hipsEvent.Target ?? string.Empty;
        }

        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
        {
            return false;
        }

        try
        {
            if (Directory.Exists(path))
            {
                return false;
            }
        }
        catch
        {
            // 元数据读不到时按文件处理。
        }

        return true;
    }

    private static bool TryExtractEvidencePath(string detail, string field, out string path)
    {
        path = string.Empty;
        if (string.IsNullOrEmpty(detail))
        {
            return false;
        }

        var marker = field + "=";
        var index = detail.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return false;
        }

        var start = index + marker.Length;
        var end = detail.IndexOf(" | ", start, StringComparison.Ordinal);
        var raw = (end < 0 ? detail[start..] : detail[start..end]).Trim().Trim('"');
        if (raw.Length == 0 || !Path.IsPathFullyQualified(raw))
        {
            return false;
        }

        path = raw;
        return true;
    }

    private static ThreatVerdict VerdictFor(HipsEvent hipsEvent) => hipsEvent.Severity switch
    {
        HipsSeverity.Critical => ThreatVerdict.Malicious,
        HipsSeverity.High => ScannerVerdictRuleIds.Contains(hipsEvent.RuleId)
            ? ThreatVerdict.Pua
            : ThreatVerdict.Suspicious,
        HipsSeverity.Medium => ThreatVerdict.Attention,
        _ => ThreatVerdict.Suspicious
    };

    private static ThreatSeverity SeverityFor(HipsSeverity severity) => severity switch
    {
        HipsSeverity.Critical => ThreatSeverity.Critical,
        HipsSeverity.High => ThreatSeverity.High,
        HipsSeverity.Medium => ThreatSeverity.Medium,
        _ => ThreatSeverity.Low
    };

    private static int ParseScore(string detail)
    {
        if (string.IsNullOrEmpty(detail))
        {
            return 0;
        }

        var match = ScoreRegex.Match(detail);
        return match.Success && int.TryParse(match.Groups[1].Value, out var score) ? score : 0;
    }
}
