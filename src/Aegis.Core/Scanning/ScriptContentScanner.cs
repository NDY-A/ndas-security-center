using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Aegis.Core.Heuristics;
using Aegis.Core.Models;
using Aegis.Core.Signatures;
using Aegis.ML;

namespace Aegis.Core.Scanning;

public sealed record ScriptContentScanResult(
    bool Detected,
    int Score,
    string? ThreatName,
    IReadOnlyList<Detection> Detections)
{
    public static ScriptContentScanResult Clean { get; } = new(false, 0, null, Array.Empty<Detection>());
}

/// <summary>
/// AMSI 解码后脚本内容的内存扫描（无文件路径）：哈希库、脚本文本规则、网络 IOC 与脚本专杀 ML。
/// 与 AegisScanner 的脚本判定口径保持一致，供服务端 AMSI 管道同步调用（必须快）。
/// </summary>
public static class ScriptContentScanner
{
    private const int MaliciousThreshold = 90;
    private const int MaxTextChars = 400_000;
    private const int MaxScriptMlBytes = 256 * 1024;
    private const int MaxFindings = 18;

    public static ScriptContentScanResult Scan(byte[] content, SignatureSnapshot? signatures,
        IReadOnlyCollection<string>? allowedHashes = null, CancellationToken cancellationToken = default)
    {
        if (content.Length == 0)
        {
            return ScriptContentScanResult.Clean;
        }

        var detections = new List<Detection>();
        var sha256 = Convert.ToHexString(SHA256.HashData(content)).ToLowerInvariant();

        if (allowedHashes is not null &&
            allowedHashes.Any(hash => string.Equals(hash, sha256, StringComparison.OrdinalIgnoreCase)))
        {
            return ScriptContentScanResult.Clean;
        }

        var md5 = Convert.ToHexString(MD5.HashData(content)).ToLowerInvariant();
        var sha1 = Convert.ToHexString(SHA1.HashData(content)).ToLowerInvariant();
        if (signatures is not null &&
            signatures.TryMatchHash(sha256, md5, sha1, out var signature, out var matchedAlgorithm) &&
            signature is not null)
        {
            var name = string.IsNullOrWhiteSpace(signature.ThreatName)
                ? signature.DisplayLabel
                : signature.ThreatName!;
            detections.Add(new Detection
            {
                RuleId = "Sig.病毒库",
                Name = name,
                Description = $"{matchedAlgorithm} 命中病毒库定义：{name}（AMSI 脚本内容）。",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.Hash,
                Evidence = signature.DisplayLabel
            });
        }

        var text = DecodeText(content);
        if (text.Length > MaxTextChars)
        {
            text = text[..MaxTextChars];
        }

        foreach (var rule in TextIndicatorRules.All)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (detections.Count >= MaxFindings)
            {
                break;
            }

            if (rule.Kinds is not null &&
                !rule.Kinds.Contains(FileKind.Script) &&
                !rule.Kinds.Contains(FileKind.MacroDocument))
            {
                continue;
            }

            Match match;
            try
            {
                match = rule.Pattern.Match(text);
            }
            catch (RegexMatchTimeoutException)
            {
                continue;
            }

            if (!match.Success)
            {
                continue;
            }

            detections.Add(new Detection
            {
                RuleId = rule.Id,
                Name = rule.Name,
                Description = rule.Description,
                Score = rule.Score,
                Severity = rule.Severity,
                Source = DetectionSource.Heuristic,
                Evidence = SanitizeEvidence(match.Value)
            });
        }

        if (signatures is not null)
        {
            var indicators = NetworkIndicatorExtractor.Extract(text, signatures.Domains, signatures.IpAddresses);
            if (indicators.Count > 0)
            {
                var domainCount = indicators.Count(x => x.Kind == IndicatorKind.Domain);
                var ipCount = indicators.Count - domainCount;
                var networkScore = Math.Min(75, domainCount * 30 + ipCount * 25);
                detections.Add(new Detection
                {
                    RuleId = "Heur.Network.KnownC2",
                    Name = "IOC:Win32/Blocklist",
                    Description = "文件内容包含恶意出站阻断清单中的域名或 IP，常见于下载器、RAT 或钓鱼落地页。",
                    Score = networkScore,
                    Severity = networkScore >= 25 ? ThreatSeverity.High : ThreatSeverity.Medium,
                    Source = DetectionSource.Heuristic,
                    Evidence = string.Join(", ", indicators.Select(x => x.Value).Distinct().Take(5))
                });
            }
        }

        var mlBytes = Encoding.UTF8.GetBytes(text.Length <= MaxScriptMlBytes ? text : text[..MaxScriptMlBytes]);
        if (mlBytes.Length <= MaxScriptMlBytes &&
            ScriptEngine.TryScoreBytes(mlBytes, out var probability, out _))
        {
            if (probability >= 0.8f)
            {
                detections.Add(new Detection
                {
                    RuleId = "ML.Script.Model",
                    Name = "Heur:Script/Lite.HighRisk",
                    Description = $"智能引擎 Lite（脚本专杀）判定为高度可疑脚本（恶意概率 {probability:P1}）。该信号单独不构成最终判定，会与其他检测叠加。",
                    Score = 85,
                    Severity = ThreatSeverity.Medium,
                    Source = DetectionSource.MachineLearning,
                    Evidence = $"p={probability:F4} model={ScriptEngine.ModelVersion}"
                });
            }
            else if (probability >= 0.5f)
            {
                detections.Add(new Detection
                {
                    RuleId = "ML.Script.Model",
                    Name = "Heur:Script/Lite.Suspicious",
                    Description = $"智能引擎 Lite（脚本专杀）给出较高风险评分（恶意概率 {probability:P1}）。该信号单独不构成最终判定，会与其他检测叠加。",
                    Score = 72,
                    Severity = ThreatSeverity.Low,
                    Source = DetectionSource.MachineLearning,
                    Evidence = $"p={probability:F4} model={ScriptEngine.ModelVersion}"
                });
            }
        }

        var score = Math.Min(100, detections.Sum(detection => detection.Score));
        var detected = score >= MaliciousThreshold ||
                       detections.Any(detection => detection.Source == DetectionSource.Hash);
        var ordered = detections
            .OrderByDescending(detection => detection.Severity)
            .ThenByDescending(detection => detection.Score)
            .ToArray();
        var threatName = ordered.FirstOrDefault(detection => detection.Score >= MaliciousThreshold)?.Name
                         ?? ordered.FirstOrDefault()?.Name;
        return new ScriptContentScanResult(detected, score, threatName, ordered);
    }

    private static string DecodeText(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return new UTF8Encoding(false, false).GetString(bytes, 3, bytes.Length - 3);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        // 无 BOM 的 UTF-16LE：PowerShell 经 AMSI 送来的脚本内容就是这种形态。
        if (bytes.Length >= 2 && (bytes.Length & 1) == 0)
        {
            var samples = Math.Min(bytes.Length / 2, 512);
            var zeroHigh = 0;
            for (var index = 0; index < samples; index++)
            {
                if (bytes[index * 2 + 1] == 0)
                {
                    zeroHigh++;
                }
            }

            if (zeroHigh > samples / 4)
            {
                return Encoding.Unicode.GetString(bytes);
            }
        }

        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.Latin1.GetString(bytes);
        }
    }

    private static string SanitizeEvidence(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(Math.Min(value.Length, 180));
        foreach (var character in value)
        {
            if (builder.Length >= 180)
            {
                break;
            }

            builder.Append(char.IsControl(character) ? ' ' : character);
        }

        return builder.ToString().Trim();
    }
}
