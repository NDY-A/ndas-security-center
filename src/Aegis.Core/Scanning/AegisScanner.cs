using System.Diagnostics;
using System.Security.Cryptography;
using Aegis.Core.Cloud;
using Aegis.Core.Heuristics;
using Aegis.Core.Infrastructure;
using Aegis.Core.Models;
using Aegis.Core.Signatures;
using Aegis.ML;

namespace Aegis.Core.Scanning;

public sealed class AegisScanner
{
    public const string EngineVersion = "0.1.0";
    private const int HeaderBytes = 512;
    private const int MaliciousThreshold = 90;
    private const int PuaThreshold = 80;
    private const int AttentionThreshold = 70;
    private const int CloudSuspiciousThreshold = 20;
    // 超出 MaxFileSizeBytes 的文件仍做病毒库哈希匹配，但哈希读盘也有硬上限。
    private const long HashMatchMaxFileBytes = 4L * 1024 * 1024 * 1024;

    private readonly ICloudReputationService _cloud;
    private readonly HeuristicEngine _heuristics;

    public AegisScanner(SignatureSnapshot signatures, ICloudReputationService? cloud = null)
    {
        Signatures = signatures;
        _cloud = cloud ?? DisabledCloudReputationService.Instance;
        _heuristics = new HeuristicEngine(signatures);
    }

    public SignatureSnapshot Signatures { get; }

    public ICloudReputationService Cloud => _cloud;

    public async Task<FileScanResult> ScanFileAsync(string path, ScanOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        options ??= ScanOptions.Default;
        var stopwatch = Stopwatch.StartNew();
        var fullPath = Path.GetFullPath(path);
        var fileInfo = new FileInfo(fullPath);
        if (!fileInfo.Exists)
        {
            throw new FileNotFoundException("扫描目标不存在。", fullPath);
        }

        if ((fileInfo.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            return SkippedResult(fullPath, fileInfo.Length, "跳过重解析点/符号链接，避免目录循环。", stopwatch.Elapsed);
        }

        // 超过扫描大小上限的文件只做病毒库哈希匹配，不做启发式/ML。
        var oversized = fileInfo.Length > options.MaxFileSizeBytes;
        if (oversized && fileInfo.Length > HashMatchMaxFileBytes)
        {
            return SkippedResult(fullPath, fileInfo.Length, $"文件超过哈希匹配上限（{FormatBytes(HashMatchMaxFileBytes)}）。", stopwatch.Elapsed);
        }

        var hashed = await HashFileAsync(fullPath, cancellationToken).ConfigureAwait(false);
        var kind = FileKindDetector.Detect(fullPath, hashed.Header);
        if (options.AllowedHashes.Any(hash => string.Equals(hash, hashed.Sha256, StringComparison.OrdinalIgnoreCase)))
        {
            stopwatch.Stop();
            return new FileScanResult
            {
                FilePath = fullPath,
                FileName = Path.GetFileName(fullPath),
                Size = hashed.Size,
                Sha256 = hashed.Sha256,
                Kind = kind,
                Verdict = ThreatVerdict.Clean,
                Score = 0,
                Detections = Array.Empty<Detection>(),
                Notes = new[] { "SHA-256 在白名单中，已跳过检测。" },
                ScanDuration = stopwatch.Elapsed,
                ScannedAt = DateTimeOffset.UtcNow
            };
        }

        if (Signatures.TrustedHashes.ContainsHex(hashed.Sha256))
        {
            stopwatch.Stop();
            return new FileScanResult
            {
                FilePath = fullPath,
                FileName = Path.GetFileName(fullPath),
                Size = hashed.Size,
                Sha256 = hashed.Sha256,
                Kind = kind,
                Verdict = ThreatVerdict.Clean,
                Score = 0,
                Detections = Array.Empty<Detection>(),
                Notes = new[] { "SHA-256 命中微软已知可信文件库，已跳过启发式与云查询。" },
                ScanDuration = stopwatch.Elapsed,
                ScannedAt = DateTimeOffset.UtcNow
            };
        }

        var detections = new List<Detection>();
        var notes = new List<string>();
        IReadOnlyList<NetworkIndicator> indicators = Array.Empty<NetworkIndicator>();
        PeFileInfo? peInfo = null;
        var cloudQueried = false;
        string? cloudError = null;

        if (hashed.Sha256.Equals(KnownTestFiles.EicarSha256, StringComparison.OrdinalIgnoreCase))
        {
            detections.Add(new Detection
            {
                RuleId = "Test.Eicar",
                Name = "Test/EICAR",
                Description = "这是 EICAR 标准反病毒测试文件，不是恶意软件；用于验证哈希、启发式和告警链路。",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.BuiltInTest,
                Evidence = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
            });
        }
        else if (Signatures.TryMatchHash(hashed.Sha256, hashed.Md5, hashed.Sha1, out var knownSignature,
                     out var matchedAlgorithm) && knownSignature is not null)
        {
            var signatureName = string.IsNullOrWhiteSpace(knownSignature.ThreatName)
                ? knownSignature.DisplayLabel
                : knownSignature.ThreatName!;
            detections.Add(new Detection
            {
                RuleId = "Sig.病毒库",
                Name = signatureName,
                Description = $"{matchedAlgorithm} 命中病毒库定义：{signatureName}。",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.Hash,
                Evidence = knownSignature.DisplayLabel
            });
            notes.Add(knownSignature.Notes ?? knownSignature.Label);
        }

        if (Signatures.SpecialPaths.TryMatch(fullPath, out var specialPath) && specialPath is not null)
        {
            detections.Add(new Detection
            {
                RuleId = "Ioc.SpecialPath",
                Name = specialPath.Label ?? "IOC/SpecialPath",
                Description = string.IsNullOrWhiteSpace(specialPath.Comment)
                    ? $"文件位于特殊检察清单中的已知恶意落点或篡改目标路径：{specialPath.Path}"
                    : $"文件位于特殊检察清单中的已知恶意落点或篡改目标路径：{specialPath.Path}。{specialPath.Comment}",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.PathIoc,
                Evidence = specialPath.Path
            });
        }

        if (oversized && detections.Count == 0)
        {
            return SkippedResult(fullPath, fileInfo.Length,
                $"文件超过扫描大小上限（{FormatBytes(options.MaxFileSizeBytes)}），仅完成病毒库哈希匹配，未命中。",
                stopwatch.Elapsed);
        }

        if (detections.Count == 0 && options.RunHeuristics)
        {
            var analysis = await _heuristics.AnalyzeAsync(fullPath, kind, options.YaraHeuristicGateScore,
                cancellationToken).ConfigureAwait(false);
            detections.AddRange(analysis.Detections);
            notes.AddRange(analysis.Notes);
            indicators = analysis.NetworkIndicators;
            peInfo = analysis.PeInfo;
        }

        var localScore = Math.Min(100, detections.Sum(detection => detection.Score));
        var hasDecisiveLocalDetection = localScore >= MaliciousThreshold ||
                                        detections.Any(detection => detection.Source is DetectionSource.Hash or DetectionSource.BuiltInTest or DetectionSource.PathIoc);

        if (options.RunHeuristics &&
            kind == FileKind.PortableExecutable &&
            !hasDecisiveLocalDetection &&
            localScore < MaliciousThreshold)
        {
            ApplyMachineLearning(fullPath, detections, notes);
            localScore = Math.Min(100, detections.Sum(detection => detection.Score));
            hasDecisiveLocalDetection = localScore >= MaliciousThreshold;
        }

        if (options.RunHeuristics &&
            kind == FileKind.Script &&
            !hasDecisiveLocalDetection &&
            localScore < MaliciousThreshold)
        {
            ApplyScriptIntelligence(fullPath, detections, notes);
            localScore = Math.Min(100, detections.Sum(detection => detection.Score));
            hasDecisiveLocalDetection = localScore >= MaliciousThreshold;
        }

        if (!hasDecisiveLocalDetection &&
            options.QueryCloud &&
            _cloud.IsConfigured &&
            ShouldQueryCloud(kind, localScore, options.CloudPolicy))
        {
            cloudQueried = true;
            try
            {
                var cloudResult = await _cloud.QueryFileAsync(hashed.Sha256, hashed.Size, cancellationToken).ConfigureAwait(false);
                if (cloudResult is not null && (cloudResult.IsMalicious || cloudResult.IsSuspicious))
                {
                    var severity = cloudResult.IsMalicious ? ThreatSeverity.Critical : ThreatSeverity.High;
                    detections.Add(new Detection
                    {
                        RuleId = "Cloud.Reputation",
                        Name = cloudResult.ThreatName ?? (cloudResult.IsMalicious ? "Cloud:Malicious" : "Cloud:Suspicious"),
                        Description = "云安全服务基于文件 SHA-256 返回了风险判定；未上传文件内容或本地路径。",
                        Score = cloudResult.Score,
                        Severity = severity,
                        Source = DetectionSource.Cloud,
                        Evidence = cloudResult.IsMalicious ? "云端判定：恶意" : "云端判定：可疑"
                    });
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                cloudError = "云查询失败：" + SafeCloudError(exception);
            }

            if (cloudError is null && !string.IsNullOrWhiteSpace(_cloud.LastError) && detections.Count == 0)
            {
                cloudError = _cloud.LastError;
            }

            if (cloudError is not null)
            {
                notes.Add(cloudError);
            }
        }

        var score = Math.Min(100, detections.Sum(detection => detection.Score));
        var hasStrongDetection = detections.Any(detection =>
            detection.Source is DetectionSource.Hash or DetectionSource.BuiltInTest or DetectionSource.PathIoc ||
            (detection.Source == DetectionSource.Cloud && detection.Score >= MaliciousThreshold));
        var verdict = hasStrongDetection || score >= MaliciousThreshold
            ? ThreatVerdict.Malicious
            : score >= PuaThreshold
                ? ThreatVerdict.Pua
                : score >= AttentionThreshold
                    ? ThreatVerdict.Attention
                    : ThreatVerdict.Clean;

        var orderedDetections = detections
            .OrderByDescending(detection => detection.Severity)
            .ThenByDescending(detection => detection.Score)
            .ToArray();

        var reportThreshold = verdict switch
        {
            ThreatVerdict.Malicious => MaliciousThreshold,
            ThreatVerdict.Pua => PuaThreshold,
            ThreatVerdict.Attention => AttentionThreshold,
            _ => int.MaxValue
        };
        var threatName = orderedDetections.FirstOrDefault(detection => detection.Score >= reportThreshold)?.Name
                         ?? orderedDetections.FirstOrDefault()?.Name;

        stopwatch.Stop();
        return new FileScanResult
        {
            FilePath = fullPath,
            FileName = Path.GetFileName(fullPath),
            Size = hashed.Size,
            Sha256 = hashed.Sha256,
            Kind = kind,
            Verdict = verdict,
            Score = score,
            ThreatName = threatName,
            Detections = orderedDetections,
            Notes = notes.Distinct().Take(20).ToArray(),
            NetworkIndicators = indicators,
            PeInfo = peInfo,
            CloudQueried = cloudQueried,
            CloudError = cloudError,
            ScanDuration = stopwatch.Elapsed,
            ScannedAt = DateTimeOffset.UtcNow
        };
    }

    private static void ApplyMachineLearning(string path, List<Detection> detections, List<string> notes)
    {
        if (!MlEngine.TryScoreBoth(path, out var legacyProbability, out var v4Probability, out var error))
        {
            return;
        }

        // 双引擎：NDAS 旧模型（113 维）与 v4 新引擎（2324 维）各给一个概率，取高者做阈值判定。
        var probability = Math.Max(legacyProbability, v4Probability);
        var scoreText = $"NDAS {FormatProbability(legacyProbability)} / v4 {FormatProbability(v4Probability)}";
        var modelText = $"{MlEngine.ModelVersion}+{MlEngine.ModelVersionV4}";
        var signatureMismatch = detections.Any(detection => detection.RuleId == "Heur.PE.SignatureMismatch");
        if (probability < 0.5f)
        {
            if (signatureMismatch && probability >= 0.2f)
            {
                detections.Add(new Detection
                {
                    RuleId = "Heur.PE.SignedHostTamper",
                    Name = "Heur:PE/SignedHostTamper",
                    Description = $"文件签名校验失败，且机器学习模型给出中等以上风险评分（{probability:P1}），符合白加黑宿主篡改/补丁加载器特征。",
                    Score = 50,
                    Severity = ThreatSeverity.High,
                    Source = DetectionSource.Heuristic,
                    Evidence = $"p={probability:F4} legacy={legacyProbability:F4} v4={v4Probability:F4} signature=invalid"
                });
                notes.Add($"联合信号：签名校验失败 + ML 恶意概率 {probability:P1}。");
            }

            return;
        }

        notes.Add($"PE 静态特征机器学习双引擎评分：恶意概率 {probability:P1}（{scoreText}；{modelText}）。");
        if (signatureMismatch && probability >= 0.2f)
        {
            detections.Add(new Detection
            {
                RuleId = "Heur.PE.SignedHostTamper",
                Name = "Heur:PE/SignedHostTamper",
                Description = $"文件签名校验失败，且机器学习模型给出较高风险评分（{probability:P1}），符合白加黑宿主篡改/补丁加载器特征。",
                Score = 80,
                Severity = ThreatSeverity.High,
                Source = DetectionSource.Heuristic,
                Evidence = $"p={probability:F4} legacy={legacyProbability:F4} v4={v4Probability:F4} signature=invalid"
            });
        }

        if (probability >= 0.90f)
        {
            detections.Add(new Detection
            {
                RuleId = "ML.PE.Model",
                Name = "Trojan:Win32/Generic!ml",
                Description = $"PE 静态特征机器学习模型判定为恶意（恶意概率 {probability:P1}；{scoreText}）。高置信度 ML 结果直接判定恶意，不再参考启发式/YARA 分数。",
                Score = 100,
                Severity = ThreatSeverity.Critical,
                Source = DetectionSource.MachineLearning,
                Evidence = $"p={probability:F4} legacy={legacyProbability:F4} v4={v4Probability:F4} model={modelText}"
            });
        }
        else if (probability >= 0.88f)
        {
            detections.Add(new Detection
            {
                RuleId = "ML.PE.Model",
                Name = "Heur:PE/ML.HighRisk",
                Description = $"PE 静态特征机器学习模型判定为高度可疑（恶意概率 {probability:P1}；{scoreText}）。该信号单独不构成最终判定，会与其他检测叠加。",
                Score = 88,
                Severity = ThreatSeverity.Medium,
                Source = DetectionSource.MachineLearning,
                Evidence = $"p={probability:F4} legacy={legacyProbability:F4} v4={v4Probability:F4} model={modelText}"
            });
        }
        else if (probability >= 0.75f)
        {
            detections.Add(new Detection
            {
                RuleId = "ML.PE.Model",
                Name = "Heur:PE/ML.Suspicious",
                Description = $"PE 静态特征机器学习模型给出较高风险评分（恶意概率 {probability:P1}；{scoreText}）。该信号单独不构成最终判定，会与其他检测叠加。",
                Score = 75,
                Severity = ThreatSeverity.Low,
                Source = DetectionSource.MachineLearning,
                Evidence = $"p={probability:F4} legacy={legacyProbability:F4} v4={v4Probability:F4} model={modelText}"
            });
        }
    }

    private static string FormatProbability(float probability) =>
        probability < 0 ? "n/a" : probability.ToString("P1");

    private static void ApplyScriptIntelligence(string path, List<Detection> detections, List<string> notes)
    {
        FileInfo info;
        try
        {
            info = new FileInfo(path);
        }
        catch (Exception)
        {
            return;
        }

        // The engine mirrors the trainer's 256KB cap; larger scripts are skipped.
        if (!info.Exists || info.Length == 0 || info.Length > 256 * 1024)
        {
            return;
        }

        byte[] data;
        try
        {
            data = File.ReadAllBytes(path);
        }
        catch (Exception)
        {
            return;
        }

        if (!ScriptEngine.TryScoreBytes(data, out var probability, out _))
        {
            return;
        }

        notes.Add($"智能引擎 Lite（脚本专杀）评分：恶意概率 {probability:P1}（{ScriptEngine.ModelVersion}）。");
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

    private static bool ShouldQueryCloud(FileKind kind, int localScore, CloudQueryPolicy policy)
    {
        return policy switch
        {
            CloudQueryPolicy.Never => false,
            CloudQueryPolicy.All => true,
            CloudQueryPolicy.ExecutablesAndScripts => FileKindDetector.SupportsCloudLookup(kind, policy),
            CloudQueryPolicy.SuspiciousOnly => localScore >= CloudSuspiciousThreshold && FileKindDetector.SupportsCloudLookup(kind, CloudQueryPolicy.ExecutablesAndScripts),
            _ => false
        };
    }

    private static async Task<HashedFile> HashFileAsync(string path, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            1024 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        var size = stream.Length;
        var header = new byte[HeaderBytes];
        var headerRead = 0;
        var buffer = new byte[1024 * 1024];
        // SHA-256 / MD5 / SHA-1 在同一个读取循环里并行走完一遍缓冲区，
        // 病毒库中的任一摘要命中都会触发查杀，不需要对文件做第二趟读取。
        using var sha256Hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var md5Hasher = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        using var sha1Hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }

            sha256Hasher.AppendData(buffer, 0, read);
            md5Hasher.AppendData(buffer, 0, read);
            sha1Hasher.AppendData(buffer, 0, read);
            if (headerRead < header.Length)
            {
                var copy = Math.Min(read, header.Length - headerRead);
                Buffer.BlockCopy(buffer, 0, header, headerRead, copy);
                headerRead += copy;
            }
        }

        var sha256 = Convert.ToHexString(sha256Hasher.GetHashAndReset()).ToLowerInvariant();
        var md5 = Convert.ToHexString(md5Hasher.GetHashAndReset()).ToLowerInvariant();
        var sha1 = Convert.ToHexString(sha1Hasher.GetHashAndReset()).ToLowerInvariant();
        return new HashedFile(sha256, md5, sha1, size, header.AsSpan(0, headerRead).ToArray());
    }

    private static FileScanResult SkippedResult(string path, long size, string reason, TimeSpan duration)
    {
        return new FileScanResult
        {
            FilePath = path,
            FileName = Path.GetFileName(path),
            Size = size,
            Sha256 = string.Empty,
            Kind = FileKindDetector.Detect(path, ReadOnlySpan<byte>.Empty),
            Verdict = ThreatVerdict.Skipped,
            Score = 0,
            Detections = Array.Empty<Detection>(),
            Notes = new[] { reason },
            ScanDuration = duration,
            ScannedAt = DateTimeOffset.UtcNow
        };
    }

    private static string SafeCloudError(Exception exception) => exception switch
    {
        HttpRequestException => "无法连接云端",
        TaskCanceledException => "云端超时",
        IOException => "网络 I/O 错误",
        _ => exception.GetType().Name
    };

    private static string FormatBytes(long bytes) => bytes switch
    {
        >= 1024L * 1024 * 1024 => $"{bytes / (1024d * 1024 * 1024):F1} GiB",
        >= 1024 * 1024 => $"{bytes / (1024d * 1024):F1} MiB",
        >= 1024 => $"{bytes / 1024d:F1} KiB",
        _ => bytes + " B"
    };

    private sealed record HashedFile(string Sha256, string Md5, string Sha1, long Size, byte[] Header);
}
