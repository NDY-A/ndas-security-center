using System.Security.Cryptography;
using Aegis.Core.Models;
using Aegis.Hips;

var passed = 0;
var failed = 0;

void Check(string name, bool ok)
{
    if (ok)
    {
        passed++;
        Console.WriteLine($"PASS {name}");
    }
    else
    {
        failed++;
        Console.WriteLine($"FAIL {name}");
    }
}

var temp = Path.Combine(Path.GetTempPath(), "hips-finding-smoke-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(temp);
var sample = Path.Combine(temp, "evil.exe");
File.WriteAllText(sample, "smoke-sample");
var sampleSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(sample))).ToLowerInvariant();
var tempDir = Path.Combine(temp, "evil-dir");
Directory.CreateDirectory(tempDir);

var now = DateTimeOffset.Now;

HipsEvent Ev(string ruleId, HipsSeverity severity, string? processPath = null, string? target = null,
    string detail = "", string title = "标题", DateTimeOffset? at = null) =>
    new(at ?? now, ruleId, title, detail, severity, processPath, null, target);

try
{
    // 实时扫描报毒 → 恶意 + 解析评分
    var realtime = HipsFindingProjection.TryCreate(Ev("HIPS.REALTIME.SCAN", HipsSeverity.Critical,
        processPath: sample, target: sample,
        detail: "evil.exe · Trojan.Win32.Smoke（评分 91），已锁定（拒绝用户访问 + 独占占用）"));
    Check("realtime critical -> malicious", realtime is { Verdict: ThreatVerdict.Malicious });
    Check("realtime parses score", realtime is { Score: 91 });
    Check("realtime keeps path", realtime?.FilePath == sample);
    Check("realtime sha256 computed", realtime?.Sha256 == sampleSha);
    Check("realtime detection metadata", realtime is not null &&
        realtime.Detections.Count == 1 &&
        realtime.Detections[0].RuleId == "HIPS.REALTIME.SCAN" &&
        realtime.Detections[0].Name == "标题");

    // 扫描器 High → PUA
    var pua = HipsFindingProjection.TryCreate(Ev("HIPS.REALTIME.SCAN", HipsSeverity.High, processPath: sample));
    Check("realtime high -> pua", pua is { Verdict: ThreatVerdict.Pua });

    // 闲时/连续扫描也算报毒
    Check("idle scan included",
        HipsFindingProjection.TryCreate(Ev("HIPS.IDLE.SCAN", HipsSeverity.Critical, processPath: sample)) is not null);
    Check("continuous scan included",
        HipsFindingProjection.TryCreate(Ev("HIPS.CONTINUOUS.SCAN", HipsSeverity.Critical, processPath: sample)) is not null);

    // IOA 行为命中：高=可疑、中=重点关注、低=不显示
    var ioaHigh = HipsFindingProjection.TryCreate(Ev("HIPS.IOA.process-tamper", HipsSeverity.High, processPath: sample,
        detail: "进程篡改：Sysmon 检测到进程篡改。｜EID 25"));
    Check("ioa high -> suspicious", ioaHigh is { Verdict: ThreatVerdict.Suspicious });
    Check("ioa high no score -> 0", ioaHigh is { Score: 0 });
    Check("ioa medium -> attention",
        HipsFindingProjection.TryCreate(Ev("HIPS.IOA.bitsadmin-download", HipsSeverity.Medium, processPath: sample))
            is { Verdict: ThreatVerdict.Attention });
    Check("ioa low excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.IOA.ps-hidden-window", HipsSeverity.Low, processPath: sample)) is null);

    // IOA 没有映像路径（只有 PID）→ 不产生发现
    Check("ioa pid-only excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.IOA.ps-encoded-command", HipsSeverity.High, target: "27328")) is null);

    // IOA EID7 DLL 侧载：证据里的 imageLoaded（DLL）才是可疑文件，而不是宿主进程
    var loadedDll = Path.Combine(temp, "loaded.dll");
    var ioaDll = HipsFindingProjection.TryCreate(Ev("HIPS.IOA.unsigned-dll-in-script-host", HipsSeverity.High,
        processPath: sample,
        detail: "脚本宿主加载未签名用户目录 DLL。｜EID 7 | image=" + sample +
                " | commandLine=powershell -File x.ps1 | imageLoaded=" + loadedDll + " | signed=false"));
    Check("ioa imageLoaded dll preferred", ioaDll?.FilePath == loadedDll);

    var ioaRelative = HipsFindingProjection.TryCreate(Ev("HIPS.IOA.unsigned-dll-in-script-host", HipsSeverity.High,
        processPath: sample,
        detail: "｜EID 7 | image=" + sample + " | imageLoaded=evil.dll | signed=false"));
    Check("ioa relative imageLoaded falls back to process", ioaRelative?.FilePath == sample);

    // 模块注入：取 Target 的 DLL 而不是宿主进程
    var dll = Path.Combine(temp, "sideload.dll");
    File.WriteAllText(dll, "dll");
    var module = HipsFindingProjection.TryCreate(Ev("HIPS.PROC.MODULE", HipsSeverity.Critical,
        processPath: sample, target: dll, detail: "进程 evil 加载了用户目录 DLL：" + dll));
    Check("proc module uses target dll", module?.FilePath == dll);

    // 非报毒事件不出现
    Check("cmd rule excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.CMD.PS_HIDDEN", HipsSeverity.Low, processPath: sample)) is null);
    Check("agent recovered excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.AGENT.RECOVERED", HipsSeverity.High)) is null);
    Check("sandbox submitted excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.SANDBOX.SUBMITTED", HipsSeverity.Low, target: sample)) is null);

    // 沙箱结果：Target 路径、High=PUA
    var sandbox = HipsFindingProjection.TryCreate(Ev("HIPS.SANDBOX.RESULT", HipsSeverity.High, target: sample,
        detail: "evil.exe · Behavior:Win32/Pua（置信度 0.8，耗时 5 秒）"));
    Check("sandbox result target path", sandbox?.FilePath == sample);
    Check("sandbox high -> pua", sandbox is { Verdict: ThreatVerdict.Pua });

    // 强力清除 / 追查级联
    Check("containment threat -> malicious",
        HipsFindingProjection.TryCreate(Ev("HIPS.CONTAINMENT.THREAT", HipsSeverity.Critical, target: sample))
            is { Verdict: ThreatVerdict.Malicious });
    Check("investigation proposed high -> suspicious",
        HipsFindingProjection.TryCreate(Ev("HIPS.INVESTIGATION.PROPOSED", HipsSeverity.High, target: sample))
            is { Verdict: ThreatVerdict.Suspicious });

    // 特殊路径：目录不显示，文件显示
    Check("special path directory excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.IOC.SPECIAL_PATH", HipsSeverity.Critical, target: tempDir)) is null);
    Check("special path file included",
        HipsFindingProjection.TryCreate(Ev("HIPS.IOC.SPECIAL_PATH", HipsSeverity.Critical, target: sample))?.FilePath == sample);

    // 相对路径 / 空路径不显示
    Check("relative path excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.REALTIME.SCAN", HipsSeverity.Critical, processPath: "evil.exe")) is null);
    Check("empty path excluded",
        HipsFindingProjection.TryCreate(Ev("HIPS.REALTIME.SCAN", HipsSeverity.Critical)) is null);

    // 同路径去重，保留最新事件
    var older = Ev("HIPS.REALTIME.SCAN", HipsSeverity.High, processPath: sample, detail: "（评分 50）", at: now.AddMinutes(-10));
    var newer = Ev("HIPS.REALTIME.SCAN", HipsSeverity.Critical, processPath: sample, detail: "（评分 99）", at: now);
    var deduped = HipsFindingProjection.FromEvents(new[] { older, newer });
    Check("dedupe by path keeps newest", deduped.Count == 1 && deduped[0].Score == 99);

    // 不存在的文件也能出报告（SHA 为空）
    var missing = Path.Combine(temp, "gone.exe");
    var missingFinding = HipsFindingProjection.TryCreate(Ev("HIPS.REALTIME.SCAN", HipsSeverity.Critical, processPath: missing));
    Check("missing file still projected", missingFinding is not null && missingFinding.Sha256.Length == 0);
}
finally
{
    try
    {
        Directory.Delete(temp, true);
    }
    catch
    {
        // Best-effort cleanup.
    }
}

Console.WriteLine($"passed={passed} failed={failed}");
return failed == 0 ? 0 : 1;
