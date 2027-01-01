using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Aegis.Core.Models;

namespace Aegis.Core.Ioa;

public static class IoaRuleParser
{
    public const int MaxRules = 500;
    public const int MaxMatchersPerRule = 16;
    public const int MaxRegexLength = 512;
    public const int MaxSequenceSteps = 8;
    public const int DefaultCooldownSeconds = 300;

    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);
    private static readonly Regex IdPattern = new(@"^[a-z0-9][a-z0-9._-]{0,63}$", RegexOptions.Compiled);
    private static readonly HashSet<string> KeyFields = new(StringComparer.Ordinal)
    {
        "processGuid", "parentProcessGuid", "image"
    };

    private static readonly string[] RuleProperties =
    {
        "id", "name", "description", "severity", "score", "event", "match", "exclude",
        "sequence", "threshold", "cooldownSeconds"
    };

    public static IoaRuleSet Parse(string json, string sourceName)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new IoaRuleParseException($"{sourceName}: 规则文件为空。");
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16
            });
        }
        catch (JsonException ex)
        {
            throw new IoaRuleParseException($"{sourceName}: JSON 解析失败：{ex.Message}", ex);
        }

        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new IoaRuleParseException($"{sourceName}: 顶层必须是对象。");
            }

            EnsureAllowedProperties(root, sourceName, "根对象", "schemaVersion", "rules");

            if (root.TryGetProperty("schemaVersion", out var schemaVersion) &&
                (schemaVersion.ValueKind != JsonValueKind.Number || schemaVersion.GetInt32() != 1))
            {
                throw new IoaRuleParseException($"{sourceName}: 不支持的 schemaVersion。");
            }

            if (!root.TryGetProperty("rules", out var rulesElement) || rulesElement.ValueKind != JsonValueKind.Array)
            {
                throw new IoaRuleParseException($"{sourceName}: 缺少 rules 数组。");
            }

            var rules = new List<IoaRule>();
            var ids = new HashSet<string>(StringComparer.Ordinal);
            var regexCache = new Dictionary<string, Regex>(StringComparer.Ordinal);
            var index = 0;
            foreach (var element in rulesElement.EnumerateArray())
            {
                var rule = ParseRule(element, sourceName, index, regexCache);
                if (!ids.Add(rule.Id))
                {
                    throw new IoaRuleParseException($"{sourceName}: 规则 id 重复：{rule.Id}");
                }

                if (rules.Count >= MaxRules)
                {
                    throw new IoaRuleParseException($"{sourceName}: 规则数超过上限 {MaxRules}。");
                }

                rules.Add(rule);
                index++;
            }

            var revision = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(json)))
                .ToLowerInvariant()[..16];
            return IoaRuleSet.Create(rules, revision);
        }
    }

    private static IoaRule ParseRule(JsonElement element, string source, int index, Dictionary<string, Regex> regexCache)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new IoaRuleParseException($"{source}: rules[{index}] 必须是对象。");
        }

        EnsureAllowedProperties(element, source, $"rules[{index}]", RuleProperties);

        var id = RequireString(element, "id", source, $"rules[{index}]");
        if (!IdPattern.IsMatch(id))
        {
            throw new IoaRuleParseException($"{source}: rules[{index}] id 非法：{id}");
        }

        var context = $"{source}: 规则 {id}";
        var name = RequireString(element, "name", source, context);
        var description = OptionalString(element, "description") ?? string.Empty;
        var severity = ParseSeverity(element, context);
        var score = OptionalInt(element, "score") ?? severity switch
        {
            ThreatSeverity.Critical => 90,
            ThreatSeverity.High => 70,
            ThreatSeverity.Medium => 50,
            _ => 30
        };
        if (score is < 0 or > 100)
        {
            throw new IoaRuleParseException($"{context}: score 超出范围 0-100。");
        }

        var cooldownSeconds = OptionalInt(element, "cooldownSeconds") ?? DefaultCooldownSeconds;
        if (cooldownSeconds is < 30 or > 86400)
        {
            throw new IoaRuleParseException($"{context}: cooldownSeconds 超出范围 30-86400。");
        }

        var hasSequence = element.TryGetProperty("sequence", out var sequenceElement);
        if (hasSequence)
        {
            if (element.TryGetProperty("event", out _) || element.TryGetProperty("match", out _) ||
                element.TryGetProperty("exclude", out _) || element.TryGetProperty("threshold", out _))
            {
                throw new IoaRuleParseException($"{context}: sequence 规则不能同时带 event/match/exclude/threshold。");
            }

            return new IoaRule
            {
                Id = id,
                Name = name,
                Description = description,
                Severity = severity,
                Score = score,
                Cooldown = TimeSpan.FromSeconds(cooldownSeconds),
                Sequence = ParseSequence(sequenceElement, context, regexCache)
            };
        }

        var eventId = RequireInt(element, "event", context);
        if (eventId is < 1 or > 30)
        {
            throw new IoaRuleParseException($"{context}: event 必须是有效的 Sysmon EventID（1-30）。");
        }

        if (!element.TryGetProperty("match", out var matchElement))
        {
            throw new IoaRuleParseException($"{context}: 缺少 match。");
        }

        var match = ParseMatchers(matchElement, context, "match", regexCache);
        if (match.Count == 0)
        {
            throw new IoaRuleParseException($"{context}: match 不能为空。");
        }

        var exclude = element.TryGetProperty("exclude", out var excludeElement)
            ? ParseMatchers(excludeElement, context, "exclude", regexCache)
            : new Dictionary<string, Regex>(StringComparer.Ordinal);

        IoaThreshold? threshold = null;
        if (element.TryGetProperty("threshold", out var thresholdElement))
        {
            threshold = ParseThreshold(thresholdElement, context);
        }

        return new IoaRule
        {
            Id = id,
            Name = name,
            Description = description,
            Severity = severity,
            Score = score,
            EventId = eventId,
            Match = match,
            Exclude = exclude,
            Threshold = threshold,
            Cooldown = TimeSpan.FromSeconds(cooldownSeconds)
        };
    }

    private static IoaSequence ParseSequence(JsonElement element, string context, Dictionary<string, Regex> regexCache)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new IoaRuleParseException($"{context}: sequence 必须是对象。");
        }

        EnsureAllowedProperties(element, context, "sequence", "windowSeconds", "steps");

        var windowSeconds = RequireInt(element, "windowSeconds", context + " sequence");
        if (windowSeconds is < 1 or > 3600)
        {
            throw new IoaRuleParseException($"{context}: sequence.windowSeconds 超出范围 1-3600。");
        }

        if (!element.TryGetProperty("steps", out var stepsElement) || stepsElement.ValueKind != JsonValueKind.Array)
        {
            throw new IoaRuleParseException($"{context}: sequence 缺少 steps 数组。");
        }

        var steps = new List<IoaStep>();
        foreach (var stepElement in stepsElement.EnumerateArray())
        {
            if (stepElement.ValueKind != JsonValueKind.Object)
            {
                throw new IoaRuleParseException($"{context}: sequence.steps 元素必须是对象。");
            }

            EnsureAllowedProperties(stepElement, context, "sequence.steps[]", "event", "keyField", "match", "exclude");
            var stepEvent = RequireInt(stepElement, "event", context + " sequence.steps");
            if (stepEvent is < 1 or > 30)
            {
                throw new IoaRuleParseException($"{context}: sequence.steps.event 无效。");
            }

            var keyField = OptionalString(stepElement, "keyField") ?? "processGuid";
            if (!KeyFields.Contains(keyField))
            {
                throw new IoaRuleParseException($"{context}: sequence.steps.keyField 非法：{keyField}");
            }

            if (!stepElement.TryGetProperty("match", out var stepMatchElement))
            {
                throw new IoaRuleParseException($"{context}: sequence.steps 缺少 match。");
            }

            var stepMatch = ParseMatchers(stepMatchElement, context + " sequence.steps", "match", regexCache);
            if (stepMatch.Count == 0)
            {
                throw new IoaRuleParseException($"{context}: sequence.steps.match 不能为空。");
            }

            var stepExclude = stepElement.TryGetProperty("exclude", out var stepExcludeElement)
                ? ParseMatchers(stepExcludeElement, context + " sequence.steps", "exclude", regexCache)
                : new Dictionary<string, Regex>(StringComparer.Ordinal);

            steps.Add(new IoaStep
            {
                EventId = stepEvent,
                KeyField = keyField,
                Match = stepMatch,
                Exclude = stepExclude
            });

            if (steps.Count > MaxSequenceSteps)
            {
                throw new IoaRuleParseException($"{context}: sequence.steps 超过上限 {MaxSequenceSteps}。");
            }
        }

        if (steps.Count < 2)
        {
            throw new IoaRuleParseException($"{context}: sequence 至少需要 2 个步骤。");
        }

        return new IoaSequence { Window = TimeSpan.FromSeconds(windowSeconds), Steps = steps };
    }

    private static IoaThreshold ParseThreshold(JsonElement element, string context)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new IoaRuleParseException($"{context}: threshold 必须是对象。");
        }

        EnsureAllowedProperties(element, context, "threshold", "minMatches", "windowSeconds", "keyField");

        var minMatches = RequireInt(element, "minMatches", context + " threshold");
        if (minMatches is < 2 or > 1000)
        {
            throw new IoaRuleParseException($"{context}: threshold.minMatches 超出范围 2-1000。");
        }

        var windowSeconds = RequireInt(element, "windowSeconds", context + " threshold");
        if (windowSeconds is < 1 or > 3600)
        {
            throw new IoaRuleParseException($"{context}: threshold.windowSeconds 超出范围 1-3600。");
        }

        var keyField = OptionalString(element, "keyField") ?? "processGuid";
        if (!KeyFields.Contains(keyField))
        {
            throw new IoaRuleParseException($"{context}: threshold.keyField 非法：{keyField}");
        }

        return new IoaThreshold
        {
            MinMatches = minMatches,
            Window = TimeSpan.FromSeconds(windowSeconds),
            KeyField = keyField
        };
    }

    private static Dictionary<string, Regex> ParseMatchers(
        JsonElement element, string context, string label, Dictionary<string, Regex> regexCache)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw new IoaRuleParseException($"{context}: {label} 必须是对象。");
        }

        var matchers = new Dictionary<string, Regex>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!IoaFields.All.Contains(property.Name))
            {
                throw new IoaRuleParseException($"{context}: {label} 含未知字段：{property.Name}");
            }

            if (property.Value.ValueKind != JsonValueKind.String)
            {
                throw new IoaRuleParseException($"{context}: {label}.{property.Name} 必须是字符串。");
            }

            if (!matchers.TryAdd(property.Name, CompileRegex(property.Value.GetString() ?? string.Empty, context, label, regexCache)))
            {
                throw new IoaRuleParseException($"{context}: {label} 字段重复：{property.Name}");
            }

            if (matchers.Count > MaxMatchersPerRule)
            {
                throw new IoaRuleParseException($"{context}: {label} 超过 {MaxMatchersPerRule} 个字段。");
            }
        }

        return matchers;
    }

    private static Regex CompileRegex(string pattern, string context, string label, Dictionary<string, Regex> regexCache)
    {
        if (pattern.Length == 0 || pattern.Length > MaxRegexLength)
        {
            throw new IoaRuleParseException($"{context}: {label} 正则长度必须在 1-{MaxRegexLength} 之间。");
        }

        if (regexCache.TryGetValue(pattern, out var cached))
        {
            return cached;
        }

        Regex compiled;
        try
        {
            compiled = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexTimeout);
        }
        catch (ArgumentException ex)
        {
            throw new IoaRuleParseException($"{context}: {label} 无效正则：{ex.Message}", ex);
        }

        regexCache[pattern] = compiled;
        return compiled;
    }

    private static ThreatSeverity ParseSeverity(JsonElement element, string context)
    {
        var value = RequireString(element, "severity", context, context);
        return value.ToLowerInvariant() switch
        {
            "critical" => ThreatSeverity.Critical,
            "high" => ThreatSeverity.High,
            "medium" => ThreatSeverity.Medium,
            "low" => ThreatSeverity.Low,
            _ => throw new IoaRuleParseException($"{context}: severity 非法：{value}（Critical/High/Medium/Low）。")
        };
    }

    private static void EnsureAllowedProperties(JsonElement element, string source, string context, params string[] allowed)
    {
        foreach (var property in element.EnumerateObject())
        {
            if (Array.IndexOf(allowed, property.Name) < 0)
            {
                throw new IoaRuleParseException($"{source}: {context} 含未知属性：{property.Name}");
            }
        }
    }

    private static string RequireString(JsonElement element, string name, string source, string context)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new IoaRuleParseException($"{source}: {context} 缺少字符串属性 {name}。");
        }

        var text = value.GetString();
        if (string.IsNullOrWhiteSpace(text))
        {
            throw new IoaRuleParseException($"{source}: {context} 的 {name} 不能为空。");
        }

        return text!;
    }

    private static string? OptionalString(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        return value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }

    private static int RequireInt(JsonElement element, string name, string context)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Number ||
            !value.TryGetInt32(out var number))
        {
            throw new IoaRuleParseException($"{context}: 缺少整数属性 {name}。");
        }

        return number;
    }

    private static int? OptionalInt(JsonElement element, string name)
    {
        if (!element.TryGetProperty(name, out var value) || value.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (value.ValueKind != JsonValueKind.Number || !value.TryGetInt32(out var number))
        {
            throw new IoaRuleParseException($"属性 {name} 必须是整数。");
        }

        return number;
    }
}
