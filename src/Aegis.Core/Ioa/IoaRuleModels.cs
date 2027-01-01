using System.Text.RegularExpressions;
using Aegis.Core.Models;

namespace Aegis.Core.Ioa;

public sealed class IoaRuleParseException : Exception
{
    public IoaRuleParseException(string message) : base(message)
    {
    }

    public IoaRuleParseException(string message, Exception inner) : base(message, inner)
    {
    }
}

public static class IoaFields
{
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.Ordinal)
    {
        "processGuid", "parentProcessGuid",
        "image", "commandLine", "parentImage", "parentCommandLine", "user", "parentUser",
        "hashes", "currentDirectory", "integrityLevel",
        "protocol", "sourceIp", "sourcePort", "destinationIp", "destinationHostname",
        "destinationPort", "destinationPortName",
        "imageLoaded", "signed", "signature", "signatureStatus",
        "sourceImage", "targetImage", "grantedAccess", "startAddress", "startModule", "startFunction",
        "targetFilename", "targetObject", "details", "newName", "eventType",
        "queryName", "queryResults", "queryStatus",
        "tamperType", "isExecutable"
    };
}

public sealed class IoaRule
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public string Description { get; init; } = string.Empty;
    public required ThreatSeverity Severity { get; init; }
    public int Score { get; init; }
    public int EventId { get; init; }
    public IReadOnlyDictionary<string, Regex> Match { get; init; } =
        new Dictionary<string, Regex>(StringComparer.Ordinal);
    public IReadOnlyDictionary<string, Regex> Exclude { get; init; } =
        new Dictionary<string, Regex>(StringComparer.Ordinal);
    public IoaSequence? Sequence { get; init; }
    public IoaThreshold? Threshold { get; init; }
    public TimeSpan Cooldown { get; init; } = TimeSpan.FromSeconds(300);
}

public sealed class IoaStep
{
    public int EventId { get; init; }
    public string KeyField { get; init; } = "processGuid";
    public required IReadOnlyDictionary<string, Regex> Match { get; init; }
    public IReadOnlyDictionary<string, Regex> Exclude { get; init; } =
        new Dictionary<string, Regex>(StringComparer.Ordinal);
}

public sealed class IoaSequence
{
    public required TimeSpan Window { get; init; }
    public required IReadOnlyList<IoaStep> Steps { get; init; }
}

public sealed class IoaThreshold
{
    public int MinMatches { get; init; }
    public required TimeSpan Window { get; init; }
    public string KeyField { get; init; } = "processGuid";
}

public sealed class IoaRuleSet
{
    public IReadOnlyList<IoaRule> Rules { get; }
    public int RuleCount => Rules.Count;
    public string Revision { get; }

    private IoaRuleSet(IReadOnlyList<IoaRule> rules, string revision)
    {
        Rules = rules;
        Revision = revision;
    }

    public static IoaRuleSet Empty { get; } = new(Array.Empty<IoaRule>(), string.Empty);

    public static IoaRuleSet Parse(string json, string sourceName) => IoaRuleParser.Parse(json, sourceName);

    internal static IoaRuleSet Create(IReadOnlyList<IoaRule> rules, string revision) => new(rules, revision);
}
