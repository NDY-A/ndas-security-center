namespace Aegis.Ioa;

public sealed class BehaviorEvent
{
    public required int EventId { get; init; }

    public required DateTimeOffset UtcTime { get; init; }

    public required IReadOnlyDictionary<string, string> Fields { get; init; }

    public int ProcessId { get; init; }

    public string ProcessGuid =>
        Fields.TryGetValue("processGuid", out var value) ? value : string.Empty;

    public string Image =>
        Fields.TryGetValue("image", out var value) ? value : string.Empty;

    public string CommandLine =>
        Fields.TryGetValue("commandLine", out var value) ? value : string.Empty;

    public bool TryGetField(string name, out string value)
    {
        if (Fields.TryGetValue(name, out var found) && found.Length > 0)
        {
            value = found;
            return true;
        }

        value = string.Empty;
        return false;
    }

    public string Summary
    {
        get
        {
            var parts = new List<string> { $"EID {EventId}" };
            foreach (var key in new[]
                     {
                         "image", "commandLine", "parentImage", "targetImage", "targetFilename",
                         "targetObject", "queryName", "destinationIp", "destinationPort", "imageLoaded"
                     })
            {
                if (TryGetField(key, out var value))
                {
                    parts.Add($"{key}={value}");
                }
            }

            var text = string.Join(" | ", parts);
            return text.Length <= 400 ? text : text[..400];
        }
    }
}
