using System.Globalization;
using System.Xml.Linq;

namespace Aegis.Ioa;

public static class SysmonEventParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    private static readonly (string Canonical, string Source)[] MapProcessCreate =
    {
        ("processGuid", "ProcessGuid"), ("parentProcessGuid", "ParentProcessGuid"),
        ("image", "Image"), ("commandLine", "CommandLine"),
        ("parentImage", "ParentImage"), ("parentCommandLine", "ParentCommandLine"),
        ("user", "User"), ("parentUser", "ParentUser"),
        ("hashes", "Hashes"), ("currentDirectory", "CurrentDirectory"), ("integrityLevel", "IntegrityLevel")
    };

    private static readonly (string Canonical, string Source)[] MapNetworkConnect =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("user", "User"), ("protocol", "Protocol"),
        ("sourceIp", "SourceIp"), ("sourcePort", "SourcePort"),
        ("destinationIp", "DestinationIp"), ("destinationHostname", "DestinationHostname"),
        ("destinationPort", "DestinationPort"), ("destinationPortName", "DestinationPortName")
    };

    private static readonly (string Canonical, string Source)[] MapImageLoad =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("imageLoaded", "ImageLoaded"),
        ("signed", "Signed"), ("signature", "Signature"), ("signatureStatus", "SignatureStatus"),
        ("hashes", "Hashes")
    };

    private static readonly (string Canonical, string Source)[] MapCreateRemoteThread =
    {
        ("processGuid", "SourceProcessGuid"), ("sourceImage", "SourceImage"), ("targetImage", "TargetImage"),
        ("startAddress", "StartAddress"), ("startModule", "StartModule"), ("startFunction", "StartFunction")
    };

    private static readonly (string Canonical, string Source)[] MapProcessAccess =
    {
        ("processGuid", "SourceProcessGUID"), ("sourceImage", "SourceImage"), ("targetImage", "TargetImage"),
        ("grantedAccess", "GrantedAccess")
    };

    private static readonly (string Canonical, string Source)[] MapFileCreate =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("targetFilename", "TargetFilename")
    };

    private static readonly (string Canonical, string Source)[] MapRegistryEvent =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("eventType", "EventType"),
        ("targetObject", "TargetObject"), ("details", "Details"), ("newName", "NewName")
    };

    private static readonly (string Canonical, string Source)[] MapDnsQuery =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("queryName", "QueryName"),
        ("queryResults", "QueryResults"), ("queryStatus", "QueryStatus")
    };

    private static readonly (string Canonical, string Source)[] MapProcessTamper =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("tamperType", "Type")
    };

    private static readonly (string Canonical, string Source)[] MapFileDelete =
    {
        ("processGuid", "ProcessGuid"), ("image", "Image"), ("targetFilename", "TargetFilename"),
        ("hashes", "Hashes"), ("isExecutable", "IsExecutable")
    };

    private static readonly Dictionary<int, (string Canonical, string Source)[]> FieldMaps = new()
    {
        [1] = MapProcessCreate,
        [3] = MapNetworkConnect,
        [7] = MapImageLoad,
        [8] = MapCreateRemoteThread,
        [10] = MapProcessAccess,
        [11] = MapFileCreate,
        [12] = MapRegistryEvent,
        [13] = MapRegistryEvent,
        [14] = MapRegistryEvent,
        [22] = MapDnsQuery,
        [25] = MapProcessTamper,
        [26] = MapFileDelete
    };

    public static bool TryParse(string xml, out BehaviorEvent? result)
    {
        result = null;
        if (string.IsNullOrWhiteSpace(xml))
        {
            return false;
        }

        XDocument document;
        try
        {
            document = XDocument.Parse(xml, LoadOptions.None);
        }
        catch (Exception)
        {
            return false;
        }

        var root = document.Root;
        if (root is null || root.Name != Ns + "Event")
        {
            return false;
        }

        var system = root.Element(Ns + "System");
        var eventIdElement = system?.Element(Ns + "EventID");
        if (eventIdElement is null || !int.TryParse(eventIdElement.Value.Trim(), out var eventId))
        {
            return false;
        }

        if (!FieldMaps.TryGetValue(eventId, out var map))
        {
            return false;
        }

        var raw = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var eventData = root.Element(Ns + "EventData");
        if (eventData is not null)
        {
            foreach (var data in eventData.Elements(Ns + "Data"))
            {
                var name = data.Attribute("Name")?.Value;
                if (string.IsNullOrEmpty(name))
                {
                    continue;
                }

                raw[name] = data.Value;
            }
        }

        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (canonical, source) in map)
        {
            if (raw.TryGetValue(source, out var value) && value.Length > 0)
            {
                fields[canonical] = value;
            }
        }

        var utcTime = DateTimeOffset.MinValue;
        if (raw.TryGetValue("UtcTime", out var utcText))
        {
            var trimmed = utcText.Trim();
            if (!DateTimeOffset.TryParseExact(trimmed, "yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utcTime) &&
                !DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utcTime))
            {
                utcTime = DateTimeOffset.MinValue;
            }
        }

        if (utcTime == DateTimeOffset.MinValue)
        {
            var systemTime = system?.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value;
            if (!string.IsNullOrEmpty(systemTime) &&
                DateTimeOffset.TryParse(systemTime, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
            {
                utcTime = parsed;
            }
            else
            {
                utcTime = DateTimeOffset.UtcNow;
            }
        }

        var pid = 0;
        if (raw.TryGetValue("ProcessId", out var pidText) || raw.TryGetValue("SourceProcessId", out pidText))
        {
            int.TryParse(pidText, out pid);
        }

        result = new BehaviorEvent
        {
            EventId = eventId,
            UtcTime = utcTime,
            Fields = fields,
            ProcessId = pid
        };
        return true;
    }
}
