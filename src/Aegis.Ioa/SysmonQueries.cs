namespace Aegis.Ioa;

public static class SysmonQueries
{
    public const string ChannelName = "Microsoft-Windows-Sysmon/Operational";
    public const string ProviderName = "Microsoft-Windows-Sysmon";

    public static readonly IReadOnlyList<int> EventIds = new[]
    {
        1, 3, 7, 8, 10, 11, 12, 13, 14, 22, 25, 26
    };

    public static string BuildXPath(int initialWindowSeconds = 5)
    {
        var ids = string.Join(" or ", EventIds.Select(id => $"EventID={id}"));
        var windowMs = Math.Max(0, initialWindowSeconds) * 1000;
        return $"*[System[Provider[@Name='{ProviderName}'] and " +
               $"TimeCreated[timediff(@SystemTime) <= {windowMs}] and ({ids})]]";
    }
}
