namespace Aegis.Core.Scanning;

/// <summary>
/// Limits scanning inside temporary directories to the root plus two levels of
/// subdirectories; generated temp trees can be deep and scanning every nested
/// file is mostly wasted work.
/// </summary>
public static class TempScanDepth
{
    public const int MaxDepth = 2;

    private static readonly string[] Roots = BuildRoots();

    private static string[] BuildRoots()
    {
        var roots = new List<string>();

        void Add(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            try
            {
                roots.Add(Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            }
            catch
            {
                // Ignore malformed roots.
            }
        }

        Add(Path.GetTempPath());
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(local))
        {
            Add(Path.Combine(local, "Temp"));
        }

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(windows))
        {
            Add(Path.Combine(windows, "Temp"));
        }

        return roots
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>True when the path is outside temp roots or at most two directories deep inside one.</summary>
    public static bool IsWithinDepth(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return true;
        }

        try
        {
            var full = Path.GetFullPath(path);
            foreach (var root in Roots)
            {
                if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var relative = full[(root.Length + 1)..];
                var depth = 0;
                for (var index = 0; index < relative.Length; index++)
                {
                    if (relative[index] is '\\' or '/')
                    {
                        depth++;
                    }
                }

                return depth <= MaxDepth;
            }

            return true;
        }
        catch
        {
            return true;
        }
    }
}
