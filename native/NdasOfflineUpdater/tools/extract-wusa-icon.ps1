$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

public static class WusaIconExtractor
{
    public delegate bool EnumResNameProc(IntPtr hModule, IntPtr type, IntPtr name, IntPtr param);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryExW(string file, IntPtr fileHandle, uint flags);
    [DllImport("kernel32.dll")] public static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    public static extern bool EnumResourceNamesW(IntPtr module, IntPtr type, EnumResNameProc callback, IntPtr param);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr LoadImageW(IntPtr instance, IntPtr name, uint type, int cx, int cy, uint load);
    [DllImport("user32.dll")] public static extern bool DestroyIcon(IntPtr icon);

    public static IntPtr GroupName = IntPtr.Zero;

    public static List<KeyValuePair<int, byte[]>> Build(string sourcePath, int[] sizes)
    {
        IntPtr module = LoadLibraryExW(sourcePath, IntPtr.Zero, 0x2);
        if (module == IntPtr.Zero) { throw new Exception("LoadLibraryEx failed"); }
        try
        {
            GroupName = IntPtr.Zero;
            EnumResourceNamesW(module, (IntPtr)14, delegate(IntPtr h, IntPtr t, IntPtr n, IntPtr p) { GroupName = n; return false; }, IntPtr.Zero);
            if (GroupName == IntPtr.Zero) { throw new Exception("no icon group"); }
            var images = new List<KeyValuePair<int, byte[]>>();
            foreach (int size in sizes)
            {
                IntPtr hIcon = LoadImageW(module, GroupName, 1, size, size, 0);
                if (hIcon == IntPtr.Zero) { continue; }
                try
                {
                    using (Icon icon = Icon.FromHandle(hIcon))
                    using (Bitmap bmp = icon.ToBitmap())
                    using (MemoryStream ms = new MemoryStream())
                    {
                        bmp.Save(ms, ImageFormat.Png);
                        images.Add(new KeyValuePair<int, byte[]>(size, ms.ToArray()));
                    }
                }
                finally { DestroyIcon(hIcon); }
            }
            return images;
        }
        finally { FreeLibrary(module); }
    }

    public static void WriteIco(string path, List<KeyValuePair<int, byte[]>> images)
    {
        using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write))
        using (BinaryWriter w = new BinaryWriter(fs))
        {
            w.Write((ushort)0); w.Write((ushort)1); w.Write((ushort)images.Count);
            int offset = 6 + 16 * images.Count;
            foreach (var image in images)
            {
                int size = image.Key;
                w.Write((byte)(size >= 256 ? 0 : size));
                w.Write((byte)(size >= 256 ? 0 : size));
                w.Write((byte)0); w.Write((byte)0);
                w.Write((ushort)1); w.Write((ushort)32);
                w.Write((uint)image.Value.Length);
                w.Write((uint)offset);
                offset += image.Value.Length;
            }
            foreach (var image in images) { w.Write(image.Value); }
        }
    }
}
"@ -ReferencedAssemblies System.Drawing

$sizes = @(16, 32, 48, 256)
$images = [WusaIconExtractor]::Build('C:\Windows\System32\wusa.exe', $sizes)
if ($images.Count -eq 0) { throw 'no icon images extracted' }

$outDir = Join-Path $PSScriptRoot '..\Assets'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$outPath = Join-Path $outDir 'Wusa.ico'
[WusaIconExtractor]::WriteIco($outPath, $images)

$preview = $images[$images.Count - 1]
$previewPath = Join-Path $env:TEMP 'wusa-icon-256.png'
[IO.File]::WriteAllBytes($previewPath, $preview.Value)

"wrote $outPath ($((Get-Item -LiteralPath $outPath).Length) bytes, $($images.Count) sizes)"
"preview: $previewPath"
