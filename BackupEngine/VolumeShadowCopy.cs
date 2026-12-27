using System.Management;
using System.Runtime.InteropServices;

namespace Malward.BackupEngine;

internal sealed class VolumeShadowCopy
{
    public sealed class Shadow
    {
        public string ShadowId { get; set; } = "";
        public DateTime CreatedUtc { get; set; }
        public string ShadowCopyVolume { get; set; } = "";
        public string OriginalVolume { get; set; } = "";
    }

    private static List<Shadow>? _cache;
    private static DateTime _cacheAt = DateTime.MinValue;
    private static readonly object _lock = new();

    public List<Shadow> ListShadows(bool useCache = true)
    {
        lock (_lock)
        {
            if (useCache && _cache != null && (DateTime.UtcNow - _cacheAt).TotalSeconds < 60)
                return _cache;
        }
        var result = new List<Shadow>();
        try
        {
            using var search = new ManagementObjectSearcher(@"root\cimv2",
                "SELECT ID, DeviceObject, VolumeName, InstallDate FROM Win32_ShadowCopy");
            using var copies = search.Get();
            foreach (var copy in copies)
                using (copy)
                    result.Add(new Shadow
                    {
                        ShadowId = (string)copy["ID"],
                        OriginalVolume = (string)copy["VolumeName"],
                        ShadowCopyVolume = (string)copy["DeviceObject"],
                        CreatedUtc = ManagementDateTimeConverter.ToDateTime((string)copy["InstallDate"]).ToUniversalTime(),
                    });
        }
        catch (Exception ex)
        {
            Log.Warn("VSS", $"Listing the system copies failed: {ex.Message}");
        }
        lock (_lock) { _cache = result; _cacheAt = DateTime.UtcNow; }
        Log.Info("VSS", $"Found {result.Count} shadow copies");
        return result;
    }

    private static string VolumeOf(string path)
    {
        var name = new char[64];
        return GetVolumeNameForVolumeMountPointW(Path.GetPathRoot(Path.GetFullPath(path)) ?? "", name, (uint)name.Length)
            ? new string(name).TrimEnd('\0')
            : "";
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(string mountPoint, [Out] char[] name, uint length);

    public Shadow? FindShadowBefore(string path, DateTime cutoff)
    {
        var vol = VolumeOf(path);
        if (vol.Length == 0) return null;
        var shadows = ListShadows()
            .Where(s => string.Equals(s.OriginalVolume, vol, StringComparison.OrdinalIgnoreCase))
            .Where(s => s.CreatedUtc < cutoff)
            .OrderByDescending(s => s.CreatedUtc)
            .ToList();
        return shadows.FirstOrDefault();
    }

    public bool RestoreFromShadow(Shadow shadow, string originalPath, string targetPath)
    {
        try
        {
            var relative = originalPath;
            if (originalPath.Length > 2 && originalPath[1] == ':')
                relative = originalPath[2..];

            var shadowRoot = shadow.ShadowCopyVolume.TrimEnd('\\');
            var shadowPath = shadowRoot + relative;

            if (!File.Exists(shadowPath))
            {
                Log.Debug("VSS", $"Not present in shadow: {shadowPath}");
                return false;
            }
            UserFile.Copy(shadowPath, targetPath);
            return true;
        }
        catch (Exception ex)
        {
            Log.Warn("VSS", $"RestoreFromShadow {originalPath}: {ex.Message}");
            return false;
        }
    }
}
