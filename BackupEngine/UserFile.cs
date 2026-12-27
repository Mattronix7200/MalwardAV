using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Malward.BackupEngine;

public static class UserFile
{
    private const string DevicePrefix = @"\\?\GLOBALROOT";
    private const uint DosName = 0, DeviceName = 2;

    public static FileStream OpenRead(string path, int bufferSize, FileOptions options)
    {
        FileStream Open() => new(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize, options);

        var stream = Open();
        if (IsPlace(Opened(stream.SafeFileHandle, DosName), Path.GetFullPath(path))) return stream;
        stream.Dispose();
        return NetworkTarget.IsNetwork(path) ? NetworkTarget.Run(path, Open) : NetworkTarget.RunAsUser(Open);
    }

    public static void Write(string path, byte[] content, DateTime modifiedUtc)
    {
        using var source = new MemoryStream(content, writable: false);
        Write(path, source, modifiedUtc);
    }

    public static void Copy(string source, string path)
    {
        using var stream = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (source.StartsWith(DevicePrefix, StringComparison.OrdinalIgnoreCase)
            && !Opened(stream.SafeFileHandle, DeviceName).Equals(source[DevicePrefix.Length..], StringComparison.OrdinalIgnoreCase))
            throw new IOException($"{source} leads to another place");
        Write(path, stream, File.GetLastWriteTimeUtc(stream.SafeFileHandle));
    }

    private static void Write(string path, Stream content, DateTime modifiedUtc)
    {
        var full = Path.GetFullPath(path);
        if (NetworkTarget.IsNetwork(full))
        {
            NetworkTarget.Run(full, () => Save(full, content, modifiedUtc, exactPlace: false));
            return;
        }
        if (!LeadsThroughLink(full) && Save(full, content, modifiedUtc, exactPlace: true)) return;
        NetworkTarget.RunAsUser(() => Save(full, content, modifiedUtc, exactPlace: false));
    }

    private static bool Save(string path, Stream content, DateTime modifiedUtc, bool exactPlace)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        bool existed = File.Exists(path);
        string place;
        using (var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read))
        {
            place = Opened(file.SafeFileHandle, DosName);
            if (!exactPlace || IsPlace(place, path))
            {
                content.Position = 0;
                file.SetLength(0);
                content.CopyTo(file);
                file.Flush();
                File.SetLastWriteTimeUtc(file.SafeFileHandle, modifiedUtc);
                return true;
            }
        }
        if (!existed && place.Length > 0) File.Delete(place);
        return false;
    }

    private static bool LeadsThroughLink(string path)
    {
        for (var current = path; !string.IsNullOrEmpty(current); current = Path.GetDirectoryName(current))
        {
            FileSystemInfo entry = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
            if (entry.LinkTarget != null) return true;
        }
        return false;
    }

    private static bool IsPlace(string opened, string path)
        => opened.Equals(@"\\?\" + path, StringComparison.OrdinalIgnoreCase);

    private static string Opened(SafeFileHandle file, uint kind)
    {
        var name = new char[33_000];
        uint length = GetFinalPathNameByHandleW(file, name, (uint)name.Length, kind);
        return length == 0 || length >= name.Length ? "" : new string(name, 0, (int)length);
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, [Out] char[] name, uint size, uint flags);
}
