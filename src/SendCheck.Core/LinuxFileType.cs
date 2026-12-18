using System.Runtime.InteropServices;

namespace SendCheck.Core;

internal static class LinuxFileType
{
    private const int AtCurrentDirectory = -100;
    private const int AtSymlinkNoFollow = 0x100;
    private const uint StatxType = 1;

    // Linux statx uses a fixed-width ABI on x64 and arm64.
    [StructLayout(LayoutKind.Explicit, Size = 256)]
    private struct Stat
    {
        [FieldOffset(0)] public uint Mask;
        [FieldOffset(28)] public ushort Mode;
    }

    [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
    private static extern int GetStat(int directory, [MarshalAs(UnmanagedType.LPUTF8Str)] string path,
        int flags, uint mask, out Stat stat);

    public static bool IsRegular(string path)
    {
        if (!OperatingSystem.IsLinux()) return true;
        return GetStat(AtCurrentDirectory, path, AtSymlinkNoFollow, StatxType, out var stat) == 0
               && (stat.Mask & StatxType) != 0 && (stat.Mode & 0xF000) == 0x8000;
    }
}
