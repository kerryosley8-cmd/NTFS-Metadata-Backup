using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

// Query the file system of a mounted volume, never individual files or disk sectors.
public sealed class VolumeInfo {
    public string FileSystem, FileSystemLabel;
    public long Size, SizeRemaining;
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr attrs,uint creation,uint flags,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern bool GetVolumeInformationByHandleW(SafeFileHandle h,StringBuilder label,int n,IntPtr serial,IntPtr maxName,IntPtr flags,StringBuilder fs,int cap);
    [DllImport("kernel32.dll")] static extern bool SetThreadErrorMode(uint mode,out uint previous);
    [StructLayout(LayoutKind.Sequential)]
    struct Stats { public long total,available,actual; public uint sectors,bytes; }
    [StructLayout(LayoutKind.Sequential)]
    struct Status { public IntPtr code,info; }
    [DllImport("ntdll.dll")]
    static extern int NtQueryVolumeInformationFile(SafeFileHandle h,out Status s,out Stats b,int n,int type);
    public static VolumeInfo Query(string path) {
        Guid id;
        if (path==null || path.Length!=49 || !path.StartsWith(@"\\?\Volume",StringComparison.OrdinalIgnoreCase)
            || path[48]!='\\'||!Guid.TryParseExact(path.Substring(10,38),"B",out id)) return null;
        uint previous;
        if (!SetThreadErrorMode(1,out previous)) return null;
        try {
            using(var h=CreateFileW(path.TrimEnd('\\'),0x80000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
                if(h.IsInvalid) return null;
                var label=new StringBuilder(261);
                var fs=new StringBuilder(128);
                if(!GetVolumeInformationByHandleW(h,label,label.Capacity,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,fs,fs.Capacity)||fs.Length==0)return null;
                var result=new VolumeInfo{FileSystem=fs.ToString(),FileSystemLabel=label.ToString(),SizeRemaining=-1};
                Stats st; Status status;
                // FileFsFullSizeInformation reports allocation units including reservations.
                if(NtQueryVolumeInformationFile(h,out status,out st,Marshal.SizeOf<Stats>(),7)!=0)return result;
                long unit=(long)st.sectors*st.bytes;
                if(unit>0 && st.total>0 && st.total<=long.MaxValue/unit && st.actual>=0 && st.actual<=st.total) {
                    result.Size=st.total*unit;
                    result.SizeRemaining=st.actual*unit;
                }
                return result;
            }
        } finally {uint ignored;SetThreadErrorMode(previous,out ignored);}
    }
}
