using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

public static class NtfsOnline {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, ExactSpelling=true)]
    static extern bool GetDiskFreeSpaceExW(string path, out ulong available, IntPtr total, IntPtr free);
    public static ulong ScratchSpace(string directory) {
        if (!GetDiskFreeSpaceExW(directory, out var available, IntPtr.Zero, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot query free space in " + directory);
        return available;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint creation, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, byte[] input, int size, [Out] byte[] output, int capacity, out int read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] byte[] data);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateHardLinkW(string path,string existing,IntPtr security);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateDirectoryW(string path,IntPtr security);
    public static void NewDirectory(string path) {
        if (!CreateDirectoryW(path,IntPtr.Zero)) throw new Win32Exception();
    }
    public static void Link(string path,string existing) {
        if (!CreateHardLinkW(path,existing,IntPtr.Zero)) throw new Win32Exception();
    }
    static SafeFileHandle Open(string path,bool volume=false) {
        var h=CreateFileW(path,0x80000000,7,IntPtr.Zero,3,volume ? 0u : 0x2200000u,IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception();
        return h;
    }
    static int Io(SafeFileHandle h,uint code,byte[] input,byte[] output) {
        int count;
        if(!DeviceIoControl(h,code,input,input==null?0:input.Length,output,output.Length,out count,IntPtr.Zero))
            throw new Win32Exception();
        return count;
    }
    public static string Reference(string path) {
        using(var h=Open(path)) {
            byte[] b=new byte[52];
            if(!GetFileInformationByHandle(h,b)) throw new Win32Exception();
            return BitConverter.ToUInt32(b,28).ToString("x8")+"-"+BitConverter.ToUInt32(b,44).ToString("x8")+BitConverter.ToUInt32(b,48).ToString("x8");
        }
    }
    public static byte[] Reparse(string path) {
        using(var h=Open(path)) {
            byte[] data=new byte[16384];
            int n=Io(h,0x900a8,null,data);
            if(n<8 || BitConverter.ToUInt16(data,4)+8!=n) throw new InvalidDataException("invalid reparse buffer");
            Array.Resize(ref data,n);
            return data;
        }
    }
    public class Journal {
        public string Id;
        public long First,Next,Lowest;
    }
    public static Journal Query(string device) {
        using(var h=Open(device,true)) {
            byte[] data=new byte[128];
            if(Io(h,0x900f4,null,data)<56) throw new InvalidDataException("short journal header");
            return new Journal { Id=BitConverter.ToUInt64(data,0).ToString("x16"),First=BitConverter.ToInt64(data,8),
                Next=BitConverter.ToInt64(data,16),Lowest=BitConverter.ToInt64(data,24) };
        }
    }
    public static string Continuity(Journal current,string prior,long cursor) {
        if(current==null || current.Id!=prior) return "journal-replaced";
        if(cursor<0 || cursor<current.First || cursor<current.Lowest) return "journal-truncated";
        if(cursor>current.Next) return "journal-regressed";
        return "continuous";
    }
    public static HashSet<string> Changes(string device,Journal current,long cursor) {
        var changed=new HashSet<string>(StringComparer.Ordinal);
        byte[] request=new byte[40], data=new byte[1024*1024];
        BitConverter.GetBytes(UInt32.MaxValue).CopyTo(request,8);
        BitConverter.GetBytes(Convert.ToUInt64(current.Id,16)).CopyTo(request,32);
        using(var h=Open(device,true)) {
            while(cursor<current.Next) {
                BitConverter.GetBytes(cursor).CopyTo(request,0);
                int count=Io(h,0x900bb,request,data);
                long next=BitConverter.ToInt64(data,0);
                if(count<=8 || next<=cursor || next>current.Next) throw new InvalidDataException("journal range gap");
                long last=cursor-1;
                for(int p=8;p<count;) {
                    if(count-p<60) throw new InvalidDataException("short journal record");
                    int length=BitConverter.ToInt32(data,p);
                    if(length<60 || length>count-p || (length&7)!=0 || BitConverter.ToUInt16(data,p+4)!=2)
                        throw new InvalidDataException("unsupported journal record");
                    long usn=BitConverter.ToInt64(data,p+24);
                    if(usn<=last || usn>=next) throw new InvalidDataException("invalid journal ordering");
                    changed.Add(BitConverter.ToUInt64(data,p+8).ToString("x16"));
                    last=usn;
                    p+=length;
                }
                cursor=next;
            }
        }
        return changed;
    }
    public static string Digest(string source) {
        using(var file=File.OpenRead(source)) return Convert.ToHexString(SHA256.HashData(file));
    }
    public static string Copy(string source,string dest) {
        using(var input=File.OpenRead(source))
        using(var output=new FileStream(dest,FileMode.CreateNew,FileAccess.Write,FileShare.None))
        using(var hash=IncrementalHash.CreateHash(HashAlgorithmName.SHA256)) {
            byte[] buf=new byte[1024*1024];
            int n;
            while((n=input.Read(buf,0,buf.Length))!=0) {
                hash.AppendData(buf,0,n);
                output.Write(buf,0,n);
            }
            output.Flush(true);
            return Convert.ToHexString(hash.GetHashAndReset());
        }
    }
}
