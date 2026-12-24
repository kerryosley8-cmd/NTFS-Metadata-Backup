using System.IO;
using System.Text.Json;
using System.Runtime.InteropServices;
using static System.Buffers.Binary.BinaryPrimitives;

namespace DiskCenter;

// All offsets are derived from a verified bundle and checked against the locked RAW.
internal sealed class ImageRebuild(FileStream source) {
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool GetDiskFreeSpaceExW(string path,out ulong available,IntPtr total,IntPtr free);
    const int Cluster=4096, Record=1024, MaxSlots=4_194_304;
    long origin, first, mirror, clusters;
    readonly List<(long offset,byte[] bytes)> patches=[];
    record struct Run(long Lcn,long Count);
    record Attr(uint Type,int Offset,int Size,long Length,List<Run> Runs);
    static void Require(bool ok,string reason){
        if(!ok)throw new InvalidDataException(reason);
    }
    static int U16(byte[] b,int p)=>ReadUInt16LittleEndian(b.AsSpan(p));
    static int I32(byte[] b,int p)=>ReadInt32LittleEndian(b.AsSpan(p));
    static long I64(byte[] b,int p)=>ReadInt64LittleEndian(b.AsSpan(p));
    static bool Zero(byte[] b)=>!b.AsSpan().ContainsAnyExcept((byte)0);
    static bool Has(byte[] b,long i)=>(b[i/8]&(1<<(int)(i%8)))!=0;
    static void Set(byte[] b,long i)=>b[i/8]|=(byte)(1<<(int)(i%8));
    static void Claim(byte[] map,Run r){
        const string conflict="多个区段声明占用同一簇。";
        long p=r.Lcn,end=p+r.Count;
        while(p<end&&(p&7)!=0){
            Require(!Has(map,p),conflict);Set(map,p++);
        }
        int bytes=(int)((end-p)/8);
        if(bytes>0){
            var span=map.AsSpan((int)(p/8),bytes);
            Require(!span.ContainsAnyExcept((byte)0),conflict);
            span.Fill(255);p+=bytes*8L;
        }
        while(p<end){Require(!Has(map,p),conflict);Set(map,p++);}
    }
    static JsonElement Json(string file)=>JsonSerializer.Deserialize<JsonElement>(File.ReadAllBytes(file));
    byte[] Read(long at,int n){
        Require(at>=0 && at<=source.Length-n,"读取位置超出镜像。");
        var b=new byte[n];source.Position=at;source.ReadExactly(b);return b;
    }
    long At(long lcn){
        Require(lcn>=0&&lcn<clusters,"簇号超出卷范围。");
        return checked(origin+lcn*Cluster);
    }
    static long Number(byte[] r,int offset,int length,bool signed){
        Require(length is >0 and <=8,"区段编码不受支持。");
        long v=signed&&(r[offset+length-1]&128)!=0?-1:0;
        for(int j=length-1;j>=0;j--)v=(v<<8)|r[offset+j];
        return v;
    }
    static bool Tagged(ReadOnlySpan<byte> b)=>b[..8].SequenceEqual("FILE0\0\u0003\0"u8)
        && b[48..50].SequenceEqual(b[510..512]) && b[48..50].SequenceEqual(b[1022..1024]);
    List<Attr> Parse(byte[] raw){
        Require(Tagged(raw)&&I32(raw,28)==Record,"文件记录扇区校验失败。");
        var b=(byte[])raw.Clone();
        b.AsSpan(50,2).CopyTo(b.AsSpan(510));b.AsSpan(52,2).CopyTo(b.AsSpan(1022));
        List<Attr> list=[];
        int p=U16(b,20),end=I32(b,24);
        Require(p>=56&&end<=Record,"文件记录边界异常。");
        while(p+4<=end){
            uint type=(uint)I32(b,p);
            if(type==uint.MaxValue)return list;
            int size=I32(b,p+4);
            Require(type!=0x20 && size>=24 && size<=end-p,"属性列表或损坏的文件记录暂不支持。");
            if(b[p+8]==1){
                Require(size>=64&&I64(b,p+16)==0,"暂不支持跨记录属性。");
                int k=p+U16(b,p+32);
                long lcn=0,vcn=0;
                List<Run> runs=[];
                Require(k>=p+64&&k<p+size,"区段表位置无效。");
                while(k<p+size && b[k]!=0){
                    int a=b[k]&15,c=b[k++]>>4;
                    Require(k+a+c<p+size,"区段表越界。");
                    long n=Number(b,k,a,false);
                    Require(n>0&&n<=clusters,"区段长度异常。");
                    if(c!=0){
                        lcn=checked(lcn+Number(b,k+a,c,true));
                        Require(lcn>=0&&lcn<=clusters-n,"区段超出分区。");
                    }
                    runs.Add(new(c==0?-1:lcn,n));
                    vcn=checked(vcn+n);k+=a+c;
                }
                Require(k<p+size && vcn-1==I64(b,p+24),"区段长度不一致。");
                list.Add(new(type,p,size,I64(b,p+48),runs));
            }else{
                Require(b[p+8]==0,"属性形式未知。");
                if(type==0x70){
                    int value=U16(b,p+20);
                    Require(value+12<=size&&(U16(b,p+value+10)&1)==0,"卷标记为脏，无法安全推断。");
                }
            }
            p+=size;
        }
        throw new InvalidDataException("记录缺少结束标记。");
    }
    byte[] Bitmap(Attr attr,int max,byte[]? replacement=null){
        Require(attr.Length>0&&attr.Length<=max,"位图超过支持范围。");
        var result=new byte[(int)attr.Length];
        int pos=0;
        foreach(var run in attr.Runs){
            Require(run.Lcn>=0,"位图有稀疏区段。");
            int n=(int)Math.Min(run.Count*Cluster,result.Length-pos);
            if(n==0)break;
            if(replacement==null)Read(At(run.Lcn),n).CopyTo(result,pos);
            else patches.Add((At(run.Lcn),replacement[pos..(pos+n)]));
            pos+=n;
        }
        Require(pos==result.Length,"位图不完整。");return result;
    }
    static byte[] Expand(byte[] template,Attr data,List<Run> layout){
        if(layout.SequenceEqual(data.Runs))return template;
        var pairs=new List<byte>();
        long prev=0;
        foreach(var r in layout){
            static byte[] Minimal(long n){
                byte[] b=BitConverter.GetBytes(n);int i=8;
                while(i>1&&Number(b,0,i-1,true)==n)i--;
                return b[..i];
            }
            var a=Minimal(r.Count);var b=Minimal(r.Lcn-prev);
            pairs.Add((byte)(a.Length+16*b.Length));pairs.AddRange(a);pairs.AddRange(b);prev=r.Lcn;
        }
        pairs.Add(0);
        int p=data.Offset,head=U16(template,p+32),used=I32(template,24);
        int size=Math.Max(data.Size,(head+pairs.Count+7)&~7),delta=size-data.Size;
        Require(used+delta<=510&&head==64,"重建区段超出支持的入口空间。");
        byte[] entry=(byte[])template.Clone();
        Array.Copy(template,p+data.Size,entry,p+size,used-p-data.Size);
        Array.Clear(entry,p+head,size-head);pairs.CopyTo(entry,p+head);
        WriteInt32LittleEndian(entry.AsSpan(24),used+delta);
        WriteInt32LittleEndian(entry.AsSpan(p+4),size);
        long length=layout.Sum(r=>r.Count);
        WriteInt64LittleEndian(entry.AsSpan(p+24),length-1);
        foreach(var offset in new[]{40,48,56})WriteInt64LittleEndian(entry.AsSpan(p+offset),length*Cluster);
        return entry;
    }
    public string Plan(string bundle,JsonElement scan){
        var disk=Json(Path.Combine(bundle,"disk.json"));
        var current=scan.GetProperty("disk");
        foreach(string key in new[]{"id","size","logical_sector_size","style"})
            Require(disk.GetProperty(key).ToString()==current.GetProperty(key).ToString(),"镜像与 ZIP 的磁盘标识、大小或分区格式不匹配。");
        Require(disk.GetProperty("logical_sector_size").GetInt32()==512&&source.Length==disk.GetProperty("size").GetInt64()
            && !string.IsNullOrWhiteSpace(disk.GetProperty("id").GetString()),"仅支持 512 字节逻辑扇区的整盘 RAW。");
        var manifest=Json(Path.Combine(bundle,"manifest.json"));
        var vols=manifest.GetProperty("volumes");
        Require(vols.GetArrayLength()==1&&manifest.GetProperty("requested_scope_complete").GetBoolean(),"需要仅包含一个完整 NTFS 卷的历史 ZIP。");
        var keyPath=vols[0].GetString()!;
        Require(System.Text.RegularExpressions.Regex.IsMatch(keyPath,@"\Avolumes/lba-[0-9]+/volume\.json\z"),"卷路径无效。");
        string dir=Path.GetDirectoryName(Path.Combine(bundle,keyPath))!;
        var v=Json(Path.Combine(dir,"volume.json"));
        long lba=v.GetProperty("partition_start_lba").GetInt64();
        var part=scan.GetProperty("partitions").EnumerateArray().Single(x=>x.GetProperty("first_lba").GetInt64()==lba);
        var oldPart=Json(Path.Combine(bundle,"partitions.json")).EnumerateArray().Single(x=>x.GetProperty("first_lba").GetInt64()==lba);
        foreach(string key in new[]{"offset","size","type","id"})
            Require(part.GetProperty(key).ToString()==oldPart.GetProperty(key).ToString(),"分区位置或标识与备份不一致。");
        origin=checked(lba*512);
        long bytes=part.GetProperty("size").GetInt64();
        Require(origin>0&&bytes>0&&bytes<=source.Length-origin,"分区越界。");
        var boot=Read(origin,512);
        Require(boot.SequenceEqual(File.ReadAllBytes(Path.Combine(dir,"boot","primary.bin")))&&
            boot.SequenceEqual(Read(origin+bytes-512,512))&&boot.AsSpan(3,8).SequenceEqual("NTFS    "u8),
            "卷引导区与历史 ZIP 或备用引导区不一致。");
        Require(U16(boot,11)==512&&boot[13]==8&&boot[64]==246&&I64(boot,40)==bytes/512-1,
            "仅支持标准 512 字节扇区、4 KiB 簇、1 KiB 文件记录。");
        clusters=I64(boot,40)/8;first=I64(boot,48);mirror=I64(boot,56);
        Require(clusters>0&&clusters<=uint.MaxValue&&first>0&&first<=clusters-4&&mirror>0&&first!=mirror,"卷布局不受支持。");
        byte[] old=File.ReadAllBytes(Path.Combine(dir,"mft","records","0-primary.bin"));
        Require(old.Length==Record&&old.SequenceEqual(File.ReadAllBytes(Path.Combine(dir,"mft","records","0-mirror.bin")))&&
            I32(old,44)==0,"备份中的主文件表入口和镜像不一致。");
        Require(Zero(Read(At(first),Record))&&Zero(Read(At(mirror),Record)),
            "仅处理主文件表第 0 号记录和镜像均被清零的情况。未改动源文件。");
        var attrs=Parse(old);
        var table=attrs.Single(a=>a.Type==128);
        var slotsAttr=attrs.Single(a=>a.Type==176);
        Require(table.Runs.Count>0&&table.Runs[0].Lcn==first&&table.Runs[0].Count>=4&&
            table.Runs.All(x=>x.Lcn>=0)&&table.Length==table.Runs.Sum(r=>r.Count)*Cluster&&
            table.Length<=MaxSlots*(long)Record&&I64(old,table.Offset+56)==table.Length,
            "主文件表布局超出当前支持范围。");
        byte[] slots=Bitmap(slotsAttr,MaxSlots/8+8192);
        var mapRecord=Read(At(first)+6*Record,Record);
        Require(I32(mapRecord,44)==6,"找不到卷位图记录。");
        var mapAttr=Parse(mapRecord).Single(a=>a.Type==128);
        Require(mapAttr.Length==((clusters+63)/64)*8,"卷位图长度不符。");
        var volume=Bitmap(mapAttr,512*1024*1024);
        bool lostSlots=Zero(slots),lostVolume=Zero(volume);
        Require(!lostSlots||!lostVolume,"两种位图均已清零，无法独立确认记录范围。仅固定样例验证过此情形，正式版拒绝生成副本。");
        Require(lostSlots||Has(slots,0),"文件表位图缺少入口。");
        int last=slots.Length*8-1;
        while(last>=0&&!Has(slots,last))last--;
        Require(last<MaxSlots,"文件记录超过支持上限。");
        var locations=new Dictionary<int,long>();
        int known=0;
        foreach(var r in table.Runs)
            for(int i=0;i<r.Count;i++)locations.Add(known++,r.Lcn+i);
        int high=last;
        if(lostSlots||last>=known*4){
            // Search allocated clusters for live records beyond the original map.
            byte[] buffer=new byte[4*1024*1024];
            for(long start=0;start<clusters;){
                int n=(int)Math.Min(buffer.Length/Cluster,clusters-start);
                source.Position=At(start);source.ReadExactly(buffer.AsSpan(0,n*Cluster));
                for(int j=0;j<n;j++){
                    long c=start+j;
                    if(c==mirror||(!lostVolume&&!Has(volume,c)))continue;
                    for(int s=0;s<4;s++){
                        int p=j*Cluster+s*Record;
                        if(buffer[p]!=70||(buffer[p+22]&1)==0||!Tagged(buffer.AsSpan(p,Record)))continue;
                        int id=I32(buffer,p+44);
                        Require(id>=0&&id<MaxSlots&&id%4==s&&id<slots.Length*8,"发现无法解释的在用文件记录。");
                        Require(lostSlots||Has(slots,id),"文件记录与位图冲突。");
                        int vc=id/4;
                        if(locations.TryGetValue(vc,out var prior))Require(prior==c,"存在重复或冲突的文件记录。");
                        else locations.Add(vc,c);
                        high=Math.Max(high,id);
                    }
                }
                start+=n;
            }
        }
        Require(high>=24&&high<slots.Length*8,"缺少有效的文件表范围。");
        var layout=new List<Run>();
        int count=known;
        if(high>=known*4){
            Require(known%64==0,"无法确认扩容边界。");
            count=(high/256+1)*64;
        }
        Require(count*4<=slots.Length*8,"旧文件表位图容量不足。");
        long previous=-1;
        for(int i=0;i<count;i++){
            if(!locations.TryGetValue(i,out long c)){
                Require(i*4>high&&previous>=0,"扩容区域存在无法定位的空洞。");
                c=previous+1;
                Require(Zero(Read(At(c),Cluster)),"扩容末端存在不明数据。");
            }
            if(layout.Count==0||previous+1!=c)layout.Add(new(c,1));
            else layout[^1]=new(layout[^1].Lcn,layout[^1].Count+1);
            previous=c;
        }
        if(count>known&&!lostVolume)Require(previous+1<clusters&&!Has(volume,previous+1),"扩容末端缺少明确边界。");
        var anchor=Expand(old,table,layout);
        patches.Add((At(first),anchor));patches.Add((At(mirror),anchor));
        var calculated=new byte[volume.Length];
        var flags=new byte[slots.Length];
        int number=0,live=0;
        foreach(var range in layout){
            for(long c=range.Lcn;c<range.Lcn+range.Count;c++){
                var block=Read(At(c),Cluster);
                for(int s=0;s<4;s++,number++){
                    var record=number==0?anchor:block[(s*Record)..((s+1)*Record)];
                    bool active=(record[22]&1)!=0;
                    Require(lostSlots?active==(number<=high&&number is not (>=16 and <24)):active==Has(slots,number),
                        $"记录 {number} 存在空缺或位图冲突。");
                    if(!active)continue;
                    Require(I32(record,44)==number,"文件记录编号不一致。");
                    Set(flags,number);live++;
                    foreach(var attr in Parse(record))
                        foreach(var r in attr.Runs){
                            if(r.Lcn<0)continue;
                            Claim(calculated,r);
                        }
                }
            }
        }
        for(long i=clusters;i<calculated.LongLength*8;i++)Set(calculated,i);
        if(lostVolume)Bitmap(mapAttr,calculated.Length,calculated);
        else Require(volume.SequenceEqual(calculated),"卷位图与文件实际占用不符。");
        if(lostSlots)Bitmap(slotsAttr,flags.Length,flags);
        else Require(slots.SequenceEqual(flags),"在用文件记录不完整。");
        return $"分区 LBA {lba}，主文件表 {layout.Count} 段，核对了 {live} 条在用记录。\n"+
            (lostVolume?"已重建卷位图。":lostSlots?"已重建文件表位图。":"两种位图均已核对。");
    }

    public void Copy(string temp){
        using var output=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None);
        source.Position=0;source.CopyTo(output,4*1024*1024);
        Require(output.Length==source.Length,"镜像复制未完成。");
        foreach(var (offset,bytes) in patches){
            Require(offset>=origin&&offset<=origin+clusters*Cluster-bytes.Length,"修补位置越界。");
            output.Position=offset;output.Write(bytes);
        }
        output.Flush(true);
    }

    static void Local(string path){
        Require(Path.IsPathFullyQualified(path)&&path.Length>3&&char.IsAsciiLetter(path[0])&&path[1]==':'&&
            path[2]=='\\'&&!path[2..].Contains(':')&&new DriveInfo(path[..3]).DriveType is DriveType.Fixed or DriveType.Removable,
            "仅允许本地普通文件。");
        string at=path[..3];
        foreach(var part in path[3..].Split('\\')){
            at=Path.Combine(at,part);
            Require(!part.EndsWith('.')&&!part.EndsWith(' ')&&(!Path.Exists(at)||
                (File.GetAttributes(at)&FileAttributes.ReparsePoint)==0),"不能使用链接或重解析路径。");
        }
    }
    public static async Task<Result> Execute(Dictionary<string,string> fields,Func<string,List<string>,Task<Result>> run){
        string raw=fields["rawimage"],zip=fields["zip"],dest=fields["rawout"];
        Local(raw);Local(zip);Local(dest);
        string parent=Path.GetDirectoryName(dest)!;
        Require(!Path.Exists(dest)&&Directory.Exists(parent)&&
            Path.GetExtension(dest).ToLowerInvariant() is ".img" or ".raw","请指定不存在的 .img 或 .raw 输出文件。");
        using var locked=new FileStream(raw,FileMode.Open,FileAccess.Read,FileShare.Read);
        using var archive=new FileStream(zip,FileMode.Open,FileAccess.Read,FileShare.Read);
        void Space(){
            Require(GetDiskFreeSpaceExW(parent,out var available,IntPtr.Zero,IntPtr.Zero),"无法读取输出目录的可用空间。");
            Require(available>(ulong)locked.Length,"可用空间不足，请预留整盘副本和元数据校验空间。");
        }
        Space();
        string work=Path.Combine(parent,".rebuild-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        string P(string s)=>Path.Combine(work,s);
        async Task<string> Call(string phase,string script,params string[] args){
            var result=await run(script,[..args]);
            if(result.Code!=0)throw new InvalidDataException(phase+"未通过。\n"+result.Text);
            return result.Output;
        }
        try{
            await Call("ZIP 校验",@"tools\metadata","-Mode","Unpack","-Bundle",zip,"-Output",P("history"));
            await Call("历史元数据审核","","baseline","--bundle",P("history"),"--output",P("audit"));
            var scan=JsonSerializer.Deserialize<JsonElement>(await Call("分区检查","","scan","--source",raw,"--sector-size","512"));
            var job=new ImageRebuild(locked);
            string summary;
            try{summary=job.Plan(P("history"),scan);}
            catch(Exception ex) when(ex is InvalidOperationException or ArgumentException or KeyNotFoundException or OverflowException){
                throw new InvalidDataException("分区、文件记录或区段布局无法唯一确认，未生成副本。",ex);
            }
            Space();
            string candidate=P("candidate.img");
            job.Copy(candidate);
            await Call("副本目录复读","","backup","--source",candidate,"--sector-size","512","--scope","directories",
                "--partition-start",(job.origin/512).ToString(),"--dest",P("check"));
            await Call("副本元数据审核","","baseline","--bundle",P("check"),"--output",P("validation"));
            File.Move(candidate,dest,false);
            return new(0,summary+"\n副本已通过目录复读和元数据审核。未运行 CHKDSK，未核对文件内容。请保留原镜像。","");
        }finally{
            if(Directory.Exists(work)&&!File.GetAttributes(work).HasFlag(FileAttributes.ReparsePoint))
                Directory.Delete(work,true);
        }
    }
}
