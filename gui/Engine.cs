using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Security;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace DiskCenter;

public record Part(int No,long Size,long Offset,string Kind,string Letter,string Name,string Fs,string Guid,long Free,long Total) {
    public string Label => (Name.Length>0?Name:Letter.Length>0?"本地磁盘":Kind switch{
        "Reserved"=>"保留分区","System"=>"EFI 系统分区","Recovery"=>"恢复分区",_=>"分区 "+No})+
        (Letter.Length>0?$" ({Letter}:)":"");
    public double Percent => Total<=0||Free<0?0:Math.Clamp(100.0*(Total-Free)/Total,0,100);
}
public record Disk(int No,string Model,string Bus,string Style,long Size,string Token,string Serial,string Path,bool Offline,bool SystemDisk,string Health,int Sector,Part[] Parts,string Warning) {
    public string Device => @"\\.\PhysicalDrive"+No;
    public string Status => Offline?"脱机":"联机";
    public string Title => $"磁盘 {No}   {Model}";
    public bool Matches(Disk b) => (Token.Length>0||Serial.Length>0) && No==b.No && Token==b.Token && Path==b.Path &&
        Size==b.Size && Serial==b.Serial && Offline==b.Offline && Sector==b.Sector && Style==b.Style;
}
record Result(int Code,string Output,string Error) {
    public string Text => (Output+"\n"+Error).Trim();
    public string Checked() => Code==0 ? Output : throw new Exception(Text.Length==0?"子进程未成功退出":Text);
}
record Job(string Name,string Command,string Options,string Hint="",string Mode="") {
    public string[] Fields => Options.Split(' ',StringSplitOptions.RemoveEmptyEntries);
    public bool Uses(string f)=>Fields.Contains(f);
    public static readonly Job Rebuild=new("重建 NTFS 镜像副本（实验）","rebuild-copy","rawimage zip rawout",
        "仅当主文件表入口和镜像均被清零时尝试重建。需同盘历史 ZIP 和整盘副本空间。只读源文件，不运行 CHKDSK。");
    public static Job[] All=[
        new("在线备份恢复信息","metadata","vol zipout","创建临时快照并保存元数据。请选另一块盘，ZIP 不含完整文件内容。","Backup"),
        new("校验 ZIP","metadata","zip","校验需要在压缩包旁临时解包。","Verify"),
        new("从 ZIP 故障提取","metadata","zip data path out","借助历史记录定位文件。候选内容需独立核对。","Recover"),
        new("目录包转 ZIP","metadata","bundle zipout","","Pack"),
        new("解包到新目录","metadata","zip out","","Unpack"),
        new("校验目录包","verify","bundle"),
        new("健康审核与建库","baseline","bundle out","检查健康状态并生成 files.sqlite 和审核报告。"),
        new("生成路径索引","index","bundle sqlite"),
        new("严格提取文件","extract","bundle data path lba out"),
        new("依据历史记录提取","recover","bundle data path lba out","不会修盘。候选内容需独立核对。"),
        new("扫描磁盘布局","scan","src sector"),
        new("检查目标位置","check-target","physical dest"),
        new("备份分区表","backup-layout","src sector dir"),
        new("离线备份元数据","backup","src sector scope lba dir"),
        new("离线备份文件","backup-files","src sector lba dir"),
        new("校验离线文件版本","verify-files","bundle"),
        new("还原离线文件版本","restore-files","bundle out","请选择备份包之外的新目录。"),
        new("制作磁盘镜像","image","src sector alloc resume out","留空分配信息即制作全盘镜像。仅 RAW 文件支持续传。"),
        new("校验镜像","verify-image","bundle"),
        new("还原为 RAW 文件","restore-image","bundle rawout","只生成新文件，请预留完整镜像所需的空间。"),
        new("在线备份文件夹","online","snap folder previous out","使用已有快照，或为选中卷创建临时快照。","Backup"),
        new("校验在线文件版本","online","Bundle","","Verify"),
        new("还原在线文件版本","online","Bundle out acl links","只对可信备份启用权限或链接还原。","Restore"),
        new("探测快照","online","snap","未指定已有快照时将为选中卷创建临时快照。","Probe"),
        new("制作快照卷镜像","online","snap out","按卷保存镜像，不含整盘分区表。","Image"),
        new("还原重解析点","online","meta root link","只还原指向恢复目录内已有目标的相对符号链接。","RestoreLink"),
        new("导出 EFS 文件","efs-export","file out"),
        new("导入 EFS 文件","efs-import","bundle newfile"),
        new("封装恢复材料","secret","File newfile pass","妥善保管口令，丢失后无法解密。","Seal"),
        new("校验恢复材料","secret","File pass","","Verify"),
        new("解封恢复材料","secret","File newfile pass","输出包含明文，请保存到安全位置。","Open")
    ];
}
static class Engine {
    static readonly string Home=AppContext.BaseDirectory;
    static string Shell => new[]{
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),@"PowerShell\7\pwsh.exe"),
    }.FirstOrDefault(File.Exists)??throw new Exception("需要 PowerShell 7.4 或以上版本，请安装到 Program Files\\PowerShell\\7。");
    public static bool Admin => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    static async Task<Result> Start(string script,List<string> args,SecureString? password=null){
        var info=new ProcessStartInfo(script==""?Path.Combine(Home,"ntfs-backup.exe"):Shell){
            WorkingDirectory=Home,UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true,
            RedirectStandardInput=password!=null,StandardOutputEncoding=Encoding.UTF8,StandardErrorEncoding=Encoding.UTF8};
        if(script!="") args.InsertRange(0,["-NoLogo","-NoProfile","-NonInteractive","-File",Path.Combine(Home,script+".ps1")]);
        foreach(var s in args) info.ArgumentList.Add(s);
        info.Environment["NO_COLOR"]="1";
        using var p=Process.Start(info)??throw new Exception("无法启动任务");
        var stdout=p.StandardOutput.ReadToEndAsync();
        var stderr=p.StandardError.ReadToEndAsync();
        if(password!=null){
            var ptr=Marshal.SecureStringToGlobalAllocUnicode(password);
            try{
                using var writer=new BinaryWriter(p.StandardInput.BaseStream);
                writer.Write(password.Length);
                for(int i=0;i<password.Length;i++)writer.Write(Marshal.ReadInt16(ptr,i*2));
            } finally {Marshal.ZeroFreeGlobalAllocUnicode(ptr);}
        }
        await p.WaitForExitAsync();
        return new(p.ExitCode,await stdout,await stderr);
    }
    public static async Task<Disk[]> Inventory()=>JsonSerializer.Deserialize<Disk[]>((await Start("inventory",[])).Checked())??[];
    public static async Task<Result> Run(Job job,Disk? disk,Part? part,Dictionary<string,string> values,SecureString? password){
        if(job==Job.Rebuild)
            return await Task.Run(()=>ImageRebuild.Execute(values,(script,args)=>Start(script,args)));
        List<string> a=[];
        var script=job.Command switch {"metadata" or "online"=>@"tools\"+job.Command,"secret"=>"secret",_=>""};
        if(script=="")a.Add(job.Command);else a.AddRange(["-Mode",job.Mode]);
        var physical=disk!=null && (job.Uses("physical")||job.Uses("data")||job.Uses("src"));
        var volume=job.Uses("vol")||(job.Uses("snap")&&values["snap"]=="");
        if(physical||volume){
            if(disk==null)throw new Exception("请先选择磁盘或卷。");
            var now=(await Inventory()).FirstOrDefault(d=>d.No==disk.No);
            if(now==null||!disk.Matches(now))throw new Exception("磁盘已变化或身份无法确认，请刷新后重选。");
            if(volume){
                if(part==null||part.Guid==""||!now.Parts.Any(p=>p.Guid==part.Guid&&p.Offset==part.Offset&&p.Size==part.Size))
                    throw new Exception("卷已变化，请刷新后重选。");
                a.AddRange(["-Volume",part.Guid]);
            }
            if(physical && job.Command is "backup" or "backup-layout" or "backup-files" or "image"){
                var scan=await Start("",["scan","--source",disk.Device]);
                using var doc=JsonDocument.Parse(scan.Checked());
                var id=doc.RootElement.GetProperty("disk").GetProperty("id").GetString();
                if(string.IsNullOrWhiteSpace(id))throw new Exception("无法确认分区表标识。");
                a.AddRange(["--disk-id",id]);
            }
        }
        foreach(var (key,val) in values){
            if(val=="")continue;
            var flag=key switch {
                "src" or "physical"=>"--source","data"=>script==""?"--data-source":"-DataSource",
                "sector"=>"--sector-size","lba"=>"--partition-start","scope"=>"--scope","dir" or "dest"=>"--dest",
                "bundle"=>script==""?"--bundle":"-Bundle","Bundle" or "zip"=>"-Bundle","path"=>script==""?"--path":"-FilePath",
                "meta"=>"-Metadata","root"=>"-Root","file"=>"--file","File"=>"-File","alloc"=>"--allocated-from",
                "snap"=>"-SnapshotId","folder"=>"-Folder","previous"=>"-Previous","acl"=>"-RestoreSecurity",
                "links"=>"-RestoreLinks","resume"=>"--resume",_=>script==""?"--output":"-Output"};
            a.Add(flag);
            if(key is not ("resume" or "links" or "acl"))a.Add(val);
        }
        return await Start(script,a,password);
    }
}
