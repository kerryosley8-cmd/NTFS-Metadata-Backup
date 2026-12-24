using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using Microsoft.Win32;
using System.Windows.Threading;
using System.Diagnostics;

namespace DiskCenter;
public partial class App:Application {}
public partial class Main:Window {
    Disk[] disks=[];
    Disk? current;
    Part? part;
    bool busy, sync;
    int group;
    readonly List<string> history=[];
    readonly Dictionary<string,Control> controls=[];
    readonly Dictionary<int,FrameworkElement> rows=[];
    static Brush ColorOf(string color)=>(Brush)new BrushConverter().ConvertFromString(color)!;
    static string SizeOf(long bytes) {
        if(bytes<0)return "—";
        double n=bytes; int i=0;
        while(n>=1024&&i<4){n/=1024;i++;}
        return $"{n:0.##} "+new[]{"B","KB","MB","GB","TB"}[i];
    }
    record Row(Disk Disk,Part P) {
        public string Device=>"磁盘 "+Disk.No;
        public string Name=>P.Label;
        public string Format=>P.Fs==""?"未识别":P.Fs;
        public string State=>Disk.Offline?"脱机":P.Kind switch {"System"=>"EFI 系统分区","Recovery"=>"恢复分区","Reserved"=>"保留分区",_=>Disk.SystemDisk&&P.Letter==Environment.SystemDirectory[..1]?"联机 · 启动卷":Disk.Status};
        public long Bytes=>P.Total>0?P.Total:P.Size;
        public long Available=>P.Free;
        public string Size=>SizeOf(Bytes);
        public string Free=>SizeOf(P.Free);
        public double Used=>P.Percent;
        public string Percent=>P.Free<0?"—":$"{Used:0}%";
        public string Meter=>Used>=90?"#D5772B":"#3479D4";
    }
    public Main(){
        InitializeComponent();
        Volumes.SizeChanged+=(_,_)=>{
            double w=Volumes.ActualWidth;
            foreach(var (index,limit) in new[]{(2,745),(3,860),(5,650),(6,530)})
                Volumes.Columns[index].Visibility=w>=limit?Visibility.Visible:Visibility.Collapsed;
        };
        Width=Math.Min(Width,SystemParameters.WorkArea.Width);
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        Privilege.Text=Engine.Admin?"管理员模式":"普通权限   ·   物理盘操作可能需要管理员";
        Group.ItemsSource=new[]{"恢复信息与 ZIP","目录包与提取","磁盘与离线备份","磁盘镜像","在线文件与快照","链接与 EFS","恢复材料"};
        Volumes.PreviewMouseLeftButtonUp+=(_,e)=>{
            if(ItemsControl.ContainerFromElement(Volumes,e.OriginalSource as DependencyObject) is DataGridRow {Item:Row row} && Panel.Visibility!=Visibility.Visible)
                Choose(row.Disk,row.P);
        };
        Loaded+=async (_,_)=>await Reload();
        Closing+=(_,e)=>{if(busy){e.Cancel=true;Status.Text="任务尚未结束，请等待安全退出。";}};
        SizeChanged+=(_,_)=>Panel.Width=Math.Clamp(ActualWidth*.31,325,420);
    }
    void Lock(bool value){
        busy=value;Overview.IsEnabled=Toolbar.IsEnabled=Settings.IsEnabled=ClosePanel.IsEnabled=Run.IsEnabled=!value;
    }
    async void RefreshClick(object s,RoutedEventArgs e)=>await Reload();
    async Task Reload(){
        Lock(true);HidePane();current=null;part=null;Operate.IsEnabled=false;Selected.Text="选择卷或下方磁盘";
        Volumes.ItemsSource=null;Maps.Children.Clear();rows.Clear();Summary.Text="";VolumeTitle.Text="卷列表";DiskTitle.Text="物理磁盘";
        Status.Text="正在读取 Windows 存储信息…";
        try{
            disks=await Engine.Inventory();
            var list=disks.SelectMany(d=>d.Parts.Where(p=>p.Guid!=""||p.Letter!=""||p.Fs!="").Select(p=>new Row(d,p))).ToArray();
            Volumes.ItemsSource=list;
            VolumeTitle.Text=$"卷列表   ·   {list.Length}";
            DiskTitle.Text=$"物理磁盘   ·   {disks.Length}";
            DrawMaps();
            Summary.Text=$"{disks.Length} 块磁盘    {list.Length} 个卷    {disks.Sum(d=>d.Parts.Length)} 个分区";
            Status.Text=disks.Length==0?"未发现磁盘，可打开备份包与镜像。":"点击卷、磁盘或分区查看操作   ·   分区图按可读性调整比例";
        }catch(Exception ex){disks=[];Status.Text="读取失败，请刷新";Maps.Children.Add(LabelOf(ex.Message,13,"#B43B28",true));}
        finally{Lock(false);}
    }
    static TextBlock LabelOf(string t,double size=13,string color="#213550",bool wrap=false)=>new(){
        Text=t,FontSize=size,Foreground=ColorOf(color),TextTrimming=TextTrimming.CharacterEllipsis,
        TextWrapping=wrap?TextWrapping.Wrap:TextWrapping.NoWrap,ToolTip=t,Margin=new(0,1,0,1)};
    static void Id(DependencyObject el,string name)=>AutomationProperties.SetAutomationId(el,name);
    void DrawMaps(){
        Maps.Children.Clear();rows.Clear();
        foreach(var d in disks){
            var grid=new Grid{Margin=new(0,0,0,7)};
            rows[d.No]=grid;Maps.Children.Add(grid);
            grid.ColumnDefinitions.Add(new(){Width=new(165)});
            var title=new StackPanel();
            var head=LabelOf($"磁盘 {d.No}   ·   {d.Status}"+(d.SystemDisk?"   系统":""),
                14,d.Offline?"#98560E":"#143566");
            head.FontWeight=FontWeights.SemiBold;title.Children.Add(head);
            title.Children.Add(LabelOf(d.Model,12));
            title.Children.Add(LabelOf($"{SizeOf(d.Size)}   {d.Style}   {d.Bus}",12,"#526881"));
            var b=new Button{HorizontalContentAlignment=HorizontalAlignment.Stretch,Content=title,Padding=new(10,8,10,8),
                Background=ColorOf(current==d?"#DCEAFF":"#F2F6FB"),BorderBrush=ColorOf(current==d?"#2264BF":"#D1DBE8")};
            Id(b,"disk"+d.No);b.Click+=(_,_)=>Choose(d,null);grid.Children.Add(b);
            void Zone(Part? p,long size,string? note=null){
                int col=grid.ColumnDefinitions.Count;
                grid.ColumnDefinitions.Add(new(){Width=new(Math.Max(.13,(double)size/Math.Max(1,d.Size)),GridUnitType.Star),MinWidth=94});
                var special=p?.Kind is "System" or "Reserved" or "Recovery";
                var color=p==null?"#344257":special?"#158179":"#2264BF";
                var stack=new StackPanel{Margin=new(9,5,7,6)};
                var name=LabelOf(note??p!.Label);name.FontWeight=FontWeights.SemiBold;
                stack.Children.Add(name);
                stack.Children.Add(LabelOf($"{SizeOf(size)}   {p?.Fs}",12));
                stack.Children.Add(LabelOf(p==null?"":p.Free<0?(p.Letter!=""?"空间未知":$"分区 {p.No}"):$"可用 {SizeOf(p.Free)}",12,"#53677F"));
                var box=new DockPanel();
                var stripe=new Border{Height=6,Background=ColorOf(color)};
                DockPanel.SetDock(stripe,Dock.Top);box.Children.Add(stripe);box.Children.Add(stack);
                var pick=current==d&&part==p&&p!=null;
                var btn=new Button{Content=box,Padding=new(0),HorizontalContentAlignment=HorizontalAlignment.Stretch,
                    VerticalContentAlignment=VerticalAlignment.Stretch,Margin=new(4,0,0,0),
                    Background=ColorOf(pick?"#E1EFFF":"#FFFFFF"),BorderBrush=ColorOf(pick?"#155AC0":"#CCD6E4"),
                    ToolTip=p==null?note:$"{p.Label}   {SizeOf(size)}   {p.Fs}\n分区 {p.No}   偏移 {p.Offset:N0} 字节"};
                Id(btn,$"disk{d.No}part{col}");btn.Click+=(_,_)=>Choose(d,p);
                Grid.SetColumn(btn,col);grid.Children.Add(btn);
            }
            long end=0;
            if(d.Warning!=""||d.Parts.Length==0)Zone(null,d.Size,d.Warning!=""?"分区信息不可用":d.Offline?"磁盘已脱机":"未检测到分区");
            else{
                foreach(var p in d.Parts){
                    if(p.Offset-end>=16*1024*1024)Zone(null,p.Offset-end,"未分配");
                    Zone(p,p.Size);end=p.Offset+p.Size;
                }
                if(d.Size-end>=16*1024*1024)Zone(null,d.Size-end,"未分配");
            }
            if(grid.ColumnDefinitions.Count>3){
                var scroll=new ScrollViewer{HorizontalScrollBarVisibility=ScrollBarVisibility.Auto,VerticalScrollBarVisibility=ScrollBarVisibility.Disabled};
                scroll.SizeChanged+=(_,_)=>grid.MinWidth=Math.Max(0,scroll.ActualWidth-1);Maps.Children.Remove(grid);scroll.Content=grid;Maps.Children.Add(scroll);
            }
        }
    }
    void VolumeChanged(object sender,SelectionChangedEventArgs e){
        if(!sync&&Volumes.SelectedItem is Row row)Choose(row.Disk,row.P);
    }
    void Choose(Disk? disk,Part? p){
        if(busy)return;
        current=disk;part=p;
        sync=true;
        Volumes.SelectedItem=Volumes.Items.OfType<Row>().FirstOrDefault(r=>r.Disk==disk&&r.P==p);
        if(Volumes.SelectedItem!=null)Volumes.ScrollIntoView(Volumes.SelectedItem);
        sync=false;
        Operate.IsEnabled=disk!=null;
        Selected.Text=disk==null?"选择卷或下方磁盘":$"磁盘 {disk.No}  /  "+(p?.Label??"整盘");
        DrawMaps();ShowJobs();
        if(disk!=null)Dispatcher.BeginInvoke(()=>rows.GetValueOrDefault(disk.No)?.BringIntoView(),DispatcherPriority.Loaded);
    }
    void ShowJobs(){
        Panel.Visibility=Settings.Visibility=Run.Visibility=Visibility.Visible;
        Heading.Text=current==null?"备份包与镜像":Selected.Text;
        Identity.Text=current==null?"独立处理备份包或 RAW 文件，不使用已连接的物理盘。":
            $"{current.Model}  ·  {SizeOf(current.Size)}  ·  {current.Style}  ·  {current.Status}\n"+
            $"序列号  {(string.IsNullOrWhiteSpace(current.Serial)?"未知":current.Serial.Trim())}   ·   {current.Sector} B / 扇区"+
            (part==null?"":$"\n分区 {part.No}   {part.Fs}   {SizeOf(part.Size)}")+
            (current.Warning==""?"":"\n"+current.Warning);
        if(part?.Letter.Length>0&&part.Fs=="") Identity.Text+="\nWindows 未返回文件系统，已停用在线元数据采集。";
        var online=part?.Fs=="NTFS"&&part.Guid!=""&&current?.Offline==false;
        Group.SelectedIndex=current==null||online?0:2;
        ChangeGroup();
        if(current==null)ActionList.SelectedIndex=1;
        PaneScroll.ScrollToTop();
    }
    void HidePane()=>Panel.Visibility=Visibility.Collapsed;
    void CloseClick(object sender,RoutedEventArgs e)=>HidePane();
    void PackagesClick(object sender,RoutedEventArgs e)=>Choose(null,null);
    void OperateClick(object sender,RoutedEventArgs e)=>ShowJobs();
    void HistoryClick(object sender,RoutedEventArgs e){
        Panel.Visibility=Visibility.Visible;Settings.Visibility=Run.Visibility=Visibility.Collapsed;
        Heading.Text="任务记录";Identity.Text="仅保留本次打开期间的任务结果";
        Report(history.Count==0?"暂无任务":$"{history.Count} 项任务",string.Join("\n\n",history));PaneScroll.ScrollToTop();
    }
    void GroupChanged(object sender,SelectionChangedEventArgs e)=>ChangeGroup();
    void ChangeGroup(){
        int[] offsets=[0,5,10,17,20,25,28,31];
        group=Group.SelectedIndex;if(group<0)return;
        var jobs=Job.All[offsets[group]..offsets[group+1]];
        ActionList.ItemsSource=group==3?jobs.Append(Job.Rebuild).ToArray():jobs;
        ActionList.SelectedIndex=0;
    }
    void Report(string title,string text,bool error=false){
        Outcome.Text=title;Outcome.Foreground=ColorOf(error?"#B44924":"#146553");
        Details.Text=text;Details.Visibility=text==""?Visibility.Collapsed:Visibility.Visible;
    }

    static readonly Dictionary<string,string> Labels=new(){
        ["rawimage"]="故障整盘 RAW 镜像（只读）",
        ["zip"]="备份 ZIP",["zipout"]="保存到新 ZIP",["bundle"]="备份目录",["Bundle"]="在线版本目录",
        ["src"]="RAW 镜像",["data"]="RAW 数据源",["sector"]="逻辑扇区大小（字节）",["scope"]="采集范围",
        ["dir"]="新建备份目录",["out"]="新建输出目录",["physical"]="物理盘",["dest"]="目标目录",
        ["lba"]="起始 LBA（留空处理全部分区）",["path"]="卷内路径，如 /照片/a.jpg（可选）",
        ["alloc"]="已分配块依据目录（可选）",["resume"]="续传中断的 RAW 镜像任务",
        ["sqlite"]="新建 SQLite 文件",["rawout"]="新建 RAW 文件",["snap"]="已有快照 GUID（留空使用选中卷）",
        ["previous"]="上一版本目录（可选）",["folder"]="卷内相对目录，如 照片\\旅行",
        ["acl"]="恢复 ACL 与所有者",["links"]="恢复链接",["meta"]="重解析元数据文件",
        ["root"]="恢复根目录",["link"]="新链接路径",["file"]="加密文件",["File"]="输入文件",
        ["newfile"]="新建输出文件",["pass"]="保护口令（至少 12 个字符）"
    };
    static readonly string[] scopes=["directories","system-extended","system","system-core","boot-mft"];
    static bool IsOutput(string k)=>k is "out" or "dir" or "link" or "newfile" or "zipout" or "sqlite" or "rawout";
    static bool Source(string k)=>k is "physical" or "data" or "src";
    static bool IsFolder(string k)=>k is "bundle" or "Bundle" or "root" or "previous" or "alloc" or "dest";
    void ActionChanged(object sender,SelectionChangedEventArgs e){
        if(ActionList.SelectedItem is not Job job)return;
        Fields.Children.Clear();controls.Clear();Report("","");Run.IsEnabled=true;
        Hint.Text=job.Hint;
        string block="";
        foreach(var k in job.Fields){
            if(k=="vol"){
                if(part?.Fs!="NTFS"||part.Guid==""||current?.Offline!=false)block="请在卷列表选择一个联机 NTFS 卷。";
                continue;
            }
            if(k=="physical"&&current==null){block="请先选中物理磁盘。";continue;}
            if(Source(k)&&current!=null){
                Fields.Children.Add(LabelOf("源设备   "+current.Device,13,"#254E83"));
                if(part!=null&&!job.Uses("lba"))
                    Fields.Children.Add(LabelOf("当前操作按整块物理盘处理，不限于选中分区。",13,"#98560E",true));
                if(current.Offline==false&&job.Command is not ("scan" or "check-target"))
                    block="此操作需要已脱机的数据盘。程序不会自动脱机。可改用“备份包与镜像”选择 RAW 文件。";
                continue;
            }
            if(current!=null&&k is "sector" or "resume")continue;
            Control control;
            if(k is "acl" or "links" or "resume"){
                control=new CheckBox{Content=Labels[k],Margin=new(0,12,0,0)};Fields.Children.Add(control);
            }else{
                var caption=job==Job.Rebuild?k switch{"zip"=>"同盘历史备份 ZIP","rawout"=>"新副本文件（.img 或 .raw）",_=>Labels[k]}:Labels[k];
                var label=LabelOf(caption,13,"#213550",true);label.Margin=new(0,11,0,5);Fields.Children.Add(label);
                var line=new DockPanel();Fields.Children.Add(line);
                if(k=="pass")control=new PasswordBox{Padding=new(6),MaxLength=4096};
                else if(k is "scope" or "sector"){
                    control=new ComboBox{ItemsSource=k=="sector"?new[]{"512","4096"}:
                        new[]{"完整目录与映射","扩展系统元数据","系统元数据","核心系统元数据","引导区与 MFT"},SelectedIndex=0};
                }else{
                    var box=new TextBox();control=box;
                    if(k=="lba"&&current?.Sector>0&&part!=null)box.Text=(part.Offset/current.Sector).ToString();
                    if(k is not ("path" or "lba" or "snap" or "folder")){
                        var browse=new Button{Content="浏览",Margin=new(6,0,0,0),Padding=new(9,4,9,4)};
                        Id(browse,"browse_"+k);browse.Click+=(_,_)=>Browse(k,box);
                        DockPanel.SetDock(browse,Dock.Right);line.Children.Add(browse);
                    }
                }
                line.Children.Add(control);
            }
            Id(control,"field_"+k);AutomationProperties.SetName(control,Labels[k]);controls[k]=control;
        }
        if(block!=""){Report(block,"",true);Run.IsEnabled=false;}
        PaneScroll.ScrollToTop();
    }
    void Browse(string k,TextBox box){
        if(k=="zipout"){
            try{
                var picker=new ZipDestination(disks,ActionList.SelectedItem is Job job&&job.Uses("vol")?current:null,box.Text){Owner=this};
                if(picker.ShowDialog()==true){box.Text=picker.Result;Report("已选择保存位置，尚未开始备份。","");}
            }catch(Exception ex){Report("无法打开位置选择器，可直接填写完整 ZIP 路径。",ex.Message,true);}
            return;
        }
        if(IsFolder(k)){
            var pick=new OpenFolderDialog{Title=Labels[k]};
            if(pick.ShowDialog(this)==true)box.Text=pick.FolderName;
        }else if(IsOutput(k)){
            var ext=k switch{"sqlite"=>".sqlite","rawout"=>".img",_=>""};
            var save=new SaveFileDialog{Title=k is "dir" or "out"?"选择父目录，输入要新建的目录名":Labels[k],
                DefaultExt=ext,AddExtension=ext!="",FileName="NTFS-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+ext};
            if(save.ShowDialog(this)==true)box.Text=save.FileName;
        }else{
            var open=new OpenFileDialog{Title=Labels[k],Filter=k=="zip"?"ZIP|*.zip|所有文件|*.*":"所有文件|*.*"};
            if(open.ShowDialog(this)==true)box.Text=open.FileName;
        }
    }
    Dictionary<string,string> Values(Job job){
        Dictionary<string,string> v=[];
        foreach(var k in job.Fields){
            if(current!=null&&Source(k)){v.Add(k,current.Device);continue;}
            if(!controls.TryGetValue(k,out var control))continue;
            if(control is PasswordBox pass){
                using var pw=pass.SecurePassword;
                if(pw.Length<12)throw new Exception("口令至少需要 12 个字符。");
                continue;
            }
            if(control is CheckBox check){if(check.IsChecked==true)v.Add(k,"✓");continue;}
            var t=control is ComboBox cb?(k=="scope"?scopes[cb.SelectedIndex]:(string)cb.SelectedItem):((TextBox)control).Text.Trim();
            if(t==""&&k is not ("lba" or "path" or "alloc" or "previous" or "snap"))throw new Exception("请填写"+Labels[k]);
            if(k=="snap"&&t==""&&(part==null||part.Guid==""||current?.Offline!=false))throw new Exception("请选择可用卷，或填写已有快照 GUID。");
            if(t!=""&&k=="snap")t=Guid.Parse(t).ToString("B");
            if(t!=""&&k=="lba"&&!ulong.TryParse(t,out _))throw new Exception("起始 LBA 需要非负整数。");
            if(k=="folder"&&(Path.IsPathRooted(t)||t.StartsWith('-')))throw new Exception("请填写卷内相对目录。");
            if(k=="path"&&t!=""&&!t.StartsWith('/'))throw new Exception("卷内路径应以 / 开头。");
            if(t!=""&&k is not ("lba" or "sector" or "scope" or "path" or "snap" or "folder")){
                if(!Path.IsPathFullyQualified(t)||t.StartsWith(@"\\")||t[1]!=':'||t[2..].Contains(':'))throw new Exception("请选择本地绝对路径。");
                t=Path.GetFullPath(t);
                if(IsOutput(k)){
                    if(Path.Exists(t)||!Directory.Exists(Path.GetDirectoryName(t)))throw new Exception("输出必须使用新名称且父目录已存在。");
                    if(k=="zipout"&&!t.EndsWith(".zip",StringComparison.OrdinalIgnoreCase))throw new Exception("输出名需以 .zip 结尾。");
                }else if(!(IsFolder(k)?Directory.Exists(t):File.Exists(t)))throw new Exception("找不到"+Labels[k]+"。");
            }
            v.Add(k,t);
        }
        return v;
    }
    async void RunClick(object sender,RoutedEventArgs e){
        if(busy||ActionList.SelectedItem is not Job job)return;
        try{
            var v=Values(job);
            var summary=string.Join("\n",v.Where(p=>p.Value!="").Select(p=>
                (Source(p.Key)&&current!=null?"物理数据源":Labels[p.Key])+"   "+p.Value));
            if(current!=null&&job.Fields.Any(Source)&&(!job.Uses("lba")||v["lba"]==""))
                summary="范围   整块物理盘\n"+summary;
            var origin=job.Uses("vol")||job.Uses("snap")&&v["snap"]==""||current!=null&&job.Fields.Any(Source)
                ?Selected.Text+"\n"+Identity.Text+"\n":"";
            if(MessageBox.Show(this,job.Name+"\n\n"+origin+summary+"\n\n"+job.Hint+"\n确认执行？","核对操作",
                MessageBoxButton.OKCancel,MessageBoxImage.Question,MessageBoxResult.Cancel)!=MessageBoxResult.OK)return;
            Lock(true);
            using var secret=(controls.GetValueOrDefault("pass") as PasswordBox)?.SecurePassword;
            (controls.GetValueOrDefault("pass") as PasswordBox)?.Clear();
            var watch=Stopwatch.StartNew();
            var timer=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
            timer.Tick+=(_,_)=>Status.Text=$"{job.Name}   ·   正在执行   {watch.Elapsed:hh\\:mm\\:ss}";
            Report(job==Job.Rebuild?"正在检查或生成副本，可能需要扫描整盘…":"正在执行，请等待…","");Status.Text=job.Name+"   ·   正在执行";timer.Start();
            Result result;
            try{result=await Engine.Run(job,current,part,v,secret);}
            finally{timer.Stop();}
            var title=result.Code switch{0=>"操作完成",2=>"未完整完成，请核对报告",_=>"操作失败"};
            if(result.Code==0&&(job.Command.StartsWith("verify")||job.Mode=="Verify"))title="校验通过";
            if(result.Code==0&&job.Command=="metadata"&&job.Mode=="Backup")title="已保存 ZIP，通过健康审核";
            if(job==Job.Rebuild)title=result.Code==0?"已生成候选副本，待核对文件":"重建未完成";
            if(result.Code==0&&(job.Command=="recover"||job.Mode=="Recover"))title="已导出，请核对候选文件";
            var dest=v.FirstOrDefault(p=>IsOutput(p.Key)).Value;
            var text=(title=="校验通过"?"已完成所选范围的完整性检查。\n":"")+(dest!=null?"输出位置  "+dest+"\n":"")+result.Text;
            if(text.Length>32000)text=text[..32000]+"\n显示已截断";
            Status.Text=job.Name+"   ·   "+title;Report(title,text,result.Code!=0);
            history.Insert(0,$"{DateTime.Now:HH:mm:ss}  {Status.Text}\n{origin}{text}");
        }catch(Exception ex){
            Status.Text=job.Name+"   ·   "+(busy?"执行失败":"请核对填写内容");
            Report(Status.Text,ex.Message,true);
            if(busy)history.Insert(0,Status.Text+"\n"+ex.Message);
        }finally{
            if(busy)Lock(false);
            PaneScroll.ScrollToEnd();
        }
    }
}
