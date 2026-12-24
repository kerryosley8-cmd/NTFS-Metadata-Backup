using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Text.RegularExpressions;

namespace DiskCenter;

public partial class ZipDestination : Window {
    readonly HashSet<char> excluded;
    public string Result {get;private set;}="";
    const string Ready="确定后只回填路径，请在主窗口核对并执行。";
    public ZipDestination(IEnumerable<Disk> disks,Disk? source,string existing) {
        InitializeComponent();
        Width=Math.Min(Width,SystemParameters.WorkArea.Width);
        Height=Math.Min(Height,SystemParameters.WorkArea.Height);
        excluded=(source?.Parts??[]).Where(p=>p.Letter.Length==1).Select(p=>char.ToUpperInvariant(p.Letter[0])).ToHashSet();
        Instruction.Text=source==null?"请选择备份目录以外的位置。可以粘贴完整目录路径。":
            $"源盘为磁盘 {source.No}，请保存到另一块物理盘。已隐藏源盘的盘符。";
        foreach(var d in disks.Where(d=>!d.Offline&&d!=source))
            foreach(var p in d.Parts.Where(p=>p.Letter.Length==1&&p.Fs!="RAW"&&p.Fs!=""))
                Folders.Items.Add(Node(p.Letter+@":\",$"{p.Label}    ·    磁盘 {d.No}"));
        ZipName.Text="NTFS-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".zip";
        if(Path.IsPathFullyQualified(existing)&&!existing.StartsWith(@"\\")&&existing.Length>=3) {
            Folder.Text=Path.GetDirectoryName(existing)??"";
            if(Path.GetFileName(existing)!="") ZipName.Text=Path.GetFileName(existing);
        }
        Info(Folders.Items.Count==0?"没有可列出的目标盘，可直接填写已有的本地目录。":Ready);
    }
    void Info(string text,bool error=false){
        Notice.Foreground=error?Brushes.Firebrick:Brushes.DarkSlateBlue;
        Notice.Text=text;
    }
    TreeViewItem Node(string path,string title){
        var item=new TreeViewItem{Tag=path,Header=title,ToolTip=path,Padding=new Thickness(5,4,6,4)};
        item.Items.Add("展开以读取目录");
        item.Expanded+=async (_,e)=>{
            if(e.OriginalSource!=item)return;
            if(item.Items.Count==1&&item.Items[0] is string)await Populate(item);
        };
        return item;
    }
    async Task Populate(TreeViewItem node){
        string path=(string)node.Tag;
        node.Items.Clear();
        var loading=new TextBlock{Text="正在读取…"};
        node.Items.Add(loading);
        try {
            var dirs=await Task.Run(()=>new DirectoryInfo(path).EnumerateDirectories("*",new EnumerationOptions{
                RecurseSubdirectories=false,IgnoreInaccessible=false,
                AttributesToSkip=FileAttributes.System|FileAttributes.Hidden|FileAttributes.ReparsePoint
            }).OrderBy(d=>d.Name,StringComparer.CurrentCultureIgnoreCase).ToList());
            if(!node.Items.Contains(loading))return;
            node.Items.Clear();
            foreach(var d in dirs)node.Items.Add(Node(d.FullName,d.Name));
            if(dirs.Count==0)node.Items.Add("没有可显示的子目录，可在此新建文件夹。");
            Filter(Folders,Search.Text.Trim());
        } catch(Exception ex){
            node.Items.Clear();node.Items.Add("无法列出目录，请直接填写可访问的路径。");
            Info("无法列出 "+path+"  "+ex.Message,true);
        }
    }
    void Chosen(object sender,RoutedPropertyChangedEventArgs<object> e){
        if(e.NewValue is TreeViewItem n){Folder.Text=(string)n.Tag;Info(Ready);}
    }
    static bool Filter(ItemsControl parent,string text){
        bool matched=false;
        foreach(var item in parent.Items.OfType<TreeViewItem>()){
            bool child=item.IsExpanded&&Filter(item,text);
            bool show=parent is TreeView||child||((string)item.Header).Contains(text,StringComparison.OrdinalIgnoreCase);
            item.Visibility=show?Visibility.Visible:Visibility.Collapsed;
            matched|=show;
        }
        return matched;
    }
    void SearchChanged(object sender,TextChangedEventArgs e){if(Folders!=null)Filter(Folders,Search.Text.Trim());}
    static string LeafName(string name){
        if(string.IsNullOrWhiteSpace(name)||name.Length>255||name.IndexOfAny(Path.GetInvalidFileNameChars())>=0||
           name.EndsWith('.')||name.EndsWith(' ')||Regex.IsMatch(name,@"^(CON|PRN|AUX|NUL|COM[0-9¹²³]|LPT[0-9¹²³]|CONIN\$|CONOUT\$) *(\.|$)",RegexOptions.IgnoreCase))
            throw new IOException("名称无效，请输入单个名称，不能带路径或特殊字符。");
        return name;
    }
    string DirectoryPath(){
        var raw=Folder.Text.Trim().Replace('/','\\');
        if(!Regex.IsMatch(raw,@"^[a-zA-Z]:\\")||raw[2..].Contains(':'))
            throw new IOException(@"请选择文件夹，或输入完整目录路径，例如 E:\备份。");
        if(excluded.Contains(char.ToUpperInvariant(raw[0])))throw new IOException("不能保存在源磁盘上，请选另一块物理盘。");
        var path=Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
        var cursor=path[..3];
        if(new DriveInfo(cursor).DriveType is not (DriveType.Fixed or DriveType.Removable))
            throw new IOException("请选择可用的本地磁盘。");
        foreach(var piece in path[3..].Split('\\',StringSplitOptions.RemoveEmptyEntries)){
            cursor=Path.Combine(cursor,LeafName(piece));
            if(!Directory.Exists(cursor))throw new IOException("目录不存在或无法访问，请选择已有父目录，再点“新建文件夹”。");
            if(File.GetAttributes(cursor).HasFlag(FileAttributes.ReparsePoint))throw new IOException("请选择真实文件夹，不能经过目录链接。");
        }
        if(!Directory.Exists(path))throw new IOException("目录不可用，请换一个位置。");
        return path;
    }
    static TreeViewItem? Find(ItemsControl parent,string path){
        foreach(var n in parent.Items.OfType<TreeViewItem>()){
            if(string.Equals((string)n.Tag,path,StringComparison.OrdinalIgnoreCase))return n;
            var child=Find(n,path);if(child!=null)return child;
        }
        return null;
    }
    void SelectPath(string path,TreeViewItem? parent=null){
        Search.Clear();
        var n=Find(Folders,path);
        if(n==null){
            n=Node(path,parent==null?path:Path.GetFileName(path));
            if(parent==null)Folders.Items.Add(n);
            else {
                foreach(var placeholder in parent.Items.Cast<object>().Where(i=>i is not TreeViewItem).ToArray())parent.Items.Remove(placeholder);
                parent.Items.Add(n);parent.IsExpanded=true;
            }
        }
        for(var a=n.Parent as TreeViewItem;a!=null;a=a.Parent as TreeViewItem)a.IsExpanded=true;
        Folder.Text=path;n.IsSelected=true;n.IsExpanded=true;n.BringIntoView();Info(Ready);
    }
    void GoClick(object sender,RoutedEventArgs e){
        try{SelectPath(DirectoryPath());}catch(Exception ex){Info(ex.Message,true);}
    }
    void UpClick(object sender,RoutedEventArgs e){
        try{var p=DirectoryPath();SelectPath(Directory.GetParent(p)?.FullName??p);}catch(Exception ex){Info(ex.Message,true);}
    }
    void FolderKey(object s,KeyEventArgs e){if(e.Key==Key.Enter){e.Handled=true;GoClick(s,e);}}
    void LeafKey(object s,KeyEventArgs e){if(e.Key==Key.Enter){e.Handled=true;CreateClick(s,e);}}
    void NewClick(object s,RoutedEventArgs e){CreateRow.Visibility=Visibility.Visible;Leaf.Focus();Info("在上方保存目录中新建文件夹。");}
    void HideCreate(object s,RoutedEventArgs e){CreateRow.Visibility=Visibility.Collapsed;Leaf.Clear();Info(Ready);}
    void CreateClick(object s,RoutedEventArgs e){
        try{
            var parent=DirectoryPath();
            var path=Path.Combine(parent,LeafName(Leaf.Text));
            if(Path.Exists(path))throw new IOException("该名称已存在，请换个名称。");
            Directory.CreateDirectory(path);
            HideCreate(s,e);SelectPath(path,Find(Folders,parent));
        }catch(Exception ex){Info(ex.Message,true);}
    }
    void ConfirmClick(object s,RoutedEventArgs e){
        try{
            if(CreateRow.Visibility==Visibility.Visible&&Leaf.Text!="")throw new IOException("请先创建文件夹或收起新建栏。");
            var name=LeafName(ZipName.Text);
            if(!name.EndsWith(".zip",StringComparison.OrdinalIgnoreCase))name=LeafName(name+".zip");
            if(name.Length<=4)throw new IOException("请输入 ZIP 文件名。");
            var target=Path.Combine(DirectoryPath(),name);
            if(Path.Exists(target))throw new IOException("该名称已存在，请换一个文件名，旧备份不会被覆盖。");
            Result=target;DialogResult=true;
        }catch(Exception ex){Info(ex.Message,true);}
    }
}
