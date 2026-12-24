#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Backup','Verify','Restore','Probe','Image','RestoreLink')][string]$Mode,
    [string]$SnapshotId, [string]$Volume, [string]$Folder, [string]$Bundle,
    [string]$Output, [string]$Previous, [switch]$RestoreSecurity, [switch]$RestoreLinks,
    [string]$Exe = "$PSScriptRoot\..\build\Release\ntfs-backup.exe",
    [string]$Metadata, [string]$Root
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$PSBoundParameters.ContainsKey('Exe') -and (Test-Path -LiteralPath "$PSScriptRoot\..\ntfs-backup.exe")) {
    $Exe="$PSScriptRoot\..\ntfs-backup.exe"
}
if (!('NtfsOnline' -as [type])) { Add-Type -Path "$PSScriptRoot\NtfsOnline.cs" }
$sections=[Security.AccessControl.AccessControlSections]'Owner,Group,Access'
function Assert-Leaf([string]$Name) {
    if (!$Name -or $Name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
        $Name -match '[. ]$|^(CON|CONIN\$|CONOUT\$|NUL|PRN|AUX|COM[0-9¹²³]|LPT[0-9¹²³]) *(\.|$)') {
        throw 'Unsafe file or stream name'
    }
}
function Assert-Relative([string]$Name) {
    if (!$Name -or [IO.Path]::IsPathRooted($Name)) { throw 'Expected a relative path' }
    foreach ($piece in $Name.Split('\')) { Assert-Leaf $piece }
}
function Assert-Plain([string]$Path) {
    $attributes=[IO.File]::GetAttributes($Path)
    if ($attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse traversal refused' }
}
function Local-Path([string]$Path,[switch]$New) {
    if (!$Path) {throw 'Missing local path'}
    $p=[IO.Path]::GetFullPath($Path,(Get-Location).Path).TrimEnd('\')
    if ($p -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($p.Substring(0,3)).DriveType -eq 'Network') {throw 'Expected a local path'}
    $cursor=$p.Substring(0,3)
    foreach ($part in $p.Substring(3).Split('\')) {
        Assert-Leaf $part
        $cursor=[IO.Path]::Combine($cursor,$part)
        if (!$New -or $cursor -ne $p) {Assert-Plain $cursor}
    }
    if ($New -and [IO.Path]::Exists($p)) { throw 'Output already exists' }
    return $p
}
function Read-Version([string]$Root) {
    foreach ($part in 'manifest.json','manifest.sha256','objects') {Assert-Plain "$Root\$part"}
    if ([IO.File]::ReadAllText("$Root\manifest.sha256") -cne [NtfsOnline]::Digest("$Root\manifest.json")) {throw 'Invalid version digest'}
    $m=[IO.File]::ReadAllText("$Root\manifest.json") | ConvertFrom-Json -Depth 20
    if ($m.format -ne 'ntfs-tree-1' -or !$m.items.Count) {throw 'Unsupported or empty version'}
    $paths=@{}
    $refs=@{}
    foreach ($item in $m.items) {
        if ($item.path -ne '') {Assert-Relative $item.path}
        if ($item.id -cnotmatch '^[a-f0-9]{8}-[a-f0-9]{16}$' -or $paths.ContainsKey($item.path) -or
            $item.kind -notin 'file','directory','link','efs') { throw 'Invalid version entry' }
        if ($item.path -eq '') {
            if ($item.kind -ne 'directory' -or $paths.Count) {throw 'Invalid version root'}
        } elseif ($paths[[IO.Path]::GetDirectoryName($item.path)] -ne 'directory') { throw 'Invalid parent' }
        $paths[$item.path]=$item.kind
        if ($refs.ContainsKey($item.id)) {
            if ($item.kind -notin 'file','efs' -or $refs[$item.id] -ne $item.kind -or $item.streams.Count) {throw 'Invalid hard link'}
            continue
        }
        $refs[$item.id]=$item.kind
        $names=@{}
        foreach ($s in $item.streams) {
            if ($s.name) {Assert-Leaf $s.name}
            if ($names.ContainsKey($s.name) -or $s.hash -cnotmatch '^[0-9A-F]{64}$') {throw 'Invalid stream entry'}
            $names[$s.name]=$true
            $object="$Root\objects\$($s.hash)"
            Assert-Plain $object
            if ([NtfsOnline]::Digest($object) -cne $s.hash) {throw 'Payload digest mismatch'}
        }
        if ($item.kind -ne 'directory' -and !$names.ContainsKey('')) {throw 'Missing data stream'}
        if ($item.kind -in 'efs','link' -and $item.streams.Count -ne 1) {throw 'Invalid special object'}
    }
    return $m
}
function Store-Object([string]$File,[string]$Known='') {
    $temp="$stage\incoming"
    $hash=[NtfsOnline]::Copy($File,$temp)
    if ($Known -and $hash -cne $Known) {throw 'Previous version changed during reuse'}
    $dest="$stage\objects\$hash"
    if ([IO.File]::Exists($dest)) {[IO.File]::Delete($temp)} else {[IO.File]::Move($temp,$dest)}
    return $hash
}
function Save-Streams([string]$Path,$List,[bool]$Directory) {
    foreach ($stream in (Get-Item -LiteralPath $Path -Stream * -Force)) {
        $name=if ($stream.Stream -eq ':$DATA') {''} else {$stream.Stream}
        if (!$name -and $Directory) {continue}
        $src=$Path
        if ($name) {Assert-Leaf $name; $src+=":$name"}
        $List.Add(@{name=$name;hash=(Store-Object $src)})
    }
}
function Get-Source([string]$Id) {
    $key=([guid]$Id).ToString('B')
    $snap=Get-CimInstance Win32_ShadowCopy -Filter "ID='$key'"
    if (!$snap -or $snap.State -ne 12 -or $snap.DeviceObject -notmatch '^\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy[0-9]+$') {throw 'Snapshot unavailable'}
    return $snap
}
function Start-Tree($snap) {
    Assert-Relative $Folder
    $device=$snap.DeviceObject
    $parent=$device
    foreach ($part in $Folder.Split('\')) { $parent+="\$part"; Assert-Plain $parent }
    if (![IO.Directory]::Exists($parent)) {throw 'Source directory unavailable'}
    $j=$null
    try {$j=[NtfsOnline]::Query($device)} catch {Write-Warning 'USN unavailable. Using a full version.'}
    $reason='initial'
    $prior=@{}
    $changes=$null
    if ($Previous) {
        $oldRoot=Local-Path $Previous
        if ($dest.StartsWith($oldRoot+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Output inside previous version'}
        $old=Read-Version $oldRoot
        $reason='source-changed'
        if ($old.volume -eq $snap.VolumeName -and $old.folder -ceq $Folder -and $old.rootId -eq [NtfsOnline]::Reference($parent) -and $old.journal) {
            $reason=[NtfsOnline]::Continuity($j,$old.journal.Id,$old.journal.Next)
            if ($reason -eq 'continuous') {
                try {
                    $changes=[NtfsOnline]::Changes($device,$j,$old.journal.Next)
                    foreach($entry in $old.items) {
                        if ($entry.kind -eq 'file' -and $entry.streams.Count) { $prior[$entry.id]=$entry }
                    }
                } catch { $reason='journal-gap'; $changes=$null; $prior.Clear() }
            }
        }
    }
    [NtfsOnline]::NewDirectory($stage)
    [NtfsOnline]::NewDirectory("$stage\objects")
    $items=[Collections.Generic.List[object]]::new()
    $queue=[Collections.Generic.Queue[string]]::new()
    $queue.Enqueue('')
    $seen=@{}
    $reused=0
    while($queue.Count) {
        $rel=$queue.Dequeue()
        $path=if ($rel) {"$parent\$rel"} else {$parent}
        $attr=[IO.File]::GetAttributes($path)
        $dir=[bool]($attr -band [IO.FileAttributes]::Directory)
        $id=[NtfsOnline]::Reference($path)
        $kind=if ($attr -band [IO.FileAttributes]::ReparsePoint) {'link'} elseif ($dir) {'directory'} elseif ($attr -band [IO.FileAttributes]::Encrypted) {'efs'} else {'file'}
        $streams=[Collections.Generic.List[object]]::new()
        $acl=''
        if ($kind -ne 'link') {
            $info=if($dir){[IO.DirectoryInfo]::new($path)}else{[IO.FileInfo]::new($path)}
            $acl=[IO.FileSystemAclExtensions]::GetAccessControl($info).GetSecurityDescriptorSddlForm($sections)
        }
        if ($kind -eq 'directory') {
            Save-Streams $path $streams $true
            foreach($child in [IO.Directory]::EnumerateFileSystemEntries($path)) {
                $leaf=[IO.Path]::GetFileName($child)
                Assert-Leaf $leaf
                if ($rel) {$queue.Enqueue("$rel\$leaf")} else {$queue.Enqueue($leaf)}
            }
        } elseif (!$seen.ContainsKey($id)) {
            $seen[$id]=$true
            if ($kind -eq 'link') {
                $bin="$stage\reparse.tmp"
                [IO.File]::WriteAllBytes($bin,[NtfsOnline]::Reparse($path))
                $streams.Add(@{name='';hash=(Store-Object $bin)})
                [IO.File]::Delete($bin)
            } elseif ($kind -eq 'efs') {
                $efs="$stage\efs-$id"
                & $Exe efs-export --file $path --output $efs
                if ($LASTEXITCODE) {throw 'EFS export failed'}
                $streams.Add(@{name='';hash=(Store-Object "$efs\encrypted.raw")})
                [IO.File]::Delete("$efs\encrypted.raw")
                [IO.File]::Delete("$efs\sha256.txt")
                [IO.Directory]::Delete($efs)
            } elseif ($prior.ContainsKey($id) -and !$changes.Contains($id.Substring(9))) {
                foreach ($s in $prior[$id].streams) {
                    $streams.Add(@{name=$s.name;hash=(Store-Object "$oldRoot\objects\$($s.hash)" $s.hash)})
                }
                $reused++
            } else {
                Save-Streams $path $streams $false
            }
        }
        $items.Add(@{path=$rel;kind=$kind;id=$id;acl=$acl;streams=$streams})
    }
    $again=Get-Source $snap.ID
    if ($again.DeviceObject -ne $device -or $again.VolumeName -ne $snap.VolumeName) {throw 'Snapshot identity changed'}
    $manifest=[ordered]@{format='ntfs-tree-1';snapshot=$snap.ID;provider=$snap.ProviderID;created=$snap.InstallDate.ToUniversalTime().ToString('o');volume=$snap.VolumeName;device=$device;folder=$Folder;rootId=$items[0].id;journal=$j;reason=$reason;reused=$reused;items=$items}
    [IO.File]::WriteAllText("$stage\manifest.json",($manifest|ConvertTo-Json -Depth 10 -Compress))
    [IO.File]::WriteAllText("$stage\manifest.sha256",[NtfsOnline]::Digest("$stage\manifest.json"))
    $null=Read-Version $stage
    [IO.Directory]::Move($stage,$dest)
    [pscustomobject]@{Mode='Backup';Items=$items.Count;Reason=$reason;Reused=$reused;Snapshot=$snap.ID}
}
function Security-Key([string]$Sddl) {
    $raw=[Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    if ($null -eq $raw.DiscretionaryAcl) {throw 'Null DACL is not supported'}
    $keys=[Collections.Generic.List[string]]::new()
    $keys.Add($raw.Owner.Value)
    $keys.Add($raw.Group.Value)
    $keys.Add([string]($raw.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected))
    # Windows may reorder adjacent ACEs of the same type. Keep allow/deny boundaries.
    $last=-1
    $group=0
    foreach ($ace in $raw.DiscretionaryAcl) {
        if ($ace.AceType -ne $last) { $group++; $last=$ace.AceType }
        $b=[byte[]]::new($ace.BinaryLength)
        $ace.GetBinaryForm($b,0)
        $b[1]=$b[1] -band 239
        $keys.Add("$group-"+[Convert]::ToHexString($b))
    }
    return ($keys[0],$keys[1],$keys[2],(($keys | Select-Object -Skip 3 | Sort-Object -CaseSensitive) -join ',')) -join ';'
}
function Restore-RelativeLink([string]$Blob,[string]$Path) {
    $b=[IO.File]::ReadAllBytes($Blob)
    if ($b.Length -lt 20 -or $b.Length -gt 16384 -or [BitConverter]::ToUInt32($b,0) -ne 2684354572 -or
        [BitConverter]::ToUInt16($b,4)+8 -ne $b.Length -or [BitConverter]::ToUInt32($b,16) -ne 1) {
        throw 'Only relative symbolic links can be restored'
    }
    $offset=20+[BitConverter]::ToUInt16($b,8)
    $length=[BitConverter]::ToUInt16($b,10)
    if (!$length -or $offset%2 -or $length%2 -or $offset+$length -gt $b.Length) {throw 'Invalid link name'}
    $name=[Text.UnicodeEncoding]::new($false,$false,$true).GetString($b,$offset,$length)
    if ([IO.Path]::IsPathRooted($name) -or $name.Contains(':')) {throw 'Unsafe symbolic link'}
    $parent=[IO.Path]::GetDirectoryName($Path)
    $resolved=[IO.Path]::GetFullPath($name,$parent)
    if (!$resolved.StartsWith($stage+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Link escapes restore root'}
    $cursor=$stage
    foreach($part in [IO.Path]::GetRelativePath($stage,$resolved).Split('\')) {
        Assert-Leaf $part
        $cursor+="\$part"
        Assert-Plain $cursor
    }
    $relative=[IO.Path]::GetRelativePath($parent,$resolved)
    if ([IO.Directory]::Exists($resolved)) { $null=[IO.Directory]::CreateSymbolicLink($Path,$relative) }
    else { $null=[IO.File]::CreateSymbolicLink($Path,$relative) }
}
function Restore-Tree($m) {
    [NtfsOnline]::NewDirectory($stage)
    $seen=@{}
    $skipped=0
    foreach ($item in $m.items) {
        $target=if ($item.path) {"$stage\$($item.path)"} else {$stage}
        if ($item.kind -eq 'directory') {
            if ($item.path) {[NtfsOnline]::NewDirectory($target)}
            foreach ($s in $item.streams) {
                $file=$target+":"+$s.name
                if (!$s.name -or [NtfsOnline]::Copy("$source\objects\$($s.hash)",$file) -cne $s.hash -or
                    [NtfsOnline]::Digest($file) -cne $s.hash) {throw 'Directory stream checksum mismatch'}
            }
        } elseif ($item.kind -eq 'link') {
            if (!$RestoreLinks) {$skipped++}
        } elseif ($seen.ContainsKey($item.id)) {
            [NtfsOnline]::Link($target,$seen[$item.id])
        } elseif ($item.kind -eq 'efs') {
            $efs="$stage.efs"
            [NtfsOnline]::NewDirectory($efs)
            $hash=$item.streams[0].hash
            if ([NtfsOnline]::Copy("$source\objects\$hash","$efs\encrypted.raw") -cne $hash) {throw 'EFS digest mismatch'}
            [IO.File]::WriteAllText("$efs\sha256.txt",$hash.ToLowerInvariant()+[char]10)
            & $Exe efs-import --bundle $efs --output $target
            if ($LASTEXITCODE) {throw 'EFS import failed'}
            [IO.File]::Delete("$efs\encrypted.raw")
            [IO.File]::Delete("$efs\sha256.txt")
            [IO.Directory]::Delete($efs)
            $seen[$item.id]=$target
        } else {
            foreach ($s in ($item.streams | Sort-Object { [bool]$_.name })) {
                $file=$target
                if ($s.name) { $file+=":$($s.name)" }
                if ([NtfsOnline]::Copy("$source\objects\$($s.hash)",$file) -cne $s.hash -or
                    [NtfsOnline]::Digest($file) -cne $s.hash) {throw 'Restored stream checksum mismatch'}
            }
            $seen[$item.id]=$target
        }
    }
    if ($RestoreLinks) {
        foreach ($item in $m.items) {
            if ($item.kind -ne 'link') {continue}
            Restore-RelativeLink "$source\objects\$($item.streams[0].hash)" "$stage\$($item.path)"
        }
    }
    if ($RestoreSecurity) {
        $applied=@{}
        for ($n=$m.items.Count-1;$n -ge 0;$n--) {
            $item=$m.items[$n]
            if ($item.kind -eq 'link' -or $applied.ContainsKey($item.id)) {continue}
            $path=if ($item.path) {"$stage\$($item.path)"} else {$stage}
            $dir=$item.kind -eq 'directory'
            $info=if ($dir) {[IO.DirectoryInfo]::new($path)} else {[IO.FileInfo]::new($path)}
            $security=if ($dir) {[Security.AccessControl.DirectorySecurity]::new()} else {[Security.AccessControl.FileSecurity]::new()}
            $security.SetSecurityDescriptorSddlForm($item.acl,$sections)
            $security.SetAccessRuleProtection($true,$true)
            [IO.FileSystemAclExtensions]::SetAccessControl($info,$security)
            $actual=[IO.FileSystemAclExtensions]::GetAccessControl($info).GetSecurityDescriptorSddlForm($sections)
            if ((Security-Key $actual) -cne (Security-Key $security.GetSecurityDescriptorSddlForm($sections))) {throw 'Restored security descriptor differs'}
            $applied[$item.id]=$true
        }
    }
    [IO.Directory]::Move($stage,$dest)
    [pscustomobject]@{Mode='Restore';Items=$m.items.Count;SkippedLinks=$skipped;Security=[bool]$RestoreSecurity}
    if ($skipped) {exit 2}
}
if ($Mode -eq 'RestoreLink') {
    $stage=Local-Path $Root
    $blob=Local-Path $Metadata
    $dest=Local-Path $Output -New
    if (![IO.Directory]::Exists($stage) -or !$dest.StartsWith($stage+'\',[StringComparison]::Ordinal)) {
        throw 'Link must stay inside its restore root'
    }
    if (![IO.File]::Exists($blob) -or [IO.FileInfo]::new($blob).Length -gt 16384) {throw 'Invalid link metadata'}
    Restore-RelativeLink $blob $dest
    return
}
if ($Mode -in 'Restore','Backup','Image') {
    $dest=Local-Path $Output -New
    $stage=$dest+'.partial'
}
if ($Mode -in 'Verify','Restore') {
    $source=Local-Path $Bundle
    $m=Read-Version $source
    if ($Mode -eq 'Restore') {
        if ($dest.StartsWith($source+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Output inside bundle'}
        Restore-Tree $m
    } else { [pscustomobject]@{Mode='Verify';Items=$m.items.Count;Integrity=$true;Snapshot=$m.snapshot} }
    return
}
if ($Mode -eq 'Backup') { Assert-Relative $Folder }
if ([bool]$Volume -eq [bool]$SnapshotId) {throw 'Specify exactly one of -SnapshotId or -Volume'}
$owned=$null
try {
    if ($Volume) {
        if ($Volume -notmatch '^\\\\\?\\Volume\{[0-9a-f-]{36}\}\\$') {throw 'Expected a local volume GUID path'}
        $created=Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume=$Volume;Context='ClientAccessible'}
        if ($created.ReturnValue) {throw "Snapshot creation failed ($($created.ReturnValue))"}
        $owned=$created.ShadowID
        $SnapshotId=$owned
    }
    $snap=Get-Source $SnapshotId
    if ($owned -and $snap.VolumeName -ne $Volume) {throw 'Unexpected snapshot volume'}
    if ($Mode -eq 'Backup') {Start-Tree $snap}
    else {
        $params=@('vss-probe','--snapshot',$snap.ID,'--device',$snap.DeviceObject)
        if ($Mode -eq 'Image') {$params+=@('--output',$stage)}
        $report=& $Exe @params
        $status=$LASTEXITCODE
        if (!$report) {throw 'Snapshot probe failed'}
        $result=$report|ConvertFrom-Json
        $result.provider=$snap.ProviderID
        $result|Add-Member NoteProperty volume $snap.VolumeName
        $result|Add-Member NoteProperty created_utc $snap.InstallDate.ToUniversalTime().ToString('o')
        $again=Get-Source $snap.ID
        if ($again.DeviceObject -ne $snap.DeviceObject -or $again.VolumeName -ne $snap.VolumeName) {throw 'Snapshot identity changed'}
        if (!$status -and $Mode -eq 'Image') {
            [IO.File]::WriteAllText("$stage\snapshot.json",($result|ConvertTo-Json -Depth 8))
            [IO.Directory]::Move($stage,$dest)
        }
        $result
        if ($status) {exit $status}
    }
} finally {
    if ($owned) {
        $mine=Get-CimInstance Win32_ShadowCopy -Filter "ID='$owned'"
        if ($mine) {
            if ($mine.VolumeName -ne $Volume -or $mine.ID -ne $owned) {throw 'Refusing to release a different snapshot'}
            Remove-CimInstance -InputObject $mine
            if (Get-CimInstance Win32_ShadowCopy -Filter "ID='$owned'") {throw "Snapshot still present $owned"}
        }
    }
}
