#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Backup','Pack','Verify','Unpack','Recover')][string]$Mode,
    [ValidatePattern('^[A-Za-z]$')][string]$DriveLetter,
    [string]$Volume, [string]$Bundle, [string]$Output, [string]$DataSource, [string]$FilePath,
    [string]$Exe="$PSScriptRoot\..\build\Release\ntfs-backup.exe"
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$PSBoundParameters.ContainsKey('Exe') -and (Test-Path -LiteralPath "$PSScriptRoot\..\ntfs-backup.exe")) {
    $Exe="$PSScriptRoot\..\ntfs-backup.exe"
}
if (!('NtfsOnline' -as [type])) {Add-Type -Path "$PSScriptRoot\NtfsOnline.cs"}
function Full-Local([string]$Value) {
    if (!$Value) {throw 'Missing path'}
    $p=[IO.Path]::GetFullPath($Value,(Get-Location).Path).TrimEnd('\')
    if ($p -notmatch '^[a-z]:\\' -or $p.Substring(2).Contains(':') -or
        [IO.DriveInfo]::new($p.Substring(0,3)).DriveType -eq 'Network') {throw 'Expected a local path'}
    $cur=$p.Substring(0,3)
    foreach ($part in $p.Substring(3).Split('\')) {
        $cur=[IO.Path]::Combine($cur,$part)
        if ($part -match '[. ]$' -or ([IO.Path]::Exists($cur) -and
            ([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint))) {throw 'Unsafe local path'}
    }
    return $p
}
function Run-Check([string]$Root) {
    $result=& $Exe verify --bundle $Root
    if ($LASTEXITCODE) {throw "Metadata verification failed $result"}
    $result | ConvertFrom-Json
}
function Capture-Volume($vol,$part,$disk,[string]$Target) {
    $device="\\.\PhysicalDrive$($disk.Number)"
    $scan=& $Exe scan --source $device | ConvertFrom-Json
    if ($LASTEXITCODE -or !$scan.disk.id -or $part.Offset % $scan.disk.logical_sector_size) {throw 'Cannot identify source disk'}
    $lba=[uint64]($part.Offset/$scan.disk.logical_sector_size)
    $match=@($scan.partitions | Where-Object { $_.first_lba -eq $lba -and $_.size -eq $part.Size })
    if ($match.Count -ne 1) {throw 'Physical partition mapping mismatch'}
    $made=Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume=$vol.Path;Context='ClientAccessible'}
    if ($made.ReturnValue) {throw "Snapshot creation failed ($($made.ReturnValue))"}
    $id=([guid]$made.ShadowID).ToString('B')
    try {
        $snap=Get-CimInstance Win32_ShadowCopy -Filter "ID='$id'"
        if (!$snap -or $snap.VolumeName -ne $vol.Path -or $snap.State -ne 12) {throw 'Snapshot identity mismatch'}
        & $Exe capture-vss --source $device --disk-id $scan.disk.id --partition-start $lba --dest $Target --device $snap.DeviceObject --snapshot $snap.ID --provider $snap.ProviderID --volume $snap.VolumeName --created $snap.InstallDate.ToUniversalTime().ToString('o')
        if ($LASTEXITCODE) {throw 'Snapshot metadata incomplete. No archive published.'}
        $now=Get-CimInstance Win32_ShadowCopy -Filter "ID='$id'"
        $again=Get-Partition -Volume (Get-Volume -Path $vol.Path)
        if ($now.DeviceObject -ne $snap.DeviceObject -or $now.VolumeName -ne $vol.Path -or
            $again.DiskNumber -ne $disk.Number -or $again.Offset -ne $part.Offset -or $again.Size -ne $part.Size) {
            throw 'Source mapping changed during backup'
        }
    } finally {
        $mine=Get-CimInstance Win32_ShadowCopy -Filter "ID='$id'"
        if ($mine) {
            if ($mine.VolumeName -ne $vol.Path -or $mine.ID -ne $id) {throw 'Unexpected snapshot identity during cleanup'}
            Remove-CimInstance -InputObject $mine
            if (Get-CimInstance Win32_ShadowCopy -Filter "ID='$id'") {throw "Snapshot cleanup failed $id"}
        }
    }
}
function Assert-Member([string]$Name) {
    if ($Name -cnotmatch '^(manifest\.json|disk\.json|partitions\.json|extents\.jsonl|device-health\.json|volume-extents\.json|verify\.json|read-errors\.jsonl|snapshot\.json|(partition-table|volumes)/[A-Za-z0-9_./-]+)$') {throw 'Unexpected archive name'}
    foreach ($part in $Name.Split('/')) {
        if (!$part -or $part -match '[.]$|^(CON|NUL|AUX|PRN|COM[0-9]|LPT[0-9])(\.|$)') {throw 'Unsafe archive path'}
    }
}
function Write-Archive([string]$Root,[string]$Zip) {
    $archive=[IO.Compression.ZipFile]::Open($Zip,'Create')
    try {
        $dirs=[Collections.Generic.Queue[string]]::new()
        $dirs.Enqueue($Root)
        while ($dirs.Count) {
            foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($dirs.Dequeue())) {
                $attributes=[IO.File]::GetAttributes($path)
                if ($attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Linked archive input refused'}
                if ($attributes -band [IO.FileAttributes]::Directory) {$dirs.Enqueue($path); continue}
                $name=[IO.Path]::GetRelativePath($Root,$path).Replace('\','/')
                Assert-Member $name
                $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$path,$name,'Fastest')
            }
        }
    } finally {$archive.Dispose()}
}
function Read-Archive([string]$Zip,[string]$Root) {
    [NtfsOnline]::NewDirectory($Root)
    $archive=[IO.Compression.ZipFile]::OpenRead($Zip)
    try {
        $free=[NtfsOnline]::ScratchSpace($Root)
        $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $archive.Entries) {
            Assert-Member $entry.FullName
            if (!$names.Add($entry.FullName)) {throw 'Duplicate archive member'}
            if ($entry.Length -gt $free) {throw 'Insufficient scratch space'}
            $free-=$entry.Length
        }
        foreach ($entry in $archive.Entries) {
            $path=[IO.Path]::Combine($Root,$entry.FullName)
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry,$path,$false)
            if ([IO.FileInfo]::new($path).Length -ne $entry.Length) {throw 'Truncated archive member'}
        }
    } finally {$archive.Dispose()}
}
if ($Mode -ne 'Backup') { $inputPath=Full-Local $Bundle }
if ($Mode -eq 'Verify') {$parent=[IO.Path]::GetDirectoryName($inputPath)}
else {
    $dest=Full-Local $Output
    $parent=[IO.Path]::GetDirectoryName($dest)
    if ([IO.Path]::Exists($dest)) {throw 'Output already exists'}
    if ($Mode -eq 'Pack' -and $dest.StartsWith($inputPath+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Output inside input'}
}
if ($Mode -eq 'Backup') {
    if ([bool]$DriveLetter -eq [bool]$Volume) { throw 'Specify a drive letter or a volume GUID' }
    $vol=if ($DriveLetter) {Get-Volume -DriveLetter $DriveLetter} else {Get-Volume -Path $Volume}
    if (@($vol).Count -ne 1 -or !$vol.Path) {throw 'Expected one NTFS volume'}
    $fs=$vol.FileSystem
    if (!$fs) {
        if (!('VolumeInfo' -as [type])) {Add-Type -Path "$PSScriptRoot\VolumeInfo.cs"}
        $info=[VolumeInfo]::Query($vol.Path)
        if ($info) {$fs=$info.FileSystem}
    }
    if ($fs -ne 'NTFS') {throw 'Expected one NTFS volume'}
    $part=Get-Partition -Volume $vol
    if (@($part).Count -ne 1) {throw 'Only single-partition volumes supported'}
    $disk=Get-Disk -Number $part.DiskNumber
    if ($disk.PartitionStyle -notin 'GPT','MBR') {throw 'Unsupported disk layout'}
    $null=& $Exe check-target --source "\\.\PhysicalDrive$($disk.Number)" --dest $parent
    if ($LASTEXITCODE) {throw 'Destination must be on a separate disk'}
}
if ($Mode -eq 'Recover') {
    if (!$DataSource) {throw 'Missing read-only data source'}
    if ($DataSource -match '^\\\\\.\\PhysicalDrive[0-9]+$') {
        $null=& $Exe check-target --source $DataSource --dest $parent
        if ($LASTEXITCODE) {throw 'Recovery destination must be on another disk'}
    }
}
$work=[IO.Path]::Combine($parent,'.ntfs-work-'+[guid]::NewGuid().ToString('N'))
[NtfsOnline]::NewDirectory($work)
try {
    $expanded="$work\expanded"
    if ($Mode -in 'Backup','Pack') {
        if ($Mode -eq 'Backup') {
            $inputPath="$work\capture"
            Capture-Volume $vol $part $disk $inputPath
        } else { $null=Run-Check $inputPath }
        $archive="$work\bundle.zip"
        Write-Archive $inputPath $archive
    } else { $archive=$inputPath }
    Read-Archive $archive $expanded
    if ($Mode -eq 'Backup') {
        $audit=& $Exe baseline --bundle $expanded --output "$work\audit"
        if ($LASTEXITCODE) {throw 'Metadata did not pass the health audit. No archive published.'}
        $report=$audit|ConvertFrom-Json
    } else { $report=Run-Check $expanded }
    switch ($Mode) {
        {$_ -in 'Backup','Pack'} {
            $hash=[NtfsOnline]::Digest($archive)
            [IO.File]::Move($archive,$dest)
            [pscustomobject]@{Archive=$dest;Bytes=[IO.FileInfo]::new($dest).Length;SHA256=$hash;Audit=$report}
        }
        'Verify' {$report}
        'Unpack' {[IO.Directory]::Move($expanded,$dest); $report}
        'Recover' {
            $params=@('recover','--bundle',$expanded,'--data-source',$DataSource,'--output',$dest)
            if ($FilePath) {$params+=@('--path',$FilePath)}
            & $Exe @params
            if ($LASTEXITCODE) {exit $LASTEXITCODE}
        }
    }
} finally {
    if ([IO.Path]::GetDirectoryName($work) -eq $parent -and [IO.Path]::GetFileName($work) -match '^\.ntfs-work-[a-f0-9]{32}$' -and
        [IO.Directory]::Exists($work) -and !([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint)) {
        [IO.Directory]::Delete($work,$true)
    }
}
