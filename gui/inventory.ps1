$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$volumes=@{}
foreach ($v in Get-Volume) { if ($v.Path) { $volumes[$v.Path]=$v } }
$rows = foreach ($disk in Get-Disk | Sort-Object Number) {
    $warning=''
    $parts=@()
    try {
        $parts=@(foreach ($p in Get-Partition -DiskNumber $disk.Number | Sort-Object Offset) {
            $vol=$null
            $id=''
            if (!$disk.IsOffline) {
                foreach($path in $p.AccessPaths) {
                    if ($path -and $volumes.ContainsKey($path)) {$vol=$volumes[$path];break}
                }
                if (!$vol) {
                    try {$vol=Get-Volume -Partition $p -ErrorAction Stop | Select-Object -First 1} catch {}
                }
                $id=[string]$vol.Path
                if ($id -and (!$vol.FileSystem -or !$vol.Size -or $null -eq $vol.SizeRemaining)) {
                    if (!('VolumeInfo' -as [type])) {
                        $tools=Join-Path $PSScriptRoot 'tools'
                        if (!(Test-Path "$tools\VolumeInfo.cs")) {$tools="$PSScriptRoot\..\tools"}
                        Add-Type -Path "$tools\VolumeInfo.cs"
                    }
                    $info=[VolumeInfo]::Query($id)
                    if ($info -and (!$vol.FileSystem -or $info.FileSystem -eq $vol.FileSystem)) {$vol=$info}
                }
            }
            [ordered]@{
                No=[int]$p.PartitionNumber; Size=[long]$p.Size; Offset=[long]$p.Offset
                Kind=[string]$p.Type; Letter=([string]$p.DriveLetter).Trim([char]0)
                Name=[string]$vol.FileSystemLabel; Fs=[string]$vol.FileSystem
                Guid=$id
                Free=if($vol.FileSystem -and $vol.Size -and $null -ne $vol.SizeRemaining){[long]$vol.SizeRemaining}else{-1}
                Total=[long]$vol.Size
            }
        })
    } catch {$warning=$_.Exception.Message}
    [ordered]@{
        No=[int]$disk.Number; Model=[string]$disk.FriendlyName; Bus=[string]$disk.BusType
        Style=[string]$disk.PartitionStyle; Size=[long]$disk.Size
        Token=[string]$disk.UniqueId; Serial=[string]$disk.SerialNumber; Path=[string]$disk.Path
        Offline=[bool]$disk.IsOffline; SystemDisk=[bool]($disk.IsBoot -or $disk.IsSystem)
        Health=[string]$disk.HealthStatus; Sector=[int]$disk.LogicalSectorSize
        Parts=$parts; Warning=$warning
    }
}
ConvertTo-Json -InputObject @($rows) -Depth 5 -Compress
