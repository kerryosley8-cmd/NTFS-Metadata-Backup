param([string]$Mode,[string]$File,[string]$Output)
$ErrorActionPreference='Stop'
$secret=[Security.SecureString]::new()
try {
    $reader=[IO.BinaryReader]::new([Console]::OpenStandardInput())
    $n=$reader.ReadInt32()
    if ($n -lt 1 -or $n -gt 65536) {throw 'Invalid password length'}
    for ($i=0;$i -lt $n;$i++) {$secret.AppendChar([char]$reader.ReadUInt16())}
    $secret.MakeReadOnly()
    & "$PSScriptRoot\tools\vault.ps1" -Mode $Mode -File $File -Output $Output -Password $secret
} finally {$secret.Dispose()}
