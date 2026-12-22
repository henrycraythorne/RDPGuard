# Run in elevated 64-bit Windows PowerShell 5.1.
param([int]$ManagerPid=0,[version]$ExpectedVersion,[switch]$ReopenOnly,[ValidateRange(0,3)][int]$ViewIndex=0,[switch]$Minimized,[switch]$Automatic,[ValidatePattern('^[0-9a-f]{40}$')][string]$Revision,[switch]$VerifyOnly,[string]$ArchivePath)
$ErrorActionPreference='Stop'
if (!$VerifyOnly -and (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))) {
    throw 'Open 64-bit Windows PowerShell as Administrator.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work=Join-Path $env:ProgramFiles ('RDPGuard-Setup-'+[guid]::NewGuid().ToString('N'))
$installed=Join-Path $env:ProgramFiles 'RdpGuard'
$manager=Join-Path $installed 'Manager.exe'
if ($ReopenOnly) {
    # The helper lives outside Manager.exe and holds no executable lock.
    if ($ManagerPid -le 0) { throw 'Expected the previous manager PID.' }
    $prior=Get-Process -Id $ManagerPid -ErrorAction SilentlyContinue
    if ($prior -and !$prior.WaitForExit(30000)) { throw 'Previous manager still running.' }
    $deadline=[DateTime]::UtcNow.AddMinutes(10)
    while (Test-Path -LiteralPath (Join-Path $installed 'Manager.update')) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Timed out waiting for setup.' }
        Start-Sleep -Milliseconds 500
    }
    $view=@("$ViewIndex")
    if ($Minimized) { $view+='--minimized' }
    if (Test-Path -LiteralPath $manager) {
        Start-Process -FilePath $manager -ArgumentList $view -WorkingDirectory $installed -WindowStyle Normal
    }
    exit 0
}
function Get-ReleaseRevision {
    $ref=Invoke-RestMethod -UseBasicParsing -TimeoutSec 20 -Headers @{'Cache-Control'='no-cache, no-store'} -Uri ('https://api.github.com/repos/henrycraythorne/RDPGuard/git/ref/heads/main?check='+[guid]::NewGuid().ToString('N'))
    if ($ref.ref -ne 'refs/heads/main' -or $ref.object.type -ne 'commit' -or $ref.object.sha -cnotmatch '\A[0-9a-f]{40}\z') { throw 'Invalid GitHub reference.' }
    return $ref.object.sha
}
function Read-ZipBytes($zip,[string]$name,[int]$limit) {
    $entry=$zip.GetEntry($name)
    if (!$entry -or $entry.Length -gt $limit) { throw "Missing or oversized release file: $name" }
    $stream=$entry.Open()
    try {
        $buf=New-Object byte[] ([int]$entry.Length)
        $pos=0
        while ($pos -lt $buf.Length) {
            $count=$stream.Read($buf,$pos,$buf.Length-$pos)
            if (!$count) { throw 'Incomplete ZIP entry' }
            $pos+=$count
        }
        if ($stream.ReadByte() -ne -1) { throw 'Incorrect ZIP entry length' }
        return ,$buf
    } finally { $stream.Dispose() }
}
function Expand-SignedRelease([string]$archive,[string]$root,[string]$commit) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip=[IO.Compression.ZipFile]::OpenRead($archive)
    $rsa=[Security.Cryptography.RSACng]::new()
    $hasher=[Security.Cryptography.SHA256]::Create()
    try {
        $prefix="RDPGuard-$commit/"
        $bytes=Read-ZipBytes $zip ($prefix+'Release.json') 65536
        $signature=[Convert]::FromBase64String([Text.Encoding]::ASCII.GetString((Read-ZipBytes $zip ($prefix+'Release.sig') 2048)))
        $params=New-Object Security.Cryptography.RSAParameters
        $params.Modulus=[Convert]::FromBase64String('0MXNQlqswKQkyJ0T0UWewyOJVItxItFz1EsKBDYC2Y2bPzE8fHSz2YOdb+hUnecKobRiv92JntjWc/5VET/klf0kcCD+nDfCtcnL9Gxjd9j49assmUi9g30gHux3UTBg3e/XZYQEyI0j9y4ahW0T+eYpBmfExHcQdji97CUzGxBFIWTtWrHvtbs5wVnTi9AIktjdM2rLZgnG2IM1VImvQQl5KQ9SqbHtmSJpKoUjrr40k8G2k0QJFeqzKeyHR4D4FWuVpUTIQSJmtTAd35/3sYmrm/poicd/+QAKeZHRc3pIyY+mnxpKidGfU8Cl2wXP1wdU4qEbR2meM9BDS6Chx6rb2NLtHYw8A0SmYnKWeHQYwd82RcFy1ZBPEulyLkAcPNp06LajwL1sVjr1qkuaixBBLTny6kfuuRMhWsscxKWWLc/M9ubP8rQwc4jgf3XsHG/cgwkvBd3dpDqv30dvWT2nO+XE8VZMzMDyu0q09bqV728KqKYteHmSAnVWGTqB')
        $params.Exponent=[byte[]](1,0,1)
        $rsa.ImportParameters($params)
        if (!$rsa.VerifyData($bytes,$signature,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
            throw 'RDPGuard release signature rejected.'
        }
        $manifest=[Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json
        if ($manifest.product -cne 'henrycraythorne/RDPGuard' -or $manifest.version -notmatch '\A\d+\.\d+\.\d+\z') { throw 'Invalid signed manifest.' }
        $seen=@{}
        New-Item -ItemType Directory -Path $root | Out-Null
        foreach($file in $manifest.files) {
            $name=[string]$file.name
            if ($name -notmatch '\A[A-Za-z0-9][A-Za-z0-9_.-]*\.(cs|ps1|cmd|manifest|txt|md)\z' -or $seen.ContainsKey($name)) { throw 'Invalid release entry.' }
            $payload=Read-ZipBytes $zip ($prefix+$name) 4194304
            $actual=[BitConverter]::ToString($hasher.ComputeHash($payload)).Replace('-','')
            if ($actual -cne $file.sha256) { throw "Release hash mismatch: $name" }
            [IO.File]::WriteAllBytes((Join-Path $root $name),$payload)
            $seen[$name]=$true
        }
        foreach ($name in 'Deploy.ps1','Setup.ps1','Build.ps1','version.txt') {
            if (!$seen.ContainsKey($name)) { throw "Missing signed $name" }
        }
        if ((Get-Content (Join-Path $root 'version.txt') -Raw).Trim() -cne $manifest.version) { throw 'Version mismatch.' }
        return [version]$manifest.version
    } finally { $hasher.Dispose(); $rsa.Dispose(); $zip.Dispose() }
}
$failure=$null
$lock=$null
$updating=$ManagerPid -or $Automatic
if ($VerifyOnly) {
    if ($updating) { throw 'Cannot combine verify and update.' }
    $work=Join-Path ([IO.Path]::GetTempPath()) ('RDPGuard-Setup-'+[guid]::NewGuid().ToString('N'))
}
try {
    if ($ManagerPid) {
        $process=Get-Process -Id $ManagerPid -ErrorAction SilentlyContinue
        if ($process -and !$process.WaitForExit(15000)) { throw 'Previous manager still active.' }
    }
    if (!$VerifyOnly) {
        if (!(Test-Path -LiteralPath $installed)) { New-Item -ItemType Directory -Path $installed | Out-Null }
        if ((Get-Item $installed).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected installation link.' }
        $lock=[IO.File]::Open((Join-Path $installed 'Upgrade.lock'),'OpenOrCreate','ReadWrite','None')
    }
    if ($updating) {
        if (!$ExpectedVersion -or !$Revision -or !(Get-Service RdpGuard -ErrorAction SilentlyContinue)) { throw 'Missing upgrade parameters or service.' }
        $current=[version](Get-Item (Join-Path $installed 'RdpGuard.exe')).VersionInfo.FileVersion
        if ($ExpectedVersion -le $current) { return }
        Set-Content (Join-Path $installed 'Update.log') "Verifying $ExpectedVersion at $Revision"
    }
    if (!$Revision) { $Revision=Get-ReleaseRevision }
    New-Item -ItemType Directory -Path $work | Out-Null
    $archive=Join-Path $work 'source.zip'
    if ($VerifyOnly -and $ArchivePath) { $archive=(Resolve-Path -LiteralPath $ArchivePath).Path }
    else {
        Invoke-WebRequest -UseBasicParsing -TimeoutSec 90 -Uri "https://codeload.github.com/henrycraythorne/RDPGuard/zip/$Revision" -OutFile $archive
    }
    $root=Join-Path $work 'verified'
    $version=Expand-SignedRelease $archive $root $Revision
    if ($ExpectedVersion -and $version -ne $ExpectedVersion) { throw 'Signed version does not match the update request.' }
    Write-Host "Verified RDPGuard $version at $Revision"
    if ($VerifyOnly) { return }
    $installedExe=Join-Path $installed 'RdpGuard.exe'
    if (Test-Path -LiteralPath $installedExe) {
        $current=[version](Get-Item -LiteralPath $installedExe).VersionInfo.FileVersion
        if ($version -lt [version]($current.ToString(3))) { throw 'Refusing a downgrade.' }
    }
    $ps="$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
    & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Build.ps1')
    if ($LASTEXITCODE) { throw 'Compilation or self-test failed.' }
    foreach ($file in 'Manager.exe','RdpGuard.exe') {
        $actual=[version](Get-Item (Join-Path $root $file)).VersionInfo.FileVersion
        if ($actual.ToString(3) -ne $version.ToString()) { throw "Unexpected version in $file" }
    }
    & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'Setup.ps1')
    if ($LASTEXITCODE) { throw 'RDPGuard setup failed. Check Guard.log.' }
    if ($updating) { Add-Content (Join-Path $installed 'Update.log') "Installed signed release $version" }
} catch {
    $failure=$_.Exception.Message
    if ($updating -and $lock) { Add-Content (Join-Path $installed 'Update.log') "Update failed: $failure" }
    throw
} finally {
    if ($lock) { $lock.Dispose() }
    if (Test-Path -LiteralPath $work) {
        $resolved=(Resolve-Path -LiteralPath $work).ProviderPath
        $parent=if ($VerifyOnly) { [IO.Path]::GetTempPath().TrimEnd('\') } else { $env:ProgramFiles }
        if ((Split-Path $resolved -Parent) -eq $parent -and (Split-Path $resolved -Leaf) -match '^RDPGuard-Setup-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Continue
        }
    }
    if ($ManagerPid -and (Test-Path -LiteralPath $manager)) { Start-Process -FilePath $manager -WorkingDirectory $installed -WindowStyle Normal }
}
