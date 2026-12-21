#Requires -RunAsAdministrator
#Requires -Version 5.1
param([switch]$Remove,[switch]$AskSharing)
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess) { throw 'Run in 64-bit Windows PowerShell.' }
$dir=Join-Path $env:ProgramFiles 'RdpGuard'
$exe=Join-Path $dir 'RdpGuard.exe'
$service=Get-CimInstance Win32_Service -Filter "Name='RdpGuard'"

$desktop=[Environment]::GetFolderPath('DesktopDirectory','DoNotVerify')
$publicDesktop=[Environment]::GetFolderPath('CommonDesktopDirectory','DoNotVerify')
function Remove-ManagerShortcut([string]$folder) {
    if (!$folder) { return }
    $path=Join-Path $folder 'RDPGuard Manager.lnk'
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $shell=New-Object -ComObject WScript.Shell
        if ($shell.CreateShortcut($path).TargetPath -eq (Join-Path $dir 'Manager.exe')) {
            Remove-Item -LiteralPath $path -Force
        }
    }
}
$installedFiles=New-Object 'System.Collections.Generic.List[string]'
function Install-Manager {
    $manager=Join-Path $dir 'Manager.exe'
    foreach ($file in 'Manager.exe','Deploy.ps1') {
        $target=Join-Path $dir $file
        $staged=$target+'.next'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $staged -Force
        if (Test-Path -LiteralPath $target) { [IO.File]::Replace($staged,$target,($target+'.previous')) }
        else { [IO.File]::Move($staged,$target) }
        $installedFiles.Add($target)
    }
    Remove-ManagerShortcut $publicDesktop
    if (!$desktop -or $desktop -eq $publicDesktop -or [Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
        Write-Warning "No private administrator desktop available. Open $manager directly."
        return
    }
    $shortcut=Join-Path $desktop 'RDPGuard Manager.lnk'
    if (!(Test-Path -LiteralPath $desktop)) { New-Item -ItemType Directory -Path $desktop | Out-Null }
    $shell=New-Object -ComObject WScript.Shell
    $link=$shell.CreateShortcut($shortcut)
    $link.TargetPath=$manager
    $link.WorkingDirectory=$dir
    $link.IconLocation="$manager,0"
    $link.Description='Manage RDPGuard blocked and allowed IPs'
    $link.Save()
    Write-Host "Installed $shortcut"
}
function Set-SharedListOptions {
    Write-Host 'GitHub sharing is optional. Trusted addresses override imports.'
    if ((Read-Host 'Merge the GitHub public IP list into local blocks now? [y/N]') -eq 'y') {
        & $exe --import
        if ($LASTEXITCODE) { Write-Warning 'Import failed. Local monitoring remains available. Retry with RdpGuard.exe --import.' }
    }
    if (Test-Path (Join-Path $dir 'GitHub.dpapi')) {
        Write-Host 'Existing publisher configuration retained.'
        return
    }
    Write-Warning 'Publishing adds eligible public IPs, including manual blocks, to permanent public Git history.'
    Write-Host 'Use a fine-grained token for henrycraythorne/RDPGuard only, Contents read and write.'
    if ((Read-Host 'Enable automatic publishing from this server? [y/N]') -eq 'y') {
        & $exe --configure
        if ($LASTEXITCODE) { Write-Warning 'Publishing setup failed. Retry with RdpGuard.exe --configure.' }
    }
}
function Invoke-ServiceCommand {
    & "$env:windir\System32\sc.exe" @args
    if ($LASTEXITCODE) { throw "Service configuration error $LASTEXITCODE" }
}
if ($Remove) {
    if ($service) {
        if (!$service.PathName.StartsWith(('"' + $exe + '"'))) { throw 'Service path mismatch' }
        Stop-Service RdpGuard
        Invoke-ServiceCommand delete RdpGuard
    }
    Remove-ManagerShortcut $desktop
    Remove-ManagerShortcut $publicDesktop
    $secret=Join-Path $dir 'GitHub.dpapi'
    if (Test-Path -LiteralPath $secret) { Remove-Item -LiteralPath $secret -Force }
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object Group -eq 'RdpGuard.Local.1' | Remove-NetFirewallRule
    Write-Host "Service and local rules removed. Files retained in $dir. Audit policy unchanged."
    exit 0
}

if (!(Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
if ((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected directory link' }


if (Get-Process -Name Manager -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $dir 'Manager.exe') }) {
    throw 'Close RDPGuard Manager before upgrading.'
}
if (!(Test-Path (Join-Path $PSScriptRoot 'Manager.exe')) -or !(Test-Path (Join-Path $PSScriptRoot 'RdpGuard.exe'))) {
    & (Join-Path $PSScriptRoot 'Build.ps1')
}
$profiles=Get-NetFirewallProfile -PolicyStore ActiveStore
$profiles | Format-Table Name,Enabled,AllowLocalFirewallRules
if ($profiles | Where-Object { !$_.Enabled -or $_.AllowLocalFirewallRules -eq 'False' }) {
    Write-Warning 'A profile is disabled or rejects local rules. Check effective policy before relying on blocks.'
}
Write-Warning 'The first 3.2 scan covers the entire retained Security log and may re-block previously removed addresses. Check TrustedIPs.txt.'
Write-Warning 'All blocked IPs will lose inbound and outbound access on ALL protocols and ports. Keep console access available.'
Write-Warning 'Review shared IPs, gateways and trusted infrastructure. Type 3 also counts non-RDP network failures.'
if ($service) {
    if ($service.PathName -notin ('"'+$exe+'"'),('"'+$exe+'" --network')) { throw 'Unexpected service command line. Check RdpGuard service path.' }
    Write-Host "Upgrading existing service. Preserving lists, history and detection mode in $dir."
    Write-Host "Current command: $($service.PathName)"
    $stage=Join-Path $dir 'RdpGuard.next.exe'
    $backup=Join-Path $dir 'RdpGuard.previous.exe'
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'RdpGuard.exe') -Destination $stage -Force
    & $stage --validate
    if ($LASTEXITCODE) { throw 'Validation failed. Existing service unchanged.' }
    Stop-Service RdpGuard -ErrorAction Stop
    $replaced=$false
    try {
        [IO.File]::Replace($stage,$exe,$backup)
        $replaced=$true
        Install-Manager
        Start-Service RdpGuard
        Start-Sleep -Seconds 2
        if ((Get-Service RdpGuard).Status -ne 'Running') { throw 'Service did not remain running.' }
    } catch {
        if ($replaced -and (Get-Service RdpGuard).Status -ne 'Stopped') { Stop-Service RdpGuard }
        foreach ($target in $installedFiles) {
            if (Test-Path -LiteralPath ($target+'.previous')) { Copy-Item -LiteralPath ($target+'.previous') -Destination $target -Force }
            else { Remove-Item -LiteralPath $target -Force }
        }
        if ($replaced) { Copy-Item -LiteralPath $backup -Destination $exe -Force }
        Start-Service RdpGuard
        throw
    }
    Invoke-ServiceCommand description RdpGuard 'Monitors Security 4625 failures and blocks all inbound and outbound protocols for listed IPs.'
    if ($AskSharing) { Set-SharedListOptions }
    Start-Sleep -Seconds 5
    Get-Service RdpGuard
    Get-Content (Join-Path $dir 'Guard.log') -Tail 5
    exit 0
}
Write-Host 'The first scan includes ALL retained Security log failures. Keep console access available.'
Write-Host 'Type 3 covers NLA failures and may count SMB or other network failures.'
$mode=Read-Host 'Include type 3 alongside type 10? [Y/n]'
if ($mode -notin '','Y','N') { throw 'Use Y or N' }
$command='"'+$exe+'"'
if ($mode -ne 'N') { $command+=' --network' }
foreach ($file in 'BlockedIPs.txt','TrustedIPs.txt') {
    $path=Join-Path $dir $file
    if (!(Test-Path $path)) { Set-Content -LiteralPath $path -Encoding ascii -Value '# One exact IPv4 or IPv6 address per line' }
}
$trusted=Join-Path $dir 'TrustedIPs.txt'
$ip=Read-Host 'Trusted management IP as seen by this server (Enter to skip)'
if ($ip) {
    $address=[ipaddress]::Parse($ip.Trim())
    if ([ipaddress]::IsLoopback($address) -or $address.ToString() -match '%|^(::|0\.0\.0\.0)$') { throw 'Invalid management address' }
    [IO.File]::AppendAllText($trusted, "`r`n$address`r`n")
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'RdpGuard.exe') -Destination $exe -Force
& $exe --validate
if ($LASTEXITCODE) { throw 'Check the list files and firewall access.' }
& "$env:windir\System32\auditpol.exe" /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable
if ($LASTEXITCODE) { throw 'Cannot enable failed logon auditing' }
Set-SharedListOptions
New-Service -Name RdpGuard -BinaryPathName $command -StartupType Automatic -DependsOn EventLog,MpsSvc | Out-Null
try {
    Invoke-ServiceCommand description RdpGuard 'Monitors Security 4625 failures and blocks all inbound and outbound protocols for listed IPs.'
    Invoke-ServiceCommand failure RdpGuard reset= 86400 actions= restart/10000/restart/30000/restart/60000
    Start-Service RdpGuard
} catch {
    Invoke-ServiceCommand delete RdpGuard
    throw
}
Install-Manager
Start-Sleep -Seconds 5
Get-Service RdpGuard
Write-Host "Installed in $dir. Check Guard.log for monitoring and firewall errors."
Get-Content (Join-Path $dir 'Guard.log') -Tail 5





