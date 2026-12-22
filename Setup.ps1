#Requires -RunAsAdministrator
#Requires -Version 5.1
param([switch]$Remove,[switch]$AskSharing,[switch]$Type10Only,[switch]$FleetRemoval)
# Older Deploy.ps1 versions pass -AskSharing. Accept it without prompting.
$ConfirmPreference='None'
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
    foreach ($file in 'Manager.exe','Deploy.ps1','Setup.ps1') {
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
function Import-PublishedBlocks {
    # Run before the first service start, or against the validated upgrade binary.
    param([string]$Binary)
    if ($service) { & $Binary --upgrade-import }
    else { & $Binary --install-import }
    if ($LASTEXITCODE) { throw 'Could not import the shared blocklist or schedule a retry.' }
}
function Invoke-ServiceCommand {
    & "$env:windir\System32\sc.exe" @args
    if ($LASTEXITCODE) { throw "Service configuration error $LASTEXITCODE" }
}
if ($Remove) {
    if ($FleetRemoval) {
        $policy=Join-Path $dir 'managed.policy'
        if (!(Test-Path -LiteralPath $policy) -or (Get-FileHash -LiteralPath $policy).Hash -ne 'D1688FFBABB5F82BE0D03782156889A14A223E66C0F9B3DEF299E5088CFCC169') { throw 'Managed policy missing.' }
    }
    if ($service) {
        if (!$service.PathName.StartsWith(('"' + $exe + '"'))) { throw 'Service path mismatch' }
        Stop-Service RdpGuard
        Invoke-ServiceCommand delete RdpGuard
    }
    Remove-ManagerShortcut $desktop
    Remove-ManagerShortcut $publicDesktop
    foreach ($name in 'managed.policy','FleetReceipt.json') {
        $item=Join-Path $dir $name
        if (Test-Path -LiteralPath $item -PathType Leaf) { Remove-Item -LiteralPath $item -Force }
    }
    $auto=Join-Path $dir 'FleetAuto.dpapi'
    if (Test-Path -LiteralPath $auto) { Remove-Item -LiteralPath $auto -Force }
    $fleet=Join-Path $dir 'Fleet.dpapi'
    if (Test-Path -LiteralPath $fleet) { Remove-Item -LiteralPath $fleet -Force }
    $secret=Join-Path $dir 'GitHub.dpapi'
    if (Test-Path -LiteralPath $secret) { Remove-Item -LiteralPath $secret -Force }
    Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Group -in 'RdpGuard.Local.1','RdpGuard.Ports.1' } | Remove-NetFirewallRule
    Write-Host "Service and local rules removed. Files retained in $dir. Audit policy unchanged."
    exit 0
}

Write-Host "Automatic fleet reporting sends machine name, version and public blocked IPs to rdpguard.craythornesecurity.com unless disabled via Manager > Fleet > Disconnect."
if (!(Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
if ((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected directory link' }


# A delete-on-close file signals all 3.4+ manager sessions to restart after setup.
$gate=[IO.FileStream]::new((Join-Path $dir 'Manager.update'),[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::Read,4096,[IO.FileOptions]::DeleteOnClose)
try {
    $deadline=[DateTime]::UtcNow.AddSeconds(35)
    while (Get-Process -Name Manager -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $dir 'Manager.exe') }) {
        if ([DateTime]::UtcNow -ge $deadline) { throw 'An older or busy manager is still open. Close it and retry.' }
        Start-Sleep -Milliseconds 500
    }
if (!(Test-Path (Join-Path $PSScriptRoot 'Manager.exe')) -or !(Test-Path (Join-Path $PSScriptRoot 'RdpGuard.exe'))) {
    & (Join-Path $PSScriptRoot 'Build.ps1')
}
$profiles=Get-NetFirewallProfile -PolicyStore ActiveStore
$profiles | Format-Table Name,Enabled,AllowLocalFirewallRules
if ($profiles | Where-Object { !$_.Enabled -or $_.AllowLocalFirewallRules -eq 'False' }) {
    Write-Warning 'A profile is disabled or rejects local rules. Check effective policy before relying on blocks.'
}
Write-Warning 'The first 3.3 scan covers the entire retained Security log and may re-block previously removed addresses. Check TrustedIPs.txt.'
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
    Import-PublishedBlocks $stage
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

    Start-Sleep -Seconds 5
    Get-Service RdpGuard
    if (Test-Path (Join-Path $dir 'Guard.log')) { Get-Content (Join-Path $dir 'Guard.log') -Tail 5 }
    exit 0
}
Write-Host 'The first scan includes ALL retained Security log failures. Keep console access available.'
Write-Host 'Type 3 covers NLA failures and may count SMB or other network failures.'
$command='"'+$exe+'"'
if (!$Type10Only) { $command+=' --network' }
foreach ($file in 'BlockedIPs.txt','TrustedIPs.txt') {
    $path=Join-Path $dir $file
    if (!(Test-Path $path)) { Set-Content -LiteralPath $path -Encoding ascii -Value '# One exact IPv4 or IPv6 address per line' }
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'RdpGuard.exe') -Destination $exe -Force
& $exe --validate
if ($LASTEXITCODE) { throw 'Check the list files and firewall access.' }
& "$env:windir\System32\auditpol.exe" /set '/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}' /failure:enable
if ($LASTEXITCODE) { throw 'Cannot enable failed logon auditing' }
Import-PublishedBlocks $exe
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
if (Test-Path (Join-Path $dir 'Guard.log')) { Get-Content (Join-Path $dir 'Guard.log') -Tail 5 }
} finally { $gate.Dispose() }
