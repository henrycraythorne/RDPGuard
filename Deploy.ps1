# Run in elevated 64-bit Windows PowerShell 5.1.
param([int]$ManagerPid=0,[version]$ExpectedVersion)
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open 64-bit Windows PowerShell as Administrator.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work=Join-Path $env:ProgramFiles ('RDPGuard-Setup-'+[guid]::NewGuid().ToString('N'))
$installed=Join-Path $env:ProgramFiles 'RdpGuard'
$manager=Join-Path $installed 'Manager.exe'
$failure=$null
$lock=$null
try {
    if ($ManagerPid) {
        $process=Get-Process -Id $ManagerPid -ErrorAction SilentlyContinue
        if ($process -and !$process.WaitForExit(15000)) { throw 'Close the manager and retry.' }
        $lock=[IO.File]::Open((Join-Path $installed 'Upgrade.lock'),'OpenOrCreate','ReadWrite','None')
        if (!$ExpectedVersion -or !(Get-Service RdpGuard -ErrorAction SilentlyContinue)) { throw 'The installed service could not be found.' }
        $current=[version](Get-Item $manager).VersionInfo.FileVersion
        if ($ExpectedVersion -le $current) { throw 'The installed version is already current.' }
        Set-Content (Join-Path $installed 'Update.log') "Preparing upgrade to $ExpectedVersion"
    }
    New-Item -ItemType Directory -Path $work | Out-Null
    $archive=Join-Path $work 'source.zip'
    Invoke-WebRequest -UseBasicParsing -TimeoutSec 90 -Uri 'https://codeload.github.com/henrycraythorne/RDPGuard/zip/refs/heads/main' -OutFile $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $work
    $root=Join-Path $work 'RDPGuard-main'
    $version=[version](Get-Content -LiteralPath (Join-Path $root 'version.txt') -Raw).Trim()
    if ($ManagerPid -and $version -ne $ExpectedVersion) { throw 'GitHub version changed during download. Please retry.' }
    $ps="$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
    & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Build.ps1')
    if ($LASTEXITCODE) { throw 'Compilation or self-test failed.' }
    foreach ($file in 'Manager.exe','RdpGuard.exe') {
        $actual=[version](Get-Item (Join-Path $root $file)).VersionInfo.FileVersion
        if ($actual.ToString(3) -ne $version.ToString()) { throw "Unexpected version in $file" }
    }
    $options=@()
    if (!$ManagerPid) { $options+='-AskSharing' }
    & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Setup.ps1') @options
    if ($LASTEXITCODE) { throw 'RDPGuard setup failed. Check service status and Guard.log.' }
    if ($ManagerPid) { Add-Content (Join-Path $installed 'Update.log') "Installed $version" }
} catch {
    if (!$ManagerPid) { throw }
    $failure=$_.Exception.Message
} finally {
    if ($lock) { $lock.Dispose() }
    if (Test-Path -LiteralPath $work) {
        $resolved=(Resolve-Path -LiteralPath $work).ProviderPath
        if ((Split-Path $resolved -Parent) -eq $env:ProgramFiles -and (Split-Path $resolved -Leaf) -match '^RDPGuard-Setup-[a-f0-9]{32}$') {
            Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Continue
        }
    }
    if ($ManagerPid) {
        if ($failure) {
            Add-Type -AssemblyName System.Windows.Forms
            [void][Windows.Forms.MessageBox]::Show($failure,'RDPGuard update failed')
        }
        if (Test-Path -LiteralPath $manager) { Start-Process -FilePath $manager -WorkingDirectory $installed -WindowStyle Normal }
    }
}

