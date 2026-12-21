# Run in elevated 64-bit Windows PowerShell 5.1.
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess -or !([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Open 64-bit Windows PowerShell as Administrator.'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$work=Join-Path $env:ProgramFiles ('RDPGuard-Setup-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $archive=Join-Path $work 'source.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://codeload.github.com/henrycraythorne/RDPGuard/zip/refs/heads/main' -OutFile $archive
    Expand-Archive -LiteralPath $archive -DestinationPath $work
    $root=Join-Path $work 'RDPGuard-main'
    $ps="$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe"
    & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Build.ps1')
    if ($LASTEXITCODE) { throw 'Compilation or self-test failed.' }
    & $ps -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'Setup.ps1')
    if ($LASTEXITCODE) { throw 'RDPGuard setup failed. See error above.' }
} finally {
    $resolved=(Resolve-Path -LiteralPath $work).ProviderPath
    if ((Split-Path $resolved -Parent) -eq $env:ProgramFiles -and (Split-Path $resolved -Leaf) -match '^RDPGuard-Setup-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
