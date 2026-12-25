$ErrorActionPreference='Stop'
Push-Location $PSScriptRoot
try {
    $compiler="$env:windir\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    $common=@('/nologo','/optimize+','/platform:x64','/r:System.ServiceProcess.dll','Guard.cs','Blocking.cs','Changes.cs','Sharing.cs','Fleet.cs','FleetSync.cs','LocalNetworks.cs','Ports.cs','/r:System.Web.Extensions.dll','/r:System.Security.dll')
    & $compiler /out:RdpGuard.exe @common
    if ($LASTEXITCODE) { throw 'Service build failed' }
    Add-Type -AssemblyName System.Drawing
    $stream=[IO.File]::Create((Join-Path $PSScriptRoot 'Shield.ico'))
    try { [Drawing.SystemIcons]::Shield.Save($stream) } finally { $stream.Dispose() }
    & $compiler /target:winexe /main:Manager /win32icon:Shield.ico /win32manifest:Manager.manifest /out:Manager.exe /r:System.Windows.Forms.dll /r:System.Drawing.dll Manager.cs ServerTabs.cs ColumnOrder.cs @common
    if ($LASTEXITCODE) { throw 'Manager build failed' }
    .\RdpGuard.exe --test
    if ($LASTEXITCODE) { throw 'Tests failed' }
} finally { Pop-Location }
