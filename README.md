# RDPGuard 3.1

A Windows service and desktop manager for blocking repeated failed logons.
Five failures from one address within ten minutes trigger inbound and outbound
Windows Firewall blocks on all protocols and ports. An IP stays blocked until
removed. Requires x64 Windows Server, .NET Framework 4.8, Windows PowerShell
5.1, NetSecurity and Windows Defender Firewall. The GUI requires Desktop Experience.

## Install or upgrade from GitHub

Review [Deploy.ps1](Deploy.ps1) first. Close RDPGuard Manager, keep independent
console access and run this in **64-bit Windows PowerShell as Administrator**.

```powershell
irm https://henrycraythorne.github.io/RDPGuard/ | iex
```

This runs current main as administrator. It downloads a source snapshot,
builds both executables locally, runs the included tests and starts setup.
Existing installations retain both lists, logon mode and history. To install
offline, extract the repository ZIP and run Install.cmd as administrator.
Uninstall.cmd removes the service, its firewall rules and the shortcut,
leaving the lists, files and auditing configuration in place.

## Prevent lockouts

Enter a trusted management IP on first install. Check NAT, gateways and
shared infrastructure before enabling blocks. The first scan includes the
previous ten minutes. Security event 4625 type 10 is counted. Including
type 3 (default) covers many Network Level Authentication failures but can
also count SMB or other network failures. Records without usable source IPs
cannot trigger a block. Domain policy can override local firewall and audit settings.

## Manage addresses

Open **RDPGuard Manager** on the desktop and approve elevation. Enter an
exact IPv4 or IPv6 address in Blocked or Allowed, then confirm. Select a row
and click **Remove selected** to remove it. To move an IP, remove it from
its old list first. Allowed addresses take priority. Changes normally take
a few seconds. Service status indicates whether the process is running.
See Guard.log for synchronization and monitoring errors.

The service checks [version.txt](version.txt) on main at startup and hourly.
The manager shows the latest result and UTC time. Hourly checks only notify you. Click **Check for updates** to immediately install a newer version from main. The manager closes during the build, the service restarts, and the manager reopens. The update uses the same GitHub trust as the install command. IP lists stay local. If GitHub is unreachable local blocking continues.
Maintainers should increment version.txt (major.minor.patch) and the assembly
version in Guard.cs together for releases. Unversioned commits do not trigger alerts.

See [operating instructions](README.txt) for verification, troubleshooting
and manual list editing.

