RDPGuard 3.6.0 | Windows Server x64
==============================

Upgrade from a previous version
---------------------------
Close pre-3.4 manager windows before upgrading. Before updating, review BlockedIPs.txt and TrustedIPs.txt in the installed
folder. Include trusted management and shared infrastructure IPs as needed.
A block now affects ALL server communication with that IP, including DNS,
file shares and outbound connections. Keep independent console access.
Run Install.cmd as administrator from a separate extracted folder. It checks
the existing installation, replaces the service binary and starts it again.
Lists and type 3 settings are preserved. The first 3.3 scan rechecks all retained events. The service
automatically replaces its old TCP/UDP rules on the first successful sync.
Check Guard.log and the effective rules below. Do not uninstall first.

Install
-------
Use an x64 Windows Server with .NET Framework 4.8, Windows PowerShell 5.1,
the NetSecurity module and Windows Defender Firewall. The source release is signed. Local binaries lack Authenticode signatures.
Extract the whole ZIP to a local directory under administrator control.
Right-click Install.cmd and choose Run as administrator. On Server Core,
run Install.cmd from an elevated command prompt in the extracted folder.

Setup runs unattended from an elevated 64-bit session. Keep console access
available. Before remote installation, create or update the trusted list at
%ProgramFiles%\RdpGuard\TrustedIPs.txt with one management IP per line.
Setup trusts no IP automatically. The first scan covers all retained events.

New installs count Security 4625 types 10 and 3, including non-RDP network
failures such as SMB. Run .\Setup.ps1 -Type10Only for type 10 alone, which
may miss NLA failures. Upgrades keep the current logon mode.

Setup checks read access, enables Audit Logon failure auditing, and registers
RdpGuard as an automatic LocalSystem service with restart on failure. It
does not open any ports or turn on disabled firewall profiles. Domain policy
may override auditing or ignore local firewall rules.

GitHub sharing
----------------
The service checks GitHub on startup and hourly without a token. Imports
only add new blocks, skipping allowed addresses, local ranges and removed
blocks. Failed imports retry in five minutes. Keep BlockHistory.txt to
preserve local removals. New local attacks can still trigger a block. Use
Allowed to permanently exempt an address. Publishing is optional.
See README.md for migration from older versions and recovery limits.

Automatic local networks
------------------------
Allowed IPs includes the server's own addresses and directly attached private
and link-local IPv4 and IPv6 networks. The service refreshes these automatic
exceptions from active interfaces. Old IP blocks are suppressed while local.
Add routed management addresses explicitly. Public neighbours are excluded.

Ports and Windows Update
------------------------
Ports lists TCP listeners and UDP bindings. Select a row to open or block
inbound traffic on all profiles, or restore the default. Manual port blocks
also affect local and trusted users. Keep console access before changing RDP.
The rule shown is RDPGuard's own policy. Other policies can prevent access.
Windows Update lists available updates. Open Windows Update launches Windows
Settings to install them. Scanning alone does not install or reboot.

Desktop manager and updates
---------------------------
Blocked IPs appear newest first, with unknown timestamps last. Allowed IPs
remain alphabetical. Press Ctrl+F to search both lists. A full IP matches
exactly, while partial text filters as you type. The filter stays active on
refresh. Press Escape in the search box or click Clear to show all IPs.

Setup places the shortcut on the desktop of the administrator running setup.
Upgrades remove the legacy Public Desktop shortcut. SYSTEM installs skip shortcut creation.
Open RDPGuard Manager from the desktop as administrator. Add or remove
individual addresses in Blocked and Allowed. The manager restarts every 15 minutes while open. It also yields to setup and reopens afterward. The status line shows the last startup or hourly GitHub version
check. The service automatically installs newer signed RDPGuard releases
at startup and hourly. Click Update RDPGuard to check immediately.
The Windows Update tab still requires manual installation.
Click any heading to sort, then click again to reverse. Each tab retains
its own sort for your Windows account. See README.md for signature details.

Operation
---------
Both lists display the time added on this server in the server time zone.
RDPGuard stores UTC in # added= comments. Untagged rows show Unknown.
A block resets the failure count. Unblocked IPs start with a fresh count.
The first upgrade to 3.3 rescans retained events to rebuild cumulative counts.
The service scans about every 3 seconds. Five failures from one IP within ten minutes or six failures from that IP over any period trigger inbound and outbound Windows Firewall blocks
for that remote IP on every port, protocol and profile. This includes TCP,
UDP and ICMP. Existing connections may persist.
Blocks stay in place until removed or overridden by the trusted list.
The service checks for firewall drift every minute. Do not edit its rules
directly or reuse names beginning with RdpGuard. Rules group up to 100 IPs.

Open an elevated text editor and edit these files in %ProgramFiles%\RdpGuard
using UTF-8, one literal IPv4 or IPv6 address per line. No CIDR or wildcards.
Lines beginning with # are comments. Loopback and unspecified IPs are ignored
in events and rejected in files.

  BlockedIPs.txt   Delete a line and save to unblock. Add a line to block.
  TrustedIPs.txt   Entries override the blocklist. Remove the corresponding
                   blocked line too if the exception should be permanent.

Save promptly to avoid overwriting a new entry. Keep both files present.
An invalid entry pauses synchronization until corrected. A removed IP can be
blocked again once either threshold is met. History.xml tracks counts and the
Security log cursor across restarts. Leave it intact. Guard.log records UTC
updates and errors and rotates to Guard.old.log at about 4 MiB.

Verify in elevated Windows PowerShell
--------------------------------------
Get-Service RdpGuard
Get-Content "$env:ProgramFiles\RdpGuard\Guard.log" -Tail 15
auditpol /get /subcategory:"{0CCE9215-69AE-11D9-BED3-505054503030}"
Get-NetFirewallProfile -PolicyStore ActiveStore | Format-Table Name,Enabled,AllowLocalFirewallRules

Expect Running, failure auditing enabled, an active firewall profile accepting
local rules and a recent firewall synchronization message without errors.
No rules are expected with an empty blocklist. To test synchronization add
192.0.2.123 to BlockedIPs.txt, save, wait a few seconds and run

$rules = Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName 'RdpGuard *'
$rules | Format-Table DisplayName,Direction,Action,Enabled,Profile
$rules | Get-NetFirewallPortFilter | Format-Table Protocol,LocalPort,RemotePort
$rules | Get-NetFirewallAddressFilter | Format-List RemoteAddress

Expect enabled Inbound and Outbound Block rules with Any profile, Any
protocol and Any ports. Look for the test IP in both address filters.

Check the address appears, then delete that line, save and verify it disappears.
For an end-to-end check use a separate untrusted lab client and a nonexistent
test username. Check Event Viewer > Windows Logs > Security for five matching
4625 events with that source IP and logon type within ten minutes. Verify the
blocklist, log and rules, and try a new connection from the lab client. Remove
the test IP afterward. Never use a real account for deliberate failures.

Removal and source
------------------
Run Uninstall.cmd as administrator. It removes the service and its local
firewall rules. Stopping alone leaves firewall rules active. Files, lists and
audit policy are preserved. After uninstall, remove the installation folder
manually if no longer needed. Reinstall to change detection mode.
Build.ps1 in the extracted folder recompiles Guard.cs and runs tests.
RdpGuard.exe --test runs local tests. --probe checks the real Security
channel and firewall API without adding rules. Use an elevated prompt.

References
https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625
https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol-set
https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwrule-put_remoteaddresses

Fleet management
Open https://rdpguard.craythornesecurity.com and sign in as the fleet administrator. Create a unique endpoint key for each server. Within 24 hours open Manager, select Fleet, paste the key and select Connect. The server name is bound on first use. Revoke the old key and issue a fresh one after a rename. Disconnect locally and revoke the dashboard key when retiring a server.

Reporting is off until enrollment. The service sends its machine name, version and current public blocked IPs (including imports) over HTTPS every five minutes. Trusted addresses and local subnets are excluded. Reports replace only that endpoint's snapshot, up to 65,536 addresses. The dashboard marks reports stale after 15 minutes. See Guard.log for errors. GitHub sharing and local enforcement remain independent. Protect Fleet.dpapi and do not clone it between servers.
