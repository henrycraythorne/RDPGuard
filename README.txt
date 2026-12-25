RDPGuard 3.8.0 | Windows Server x64

Fleet reporting is automatic on install and upgrade. The service sends the machine name, version and public blocked IPs to https://rdpguard.craythornesecurity.com every five minutes. To opt out, use Manager > Fleet > Disconnect or create Fleet.disabled in the installation directory before setup.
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
The service scans about every 3 seconds. Thresholds trigger inbound and outbound Windows Firewall blocks
for that remote IP on every port, protocol and profile. This includes TCP,
UDP and ICMP. Existing connections may persist.
Server-specific blocking rules
------------------------------
The default is seven failures per source IP on one server, accumulated without a time limit. The first three qualifying cycles each block for ten minutes. Each expiry starts a fresh count. Failures during a block do not count. The fourth qualifying cycle creates a permanent block. Public permanent detections from trusted servers enter Fleet Management and reach connected endpoints at their next successful sync. Local networks, allowed addresses and existing local import overrides still take precedence. New local failures can qualify again. Use Allowed IPs for a lasting exemption.

In Manager open Blocked IPs and select Blocking rules. In Fleet Management select Manage, then Edit blocking rules. Set the failure threshold (1-1000), duration in minutes (1-10080) and timed releases (0-100). Zero releases makes the first qualifying block permanent. New rules affect subsequent failures. Current timers retain their expiry. BlockingRules.txt stores the three numbers in that order. The default is 7,10,3.

Select Temporary block in either interface for a one-server timer. Manual timers never consume automatic releases. Timed blocks do not enter BlockedIPs.txt or any shared feed. A separate permanent block for the same IP can still take precedence. Manager shows expiry in server local time. Remove selected releases a timer early. Automatic timers count toward the release limit even if ended early. The service enforces expiry on its next successful scan. History.xml retains failures, timers and release counts across restarts. Retained events use their original timestamps. An upgrade keeps existing permanent blocks, exemptions, partial counts and the event cursor.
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
blocked again after reaching the threshold. History.xml tracks counts and the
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
test username. Check Event Viewer > Windows Logs > Security for seven matching
4625 events with that source IP and logon type under the default settings. Verify the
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

Fleet management and shared protection
Every connected installation registers and sends its machine name, RDPGuard version, current public blocked IPs and source indicators to https://rdpguard.craythornesecurity.com. It reports firewall profile and managed-policy status when polling for jobs. Use Manager > Fleet > Disconnect to opt out, or create Fleet.disabled under Program Files\RdpGuard before installing. Protect FleetAuto.dpapi and Fleet.dpapi. Never copy them between machines.

The service reports and merges the central list on first startup, then every five minutes. It retries connectivity errors in one minute. All registered installations can download the public IP feed. Only trusted machines contribute to the feed. Verify each machine before selecting Approve. A self-reported machine name does not prove ownership. Approval keeps the existing key and adds the machine's eligible sources to the central list. Revoke stops access and cancels pending actions. Previous imports remain on other machines.

A local removal, including a targeted dashboard removal, overrides imports from both Fleet and GitHub on that server. Keep BlockHistory.txt. A new local failure threshold can still re-block the address. Use Allowed IPs for a permanent exemption. Allowed addresses and local interface ranges are never imported. Per-endpoint dashboard blocks stay on that machine. The central feed retains eligible historical blocks after removal from a server. The reporting limit is 65,536 public addresses per endpoint. Check Guard.log for errors.

The central database retains distinct server and IP associations. Detected means RDPGuard observed the failed-login threshold, including evidence recovered from retained Guard logs. Legacy, manually entered, GitHub, fleet and endpoint-only entries are not proof of an attack. Fleet and targeted copies do not become new shared sources. Last report is the last snapshot showing that address, not the time of a login attempt.

Trusted devices check for endpoint-specific actions about every minute. Manage can add or remove a public IP or check for a newer signed GitHub release. Commands expire after 24 hours. Firewall profile changes and uninstall expire after 30 minutes, require the fleet administrator key again and require the separate private managed.policy on the target. Never publish this file. Remote uninstall uses the installed setup removal procedure, which removes the service, credentials and RDPGuard rules but retains installation files and logs. An action marked started means the helper launched. Verify the updated version or removal separately.
