RDPGuard 3.2.2 | Windows Server x64
==============================

Upgrade from a previous version
---------------------------
Close RDPGuard Manager before upgrading. Before updating, review BlockedIPs.txt and TrustedIPs.txt in the installed
folder. Include trusted management and shared infrastructure IPs as needed.
A block now affects ALL server communication with that IP, including DNS,
file shares and outbound connections. Keep independent console access.
Run Install.cmd as administrator from a separate extracted folder. It checks
the existing installation, replaces the service binary and starts it again.
Lists and type 3 settings are preserved. The first 3.2 scan rechecks all retained events. The service
automatically replaces its old TCP/UDP rules on the first successful sync.
Check Guard.log and the effective rules below. Do not uninstall first.

Install
-------
Use an x64 Windows Server with .NET Framework 4.8, Windows PowerShell 5.1,
the NetSecurity module and Windows Defender Firewall. The build is unsigned.
Extract the whole ZIP to a local directory under administrator control.
Right-click Install.cmd and choose Run as administrator. On Server Core,
run Install.cmd from an elevated command prompt in the extracted folder.

Keep console or out-of-band access available. Enter a trusted management IP
as the server sees it. A shared NAT address or gateway can represent many
users. The first scan includes the entire retained Security log. Do not test from
your only administrative connection.

The installer offers two detection modes. Enter Y (default) to count Security
event 4625 logon types 10 and 3. This covers remote interactive failures and
network failures often seen with NLA. Type 3 also includes non-RDP services
such as SMB. Enter N for type 10 only, which may miss NLA failures. Neither
choice can identify attempts if Windows records no matching event or no
usable source IP. Each event counts once, across all usernames. An RDP
client can generate more than one event per user action.

Setup checks read access, enables Audit Logon failure auditing, and registers
RdpGuard as an automatic LocalSystem service with restart on failure. It
does not open any ports or turn on disabled firewall profiles. Domain policy
may override auditing or ignore local firewall rules.

Optional sharing
----------------
Setup can merge the GitHub list once and configure public sharing separately.
Review README.md for the token permissions, privacy implications, manual
import and configuration after a GUI upgrade. No publisher is enabled
without a locally supplied token. Unblocking stays local.

Desktop manager and updates
---------------------------
Setup places the shortcut on the desktop of the administrator running setup.
Upgrades remove the legacy Public Desktop shortcut. SYSTEM installs skip shortcut creation.
Open RDPGuard Manager from the desktop as administrator. Add or remove
individual addresses in Blocked and Allowed. Close the manager before
upgrading. The status line shows the last startup or hourly GitHub version
check. Click Check for updates to install a newer version immediately.

Operation
---------
The service scans about every 3 seconds. Five events from one IP within a
rolling ten minutes trigger inbound and outbound Windows Firewall blocks
for that remote IP on every port, protocol and profile. This includes TCP,
UDP and ICMP. Detection is unchanged. Existing connections may persist.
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
blocked again after five new events. History.xml tracks recent counts and the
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






