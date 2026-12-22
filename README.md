# RDPGuard 3.4.0

A Windows service and desktop manager for blocking repeated failed logons.
RDPGuard blocks an IP after five failures in ten minutes or six failures over any period, whichever occurs first. It applies inbound and outbound
Windows Firewall blocks on all protocols and ports. An IP stays blocked until
removed. Requires x64 Windows Server, .NET Framework 4.8, Windows PowerShell
5.1, NetSecurity and Windows Defender Firewall. The GUI requires Desktop Experience.

## Install or upgrade from GitHub

Review [Deploy.ps1](Deploy.ps1) first. Close any pre-3.4 manager windows, keep independent
console access and run this in **64-bit Windows PowerShell as Administrator**.

```powershell
irm https://henrycraythorne.github.io/RDPGuard/ | iex
```

This runs current main as administrator. It downloads a source snapshot,
builds both executables locally, runs the included tests and starts setup.
Setup runs without prompts. New installations count types 3 and 10. To count only type 10 on a new server, use the extracted package with `.\Setup.ps1 -Type10Only`. Upgrades keep existing detection, trust, history and publishing settings. To install
offline, extract the repository ZIP and run Install.cmd as administrator.
Uninstall.cmd removes the service, its firewall rules and the shortcut,
leaving the lists, files and auditing configuration in place.

## Prevent lockouts

Before remote deployment, put management IPs in `%ProgramFiles%\RdpGuard\TrustedIPs.txt` (one per line). Setup keeps this file. Add routed management and gateway addresses explicitly. Check NAT, gateways and
shared infrastructure before enabling blocks. The first 3.3 scan includes the **entire retained Security log**. Security event 4625 type 10 is counted. Including
type 3 (default) covers many Network Level Authentication failures but can
also count SMB or other network failures. Records without usable source IPs
cannot trigger a block. Domain policy can override local firewall and audit settings.

## Historical matches

On first install or migration from any older version, the service reads all available 4625
events in the active Security channel in record order. Both thresholds apply to historical failures. The service retains up to five outstanding failure times per IP without expiration in
History.xml. Restarts resume from the saved position, including time offline.
It cannot recover overwritten records or read separately exported EVTX files.
A large backfill can delay live processing. Watch Guard.log for completion.

**Review TrustedIPs.txt before upgrading.** Formerly removed addresses can
qualify again on this first scan. An old IP may have a different owner today.
Blocking resets the counter. After migration, unblocking starts a fresh count and survives normal service restarts. Allowed IPs are excluded. A later shared import may restore a public IP.
Do not delete History.xml unless you intend to repeat the scan.

## Shared GitHub blocklist

[View the public list](https://github.com/henrycraythorne/RDPGuard/blob/blocklist/shared.txt).
Every installation and upgrade automatically imports the published list. Setup never asks for a token. New installations do not publish unless configured separately.

* **Import** merges a snapshot into local blocks, skipping trusted addresses.
  Reading requires internet access and no token. Local lists are preserved.
  If the import fails, local protection continues and the service retries every five minutes until successful. There is no ongoing subscription. Upgrading or importing again can restore
  local removals. Add permanent exemptions to Allowed.
* **Publish** merges eligible public addresses from all participating servers
  into shared.txt on the blocklist branch. This includes manually blocked IPs.
  Unblocking locally never removes a shared entry. History is public even if
  an entry is later deleted. Private, reserved and trusted IPs are filtered.
  No server names, login names or event details are added to the file.
  GitHub records commit attribution using the token owner's account.

In **RDPGuard Manager > GitHub publishing**, open the token link, select **Only select repositories** and choose **RDPGuard**. Use a unique token name per server. Paste the generated token into the masked field and click **Save and publish**. The link defaults to 90 days. To rotate a token, save its replacement before revoking the old one. **Disable publishing** deletes the stored credential from this server.
 
To configure a publisher, create a [fine-grained GitHub token](https://github.com/settings/personal-access-tokens/new?name=RDPGuard%20publisher&target_name=henrycraythorne&expires_in=90&contents=write)
with access only to henrycraythorne/RDPGuard and **Contents: Read and write**.
Use an expiry and a separate token per server. Enter it only at the local prompt. This permission can also change source code. Protect main with
branch rules and limit publishing to trusted servers. Do not share your token.
The service uses Windows machine DPAPI and restricts the credential file to
SYSTEM and local administrators. Uninstall deletes the local credential.
Revoke unused tokens on GitHub.

After a GUI update, or to change sharing later, run the desired command in
elevated Windows PowerShell. The GUI upgrade does not prompt for credentials.

```powershell
Set-Location "$env:ProgramFiles\RdpGuard"
.\RdpGuard.exe --check-list
.\RdpGuard.exe --import
.\RdpGuard.exe --configure
```

To stop publishing, run ` .\RdpGuard.exe --disable-sharing ` in that directory.
This does not undo public commits. Configuration checks read access. Check
Guard.log for the first write. The service checks local changes once per minute,
reconciles hourly and retries after conflicts or network failures. A failed
upload does not stop local protection. The shared file has a 1 MB limit.
Review third-party submissions and shared infrastructure before importing.

## Manager tabs

* **Blocked IPs** lists local blocks newest first. It labels entries that are
  currently exempt, even if the old entry remains in BlockedIPs.txt.
* **Allowed IPs** shows manual exceptions and automatic ranges. The service
  derives the ranges from active network adapters using their actual prefixes
  on each scan. It covers directly attached private IPv4 (RFC 1918), link-local
  IPv4 and IPv6, unique-local IPv6, and the server's own addresses. It does
  not trust public neighbours, all private addresses, or routed networks by
  default. These dynamic entries are separate from TrustedIPs.txt. RDPGuard
  skips matching failures, imports and publishing, discards pending counts
  and excludes matches from its IP firewall rules. If an adapter disappears,
  old entries can apply again. Add permanent exceptions explicitly.
* **Ports** lists local TCP listeners and bound UDP ports, grouped by
  protocol and port. It includes bindings and inactive RDPGuard port rules.
  Refresh to see changes. Select a row and choose Open port, Block port or
  Restore default. Confirm to change an inbound rule on all profiles and
  interfaces. Manual port blocks also affect local and trusted clients.
  Have console access before changing management ports. Restore default
  removes only RDPGuard's rule for that protocol and port. Open does not
  start a listener, override IP blocks or change router settings. The rule
  column shows RDPGuard policy, not effective reachability. Group Policy
  and other firewall rules can affect access. Uninstall removes these rules.
* **Windows Update** queries Windows Update Agent for applicable, uninstalled,
  non-hidden updates from the configured source. Select Scan again to refresh.
  Open Windows Update launches Settings on Desktop Experience servers. Review
  and install there. The scan does not install updates or reboot the machine.

An open manager restarts every 15 minutes and restores the active tab and
minimized state. Unsaved text and filters reset. An update in progress can
delay the restart. Closing the manager normally leaves it closed. The service
continues monitoring across routine manager restarts. Setup signals 3.4+
windows to exit and wait for installation before reopening in their original
sessions. Close older windows or busy dialogs if setup times out. This does
not schedule automatic installation of GitHub releases.

## Addition times

The Added (server time) column on both lists uses the server time zone shown
in the manager. It records local list insertion, including the import time for
shared addresses and the time a historical match was added. Reimporting an
existing entry leaves its time intact. Older or hand-edited lines without
timestamps show Unknown. RDPGuard stores the UTC instant as an inline
`# added=` comment for new entries. Keep it when editing. Shared GitHub
entries contain only the IP. Audit timestamps in Guard.log remain UTC.

## Manage addresses

Blocked IPs appear newest first, with unknown timestamps last. Allowed IPs
remain alphabetical. Press Ctrl+F to search both lists. A full IP matches
exactly, while partial text filters as you type. The filter stays active on
refresh. Press Escape in the search box or click Clear to show all IPs.

Setup places the shortcut on the desktop of the administrator running setup.
Upgrades remove the legacy Public Desktop shortcut. SYSTEM installs skip shortcut creation.
Open **RDPGuard Manager** on the desktop and approve elevation. Enter an
exact IPv4 or IPv6 address in Blocked or Allowed, then confirm. Select a row
and click **Remove selected** to remove it. To move an IP, remove it from
its old list first. Allowed addresses take priority. Changes normally take
a few seconds. Service status indicates whether the process is running.
See Guard.log for synchronization and monitoring errors.

The service checks [version.txt](version.txt) on main at startup and hourly.
The manager shows the latest result and server time. Hourly checks only notify you. Click **Update RDPGuard** to immediately install a newer version from main. The manager closes during the build, the service restarts, and the manager reopens. The update uses the same GitHub trust as the install command. GitHub publishing is optional. If GitHub is unreachable local blocking continues.
Maintainers should increment version.txt (major.minor.patch) and the assembly
version in Guard.cs together for releases. Unversioned commits do not trigger alerts.

See [operating instructions](README.txt) for verification, troubleshooting
and manual list editing.
