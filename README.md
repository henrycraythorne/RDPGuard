# RDPGuard 3.8.0

Fleet reporting is automatic on install and upgrade. The service sends the machine name, version and public blocked IPs to https://rdpguard.craythornesecurity.com every five minutes. To opt out, use Manager > Fleet > Disconnect or create Fleet.disabled in the installation directory before setup.

A Windows service and desktop manager for blocking repeated failed logons.
RDPGuard applies inbound and outbound Windows Firewall blocks on all ports and protocols.

Server-specific blocking rules
------------------------------
The default is seven failures per source IP on one server, accumulated without a time limit. The first three qualifying cycles each block for ten minutes. Each expiry starts a fresh count. Failures during a block do not count. The fourth qualifying cycle creates a permanent block. Public permanent detections from trusted servers enter Fleet Management and reach connected endpoints at their next successful sync. Local networks, allowed addresses and existing local import overrides still take precedence. New local failures can qualify again. Use Allowed IPs for a lasting exemption.

In Manager open Blocked IPs and select Blocking rules. In Fleet Management select Manage, then Edit blocking rules. Set the failure threshold (1-1000), duration in minutes (1-10080) and timed releases (0-100). Zero releases makes the first qualifying block permanent. New rules affect subsequent failures. Current timers retain their expiry. BlockingRules.txt stores the three numbers in that order. The default is 7,10,3.

Select Temporary block in either interface for a one-server timer. Manual timers never consume automatic releases. Timed blocks do not enter BlockedIPs.txt or any shared feed. A separate permanent block for the same IP can still take precedence. Manager shows expiry in server local time. Remove selected releases a timer early. Automatic timers count toward the release limit even if ended early. The service enforces expiry on its next successful scan. History.xml retains failures, timers and release counts across restarts. Retained events use their original timestamps. An upgrade keeps existing permanent blocks, exemptions, partial counts and the event cursor.

Requires x64 Windows Server, .NET Framework 4.8, Windows PowerShell
5.1, NetSecurity and Windows Defender Firewall. The GUI requires Desktop Experience.

## Install or upgrade from GitHub

Review [Deploy.ps1](Deploy.ps1) first. Close any pre-3.4 manager windows, keep independent
console access and run this in **64-bit Windows PowerShell as Administrator**.

```powershell
irm https://henrycraythorne.github.io/RDPGuard/ | iex
```

The bootstrap runs as administrator. It resolves main to one commit, checks the release signature and signed file hashes,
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

On first install or when no compatible history exists, the service reads all available 4625
events in the active Security channel in record order. Outstanding failures are kept in
History.xml. Restarts resume from the saved position, including time offline.
It cannot recover overwritten records or read separately exported EVTX files.
A large backfill can delay live processing. Watch Guard.log for completion.

**Review TrustedIPs.txt before upgrading.** Formerly removed addresses can
qualify again on this first scan. An old IP may have a different owner today.
Blocking resets the counter. After migration, unblocking starts a fresh count and survives normal service restarts. Allowed IPs are excluded. Shared imports respect local removals.
Do not delete History.xml unless you intend to repeat the scan.

## Shared GitHub blocklist

[View the public list](https://github.com/henrycraythorne/RDPGuard/blob/blocklist/shared.txt).
The service pulls the shared list at startup and every hour without a token.
An import failure leaves local monitoring active and retries in five minutes.
See Guard.log for import results. Publishing is optional and separate.

* **Import** adds missing public IPs without changing existing entries, timestamps,
  trusted addresses or automatic local exemptions. Removing an IP from GitHub
  does not remove it locally. Removing a block locally, through the manager or
  by deleting its line in BlockedIPs.txt, prevents shared imports from adding
  it back. This also applies to setup, upgrades and manual imports. Keep the
  server-only BlockHistory.txt file with your lists. It records previously
  blocked public addresses. An address in that history but absent from the
  active list is excluded from imports. A fresh local attack can still meet
  the blocking rules. Use Allowed for a permanent exemption.
* **First upgrade from older builds** uses local logs and the GitHub list as
  of the last recorded successful import to infer earlier removals. If that
  timestamp is missing, the current shared list is marked as already seen.
  This can skip pre-existing shared IPs on that first upgrade. Later new
  entries are imported normally. Older edits with no surviving record cannot
  always be reconstructed. Fresh installs still import the full shared list.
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

An open manager restarts every 15 minutes. During upgrades the installer
signals open managers to release the files, then the managers reopen on the
previous tabs. Unsaved input and searches may reset. A normal manual close
leaves the manager closed. Close any pre-3.4 instances before upgrading.

Click any column heading on any tab to sort. Click again to reverse order.
An arrow shows the active direction. Each tab remembers its own sort for
the current Windows user. IPs and ports sort numerically. Addition times
sort chronologically using UTC, even when two displayed times are identical.
Unknown or automatic timestamps remain at the bottom of a date sort.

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

## Signed automatic updates

The service checks at startup and hourly. A higher version triggers an
unattended RDPGuard upgrade, even with the manager open. Windows operating
system updates remain manual. **Update RDPGuard** requests the same checks
immediately. No GitHub write token is required.

The updater requests the main Git reference without caching, then reads
version.txt and the source ZIP at that exact commit. The installed Deploy.ps1
uses a pinned RSA public key to verify Release.sig against Release.json and
checks the SHA-256 hash of each signed file. Only verified files are extracted
for building. A failed check stops the upgrade before the service is stopped.
Setup checks the binaries, coordinates the manager restart and rolls back
if the replacement service fails to start. Guard.log and Update.log contain
diagnostics. Network failures retry at the next check.

Publishers must increment version.txt and the service and manager versions,
then sign the final source manifest with the offline Windows signing key.
Publish both release files alongside the matching source. The signature
covers the source package. The locally compiled executables are not
Authenticode signed. Protect the original install command and initial
verification script separately. Already installed updaters use the local
verifier, not a remote script from main.

See [operating instructions](README.txt) for verification, troubleshooting
and manual list editing.

Fleet management and shared protection
Every connected installation registers and sends its machine name, RDPGuard version, current public blocked IPs and source indicators to https://rdpguard.craythornesecurity.com. It reports firewall profile and managed-policy status when polling for jobs. Use Manager > Fleet > Disconnect to opt out, or create Fleet.disabled under Program Files\RdpGuard before installing. Protect FleetAuto.dpapi and Fleet.dpapi. Never copy them between machines.

The service reports and merges the central list on first startup, then every five minutes. It retries connectivity errors in one minute. All registered installations can download the public IP feed. Only trusted machines contribute to the feed. Verify each machine before selecting Approve. A self-reported machine name does not prove ownership. Approval keeps the existing key and adds the machine's eligible sources to the central list. Revoke stops access and cancels pending actions. Previous imports remain on other machines.

A local removal, including a targeted dashboard removal, overrides imports from both Fleet and GitHub on that server. Keep BlockHistory.txt. A new local failure threshold can still re-block the address. Use Allowed IPs for a permanent exemption. Allowed addresses and local interface ranges are never imported. Per-endpoint dashboard blocks stay on that machine. The central feed retains eligible historical blocks after removal from a server. The reporting limit is 65,536 public addresses per endpoint. Check Guard.log for errors.

The central database retains distinct server and IP associations. Detected means RDPGuard observed the failed-login threshold, including evidence recovered from retained Guard logs. Legacy, manually entered, GitHub, fleet and endpoint-only entries are not proof of an attack. Fleet and targeted copies do not become new shared sources. Last report is the last snapshot showing that address, not the time of a login attempt.

Trusted devices check for endpoint-specific actions about every minute. Manage can add or remove a public IP or check for a newer signed GitHub release. Commands expire after 24 hours. Firewall profile changes and uninstall expire after 30 minutes, require the fleet administrator key again and require the separate private managed.policy on the target. Never publish this file. Remote uninstall uses the installed setup removal procedure, which removes the service, credentials and RDPGuard rules but retains installation files and logs. An action marked started means the helper launched. Verify the updated version or removal separately.
