# RDPGuard 3.6.1

Fleet reporting is automatic on install and upgrade. The service sends the machine name, version and public blocked IPs to https://rdpguard.craythornesecurity.com every five minutes. To opt out, use Manager > Fleet > Disconnect or create Fleet.disabled in the installation directory before setup.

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

On first install or migration from any older version, the service reads all available 4625
events in the active Security channel in record order. Both thresholds apply to historical failures. The service retains up to five outstanding failure times per IP without expiration in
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

Fleet management
New and updated installations automatically register at https://rdpguard.craythornesecurity.com on service startup. No prompt or shared key is needed. Every five minutes the service reports this server's machine name, version and current public blocked IPs, including imported addresses. Local networks and trusted IPs are excluded. The fleet operator can view this information. Automatic reports are unverified and shown separately from trusted reports. They never feed the GitHub list or local firewall through fleet management.

An existing administrator-issued key remains trusted. To use a trusted key instead, create one in the dashboard and enter it under Manager > Fleet within 24 hours. Retire any old dashboard entry. Disconnect in Manager disables reporting across upgrades. To disable before installation, create Fleet.disabled in the RdpGuard folder under Program Files. Earlier versions left no marker when disconnected. Protect FleetAuto.dpapi and Fleet.dpapi and never clone them between servers. Removing machine credentials and reinstalling creates a new identity. Check Guard.log for registration or retry messages. The report limit is 65,536 addresses.
