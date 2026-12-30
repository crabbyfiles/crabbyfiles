# Privacy policy — Microsoft Store submission draft

Status: **draft, not yet published.** Microsoft Store requires a
publicly reachable privacy policy URL for any app that accesses
personal information or connects to a network. CrabbyFiles
connects only at the user's direction (below), so a policy URL
is required for submission. This file is the publish-ready text
for `https://crabbyfiles.com/privacy`; it matches the shipped
behaviour described in `docs/PRIVACY.md` (the canonical
engineering statement). If the two ever disagree, `PRIVACY.md`
wins and this page must be corrected before submission.

Nothing here claims a Store listing exists yet: no Partner
Center submission, identity verification, or signing has been
done (see "Still needed from the owner" at the end).

---

## Publishable page text (crabbyfiles.com/privacy)

# CrabbyFiles privacy policy

Last updated: [set on publish]

CrabbyFiles is a file manager. It has **no telemetry**: no
analytics, no crash-reporting service, no usage statistics, no
advertising IDs, and no account system. There is no CrabbyFiles
server for the app to send your data to, and the app never
sends your files, file names, or folder contents anywhere.

### Data stored on your device

Settings, the local search index (including indexed text of
small text files, so search works offline), tags, ratings,
collections, session state, trusted nearby-sharing devices,
saved network locations (never passwords), staged updates, and
crash logs are stored in your per-user app data folder, or
beside the executable in portable mode. Crash logs contain the
app version, OS/architecture, the error message and location,
thread name, command-line arguments, and a backtrace. They stay
on your device; nothing uploads them. You may attach one to a
bug report if you choose.

Deleting the app data folder removes all of the above. The app
does not write personal data anywhere else.

### When the network is used

Only when you start it:

- **Nearby sharing** — while the receiver is on, the app
  announces itself on your local network so your other devices
  can find it. Transfers are encrypted end-to-end between your
  devices and never leave your local network.
- **Network locations** — connecting to an SMB, WebDAV, FTP, or
  HTTP server whose address you typed. Passwords are held in
  memory for the session only and are never written to disk.
- **Update checks** — only if you press "Check for updates" or
  enable check-on-startup and an update server is configured.
  The check is a plain HTTPS request for a signed manifest; it
  carries no identifiers beyond what any HTTPS request reveals
  to that server (your IP address and the request itself).

Opening a file or folder never triggers a network request. The
search index is built locally. Git status badges run your local
`git` installation.

### Children

CrabbyFiles is a general-purpose file manager, is not directed
at children, and collects no data from anyone, children
included.

### Changes

If a future version ever sends data anywhere, it will be
opt-in, off by default, and documented on this page before that
version ships.

### Contact

hello@crabbyfiles.com

---

## Partner Center declarations (fill-in sheet)

Answer these exactly as the shipped app behaves; do not
"round up" to capabilities that are only planned.

| Partner Center question | Answer | Why |
|---|---|---|
| Privacy policy URL | `https://crabbyfiles.com/privacy` (once published) | Required: app can connect to a network at user direction |
| Does the app collect personal information? | No | No telemetry, no accounts, no servers |
| Does the app access personal information on device? | Files/folders the user opens; local search index of user files | It is a file manager; index never leaves the device |
| Capabilities to declare (MSIX) | `runFullTrust` only (full-trust desktop bridge) | No location, camera, microphone, contacts, etc. |
| Age rating (IARC questionnaire) | No violence, sex, gambling, user-generated-content sharing, or location sharing; expected "Everyone"/3+ equivalent | Nearby sharing is device-to-device on LAN, no public UGC; declare "users can interact" only if the questionnaire's wording covers LAN transfer — answer literally at submission time |
| In-app purchases / ads | None | No monetization in app |
| Accessibility / system requirements | Windows 10 1809+ (MSIX floor), x64 + arm64 if both packages are built | Match the actual packages submitted, not aspirations |

Store listing text, screenshots, and icon assets are validated
by `packaging/windows/store-listing/validate-store-listing.py`
against `listing.json` in the same folder.

## Still needed from the owner / real Windows

1. Publish the page text above at crabbyfiles.com/privacy
   (site source is not in this repo; this draft is the content).
2. Microsoft Partner Center developer account + identity
   verification (individual account; ID check is owner-only).
3. Reserve the app name "CrabbyFiles" in Partner Center.
4. Real Windows: build the MSIX (`packaging/msix-store` branch,
   unmerged), test install/launch/uninstall, then submit.
   Store re-signs MSIX packages, so no separate code-signing
   certificate is needed for the Store channel itself; the
   standalone installer/winget channel still needs signing.
5. Confirm the contact email on the published page is monitored.
