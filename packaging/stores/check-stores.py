#!/usr/bin/env python3
"""Offline checker for packaging/stores/ prep manifests.

Stdlib only, no network. Verifies:
  - 19 apps covered in every channel (snap: 19 app entries in the
    single suite snapcraft.yaml)
  - scoop JSON / nuspec + metainfo XML parse; YAML-lite sanity
    (no tabs, required keys present) for winget/snap/appimagehub
  - every generated file carries DO NOT SUBMIT; no file claims a
    live store listing; placeholders present where data is unverified
    (chocolatey owner, appimagehub icon/screenshot/download)
  - every release URL matches the v0.2.0 asset pattern and exists in
    release-assets-v0.2.0.json; every sha256 in a manifest matches
    the snapshot (hashes came from the release SHA256SUMS*.txt)
Exit 1 with FAIL lines on any violation.
"""
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
STORES = ROOT / "packaging" / "stores"
GEN = STORES / "generated"
URL_RE = re.compile(
    r"https://github\.com/crabbyfiles/crabbyfiles/releases/download/"
    r"v0\.2\.0/[A-Za-z0-9._-]+\.zip")
HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
LIVE_CLAIM_RE = re.compile(
    r"(available (now )?(on|in) (the )?(microsoft store|winget|flathub|"
    r"snap store|chocolatey|scoop|homebrew|aur|appimagehub)|"
    r"install (it )?(from|via) (winget|flathub|snap|chocolatey|brew))",
    re.IGNORECASE)

failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)


def main():
    snap = json.loads((STORES / "release-assets-v0.2.0.json").read_text())
    assets = {a["name"]: a for a in snap["assets"]}
    check(snap["asset_count"] == 85 and len(assets) == 85,
          "snapshot must hold the 85 v0.2.0 assets")
    check(snap["prerelease"] is True, "snapshot must record prerelease")
    hashes = {a["sha256"].lower() for a in assets.values() if "sha256" in a}
    check(len(hashes) == 82, f"expected 82 verified hashes, got {len(hashes)}")

    apps = []
    for p in sorted(ROOT.glob("apps/*/generated/listing-metadata.json")):
        meta = json.loads(p.read_text())
        meta["_slug"] = p.parent.parent.name
        apps.append(meta)
    check(len(apps) == 19, f"expected 19 apps, got {len(apps)}")

    files = [p for p in GEN.rglob("*") if p.is_file()]
    check(bool(files), "generated/ is empty - run generate-store-manifests.py")

    for p in files:
        text = p.read_text()
        rel = p.relative_to(GEN)
        check("DO NOT SUBMIT" in text, f"{rel}: missing DO NOT SUBMIT marker")
        check(not LIVE_CLAIM_RE.search(text),
              f"{rel}: claims a live store listing")
        for url in URL_RE.findall(text):
            check(url.rsplit("/", 1)[1] in assets,
                  f"{rel}: URL asset not in snapshot: {url}")
        for bad in re.findall(
                r"https://github\.com/crabbyfiles/crabbyfiles/releases/"
                r"download/[A-Za-z0-9._$/-]+", text):
            # Scoop autoupdate templates use $version placeholders.
            templated = bad.replace("$version", "0.2.0")
            check(URL_RE.fullmatch(templated) is not None,
                  f"{rel}: release URL off-pattern: {bad}")
        for h in HASH_RE.findall(text):
            check(h.lower() in hashes,
                  f"{rel}: sha256 not in verified snapshot: {h[:12]}...")

    # Per-channel coverage + parse checks.
    scoop = sorted((GEN / "scoop").glob("*.json"))
    check(len(scoop) == 19, f"scoop: {len(scoop)} manifests != 19")
    for p in scoop:
        doc = json.loads(p.read_text())
        check(doc["architecture"]["64bit"]["hash"].lower() in hashes,
              f"scoop/{p.name}: hash unverified")

    choco = sorted((GEN / "chocolatey").glob("*/*.nuspec"))
    check(len(choco) == 19, f"chocolatey: {len(choco)} nuspecs != 19")
    for p in choco:
        ET.parse(p)
        check("PLACEHOLDER-DO-NOT-SUBMIT" in p.read_text(),
              f"chocolatey/{p.parent.name}: owner placeholder missing")
        check((p.parent / "tools" / "chocolateyinstall.ps1").is_file(),
              f"chocolatey/{p.parent.name}: install script missing")

    winget_dirs = sorted(d for d in (GEN / "winget").iterdir() if d.is_dir())
    check(len(winget_dirs) == 19, f"winget: {len(winget_dirs)} packages != 19")
    for d in winget_dirs:
        yamls = sorted(d.glob("0.2.0/*.yaml"))
        check(len(yamls) == 3, f"winget/{d.name}: {len(yamls)} files != 3")
        for y in yamls:
            text = y.read_text()
            check("\t" not in text, f"winget/{d.name}/{y.name}: tab in YAML")
            check(f"PackageIdentifier: {d.name}" in text,
                  f"winget/{d.name}/{y.name}: identifier mismatch")

    brew = sorted((GEN / "homebrew").glob("*.rb"))
    check(len(brew) == 19, f"homebrew: {len(brew)} formulae != 19")
    for p in brew:
        text = p.read_text()
        check(text.count('sha256 "') == 2,
              f"homebrew/{p.name}: need arm+intel sha256")
        check("notarized" in text, f"homebrew/{p.name}: notarization caveat")

    meta = sorted((GEN / "flathub").glob("*.metainfo.xml"))
    check(len(meta) == 19, f"flathub: {len(meta)} metainfo != 19")
    for p in meta:
        root = ET.parse(p).getroot()
        check(root.findtext("id") == p.name.removesuffix(".metainfo.xml"),
              f"flathub/{p.name}: id/filename mismatch")

    aur = sorted((GEN / "aur").glob("*/PKGBUILD"))
    check(len(aur) == 19, f"aur: {len(aur)} PKGBUILDs != 19")
    for p in aur:
        check("sha256sums=('" in p.read_text(),
              f"aur/{p.parent.name}: sha256sums missing")

    hub = sorted((GEN / "appimagehub").glob("*.yaml"))
    check(len(hub) == 19, f"appimagehub: {len(hub)} listings != 19")
    for p in hub:
        check(p.read_text().count("PLACEHOLDER-DO-NOT-SUBMIT") >= 3,
              f"appimagehub/{p.name}: placeholders missing")

    snap_yaml = (GEN / "snap" / "snapcraft.yaml").read_text()
    check("\t" not in snap_yaml, "snap: tab in YAML")
    snap_apps = re.findall(r"^  ([a-z-]+):\n    command: bin/", snap_yaml, re.M)
    check(sorted(snap_apps) == sorted(a["_slug"] for a in apps),
          f"snap: app entries {snap_apps} != 19 app slugs")
    check("grade: devel" in snap_yaml, "snap: grade must stay devel pre-review")

    readme = (STORES / "README.md").read_text()
    for channel in ("winget", "Scoop", "Chocolatey", "Flathub", "Snap",
                    "AUR", "AppImageHub", "Homebrew"):
        check(channel in readme, f"README: channel {channel} missing")

    if failures:
        for f in failures:
            print(f"FAIL: {f}")
        print(f"check-stores: {len(failures)} failure(s)")
        return 1
    print(f"check-stores: OK ({len(files)} generated files, 19 apps x "
          "8 channels, hashes/URLs match snapshot)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
