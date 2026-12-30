# Marketing — CrabbyFiles

How CrabbyFiles presents itself in public. This is a working document,
kept in the open like the rest of the project: no secrets, no private
contact details, nothing here that would embarrass us if quoted.
Platform directory: [`docs/COMMUNITY.md`](COMMUNITY.md). Launch
sequencing and blockers: [`docs/LAUNCH_PLAN.md`](LAUNCH_PLAN.md).

## Brand voice

- **Tagline:** "One file explorer. Every OS."
- **One-liner:** One file explorer, identical on Windows, Linux, and
  Mac — switch operating systems, keep your muscle memory.
- **Palette:** crab orange `#F06423` on deep navy `#1E3A5F`. Orange is
  the accent (logo, highlights, calls to action); navy is the ground.
  Keep text contrast accessible on both.
- **Voice:** direct, specific, and honest about limits. Numbers over
  adjectives. Say what is proven, what is type-checked only, and what
  is not done yet — plainly, in the same post, not in a footnote.
  Playful name, serious engineering; the crab can be fun, the claims
  cannot be inflated.
- **Anti-positioning (say it plainly, it builds trust):** not a pixel
  clone of Explorer/Finder; pre-release; builds unsigned until signing
  is sorted; Mac/Wayland/real-LAN paths not yet proven on hardware.

## Cadence

- **Daily X post** (also mirrored to Bluesky/Mastodon where it fits):
  one concrete thing — a demo clip, a screenshot, a measured number, a
  fixed bug, a known limit being worked on.
- **2–3 dev posts per week** (Reddit, Discord `#announcements`,
  longer-form where appropriate): what shipped, what broke, what is
  next. Built-in-public, with evidence (screenshots, test counts,
  benchmarks with methodology).
- **Weekly changelog:** one consolidated post per week plus a
  `CHANGELOG.md` entry and GitHub Release notes for anything users can
  download. No silent releases.
- **Video:** short demo cuts (30 s) for X/Instagram/YouTube Shorts;
  longer walkthroughs on YouTube per release. Real hardware, real
  files, no sped-up footage — state that in the caption. Burned-in
  captions (most views are muted).

## Launch sequence

Do not launch everywhere the same day. Each step builds proof and lets
early bugs get fixed before the biggest audiences.

1. **Soft launch:** repo public, website live, release with binaries
   and checksums, community channels open (see `COMMUNITY.md`). Share
   with a handful of testers on real Windows/Mac/Linux; fix
   first-contact bugs.
2. **r/rust:** angle = from-scratch engine, pure Rust + audited
   crypto, measured
   numbers. Follow the sub's self-promo rules; disclose "I built this".
3. **Show HN:** angle = identical file explorer on Windows/Linux/Mac,
   built from scratch in Rust. Be present in the comments all day;
   honesty about untested platforms plays well there.
4. **Product Hunt:** only once the Windows build is proven and the
   signing/SmartScreen story is handled. Polish + a maker comment with
   the real story.
5. **Ongoing:** staggered community posts (r/linux, r/windows angles
   per audience), demo clips, changelog posts. Never identical
   cross-posted text.

## Guardrails

- **Drafts are approved by the owner** before posting until the voice is
  trusted. No post goes out on autopilot.
- **No fake engagement, ever:** no bought votes, followers, reviews, or
  comments; no sockpuppets; no engagement bait; no spam. Disclose "I
  built this" everywhere we promote it.
- **Honest benchmarks only:** publish methodology, hardware, and
  caveats with every number. VM numbers are labeled VM numbers;
  comparisons to Explorer/Finder are ballpark unless measured
  head-to-head on the same machine, and say so.
- **No private data in public:** only the project email
  (hello@crabbyfiles.com) and the handles in `COMMUNITY.md` are public
  contact points. No personal phone numbers, personal emails, or
  account credentials in posts, docs, or screenshots.
- **Respect each community's rules** (self-promo, flair, posting
  windows). If a post is removed, ask a mod politely once; do not
  repost around them.
- **Corrections are loud:** if a claim turns out wrong, correct it in
  the same channel where it was made.

## Approved claims

Use these wordings (with their caveats) without re-approval. Anything
stronger needs a fresh measurement first.

- "One file explorer. Every OS." / identical UI on Windows, Linux, Mac.
- Built entirely in Rust on our own UI engine: pure Rust, own UI
  engine, audited pure-Rust crypto — no C, no frameworks. (Never
  claim "zero dependencies" — that stopped being true 2026-12-14
  when the crypto primitives moved to RustCrypto/dalek.)
- No telemetry, no ads, no account.
- ~14 MiB idle RAM (measured, small folder, Linux VM; budget ≤30 MiB).
- 100,000-file folders open without freezing (~350 ms in a weak VM;
  folders stream in asynchronously).
- Parallel copy engine: 10,000 small files ~4× faster than sequential
  in our VM benchmark (0.31 s vs 1.27 s).
- Nearby sharing between Windows/Linux/Mac with PIN/QR pairing and
  end-to-end encryption (real-LAN test still pending — say so).
- Pre-release 0.1.3; 620 tests green at last full run (update the count
  when citing); builds unsigned, so SmartScreen/Gatekeeper will warn.
- Windows runs on real hardware (views, preview, Quick Look, context
  menus, GPU compositing verified); macOS runs in CI on Apple
  Silicon (tests + GUI smoke) but has not yet run on a real Mac;
  Wayland verified
  against a mock compositor, not yet a real one.

Not approved: "faster than Explorer" as a blanket claim, any
real-hardware performance number we have not measured on real
hardware, "production-ready", or implying signed/notarized builds.
