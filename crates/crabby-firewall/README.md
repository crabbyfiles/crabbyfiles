# Crabby Firewall

Standalone firewall status and rules manager on the Crabby UI
engine: shield status hero, Home/Public profiles, searchable
rule cards, and gated create/delete — every mutation shows the
exact backend command in an opaque confirmation dialog before
anything runs, and privilege is escalated through the OS
(pkexec) or explained, never assumed.

UI: unified Crabby navy/coral/teal tokens (deep navy rail,
coral active states, teal info), small crab mark, command pill
(accent dot cycles coral/teal/navy/amber, Light/Dark/Glass,
Refresh), shared density metrics, `FramePacer` + `DamageSet`
hover-damage repaint/present, cached visible-rule/count/
analysis view data. Note: shared `crabby-suite-ui` `Pal`
Dark/Glass are neutral charcoal, not navy — the navy tokens are
a documented local fork of the reference brief; if `Pal` moves
navy they should collapse into it.

Screenshots in `screenshots/` are real `--render` output
(demo data, labelled in-frame):

```sh
CRABBY_FW_DEMO=1 CRABBY_FW_THEME=dark \
  CRABBY_FW_RENDER_SIZE=2560x1440 \
  crabby-firewall --render screenshots/firewall-dark-desktop.png
CRABBY_FW_STATE=empty|error|loading   # forced states (render/demo)
CRABBY_FW_DIALOG=new|delete          # dialog previews (render only)
CRABBY_FW_ACCENT=coral|teal|navy|amber
```
