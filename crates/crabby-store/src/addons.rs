//! Add-ons / DLC (Leap-40): recorded add-on catalog for
//! base apps (kind, price, required base version, listed
//! state) and local ownership records (owned / wishlist /
//! refunded), with a complete-the-collection quote and an
//! install plan naming the exact base-app requirement,
//! shared by the detail dialog, the `--addons` CLI and
//! the `addons_list` / `addons_record` agent verbs.
//!
//! Honest scope: catalog and ownership are recorded
//! locally. No store server, checkout or entitlement
//! backend exists, so nothing is bought, granted or
//! installed and prices are recorded figures only.
//! Persistence is strict atomic owner-only (0600);
//! symlink / corrupt / oversized files are refused and
//! bounds refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const ADDONS_FILE: &str = "addons.txt";
pub const MAX_ADDONS_BYTES: usize = 256 * 1024;
pub const MAX_ADDONS: usize = 500;
pub const MAX_PRICE_CENTS: u64 = 100_000_000;

fn valid_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("addons {what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("addons {what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return Err(format!("addons {what} holds control characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "addons {what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

fn valid_id(text: &str, what: &str) -> Result<(), String> {
    valid_text(text, what, 120)?;
    if text.starts_with('.')
        || text.ends_with('.')
        || text.contains("..")
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "addons {what} {text:?} wants letters, digits, '-', '_' or '.'; refusing"
        ));
    }
    Ok(())
}

pub fn money(cents: u64, currency: &str) -> String {
    foundation::text::money(cents, currency)
}

/// Dotted numeric version compare: true when `have` is at
/// least `want`. Malformed versions refuse.
pub fn version_at_least(have: &str, want: &str) -> Result<bool, String> {
    let parse = |v: &str| -> Result<Vec<u64>, String> {
        let parts: Vec<&str> = v.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return Err(format!("version {v:?} wants dotted numbers; refusing"));
        }
        parts
            .iter()
            .map(|p| {
                // Canonical dotted numbers only: "+1" and "01"
                // are second spellings of one version.
                if p.is_empty()
                    || !p.bytes().all(|b| b.is_ascii_digit())
                    || (p.len() > 1 && p.starts_with('0'))
                {
                    return Err(format!("version {v:?} wants dotted numbers; refusing"));
                }
                p.parse::<u64>()
                    .map_err(|_| format!("version {v:?} wants dotted numbers; refusing"))
            })
            .collect()
    };
    let have_parts = parse(have)?;
    let want_parts = parse(want)?;
    for i in 0..have_parts.len().max(want_parts.len()) {
        let h = have_parts.get(i).copied().unwrap_or(0);
        let w = want_parts.get(i).copied().unwrap_or(0);
        if h != w {
            return Ok(h > w);
        }
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddonKind {
    Dlc,
    ContentPack,
    SeasonPass,
    Theme,
    Soundtrack,
}

impl AddonKind {
    pub fn parse(text: &str) -> Result<AddonKind, String> {
        match text {
            "dlc" => Ok(AddonKind::Dlc),
            "content-pack" => Ok(AddonKind::ContentPack),
            "season-pass" => Ok(AddonKind::SeasonPass),
            "theme" => Ok(AddonKind::Theme),
            "soundtrack" => Ok(AddonKind::Soundtrack),
            other => Err(format!(
                "addon kind wants dlc|content-pack|season-pass|theme|soundtrack, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            AddonKind::Dlc => "dlc",
            AddonKind::ContentPack => "content-pack",
            AddonKind::SeasonPass => "season-pass",
            AddonKind::Theme => "theme",
            AddonKind::Soundtrack => "soundtrack",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddonState {
    Listed,
    Unlisted,
    Retired,
}

impl AddonState {
    pub fn parse(text: &str) -> Result<AddonState, String> {
        match text {
            "listed" => Ok(AddonState::Listed),
            "unlisted" => Ok(AddonState::Unlisted),
            "retired" => Ok(AddonState::Retired),
            other => Err(format!(
                "addon state wants listed|unlisted|retired, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            AddonState::Listed => "listed",
            AddonState::Unlisted => "unlisted",
            AddonState::Retired => "retired",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Addon {
    pub id: String,
    pub app_id: String,
    pub title: String,
    pub kind: AddonKind,
    pub price_cents: u64,
    pub currency: String,
    pub requires_version: String,
    pub state: AddonState,
}

impl Addon {
    pub fn validate(&self) -> Result<(), String> {
        valid_id(&self.id, "addon id")?;
        valid_id(&self.app_id, "app id")?;
        valid_text(&self.title, "title", 160)?;
        if self.price_cents > MAX_PRICE_CENTS {
            return Err(format!(
                "addon {:?} price over bound; refusing, not clamping",
                self.id
            ));
        }
        if self.currency.len() != 3 || !self.currency.chars().all(|c| c.is_ascii_uppercase()) {
            return Err(format!(
                "addon currency {:?} wants a 3-letter code; refusing",
                self.currency
            ));
        }
        version_at_least(&self.requires_version, &self.requires_version)?;
        Ok(())
    }
    /// Spec: `id|app-id|title|kind|price-cents|currency|requires-version|state`.
    pub fn parse_spec(spec: &str) -> Result<Addon, String> {
        let parts: Vec<&str> = spec.split('|').collect();
        if parts.len() != 8 {
            return Err(format!(
                "addon spec {spec:?} wants id|app-id|title|kind|price-cents|currency|requires-version|state"
            ));
        }
        let addon = Addon {
            id: parts[0].to_string(),
            app_id: parts[1].to_string(),
            title: parts[2].to_string(),
            kind: AddonKind::parse(parts[3])?,
            price_cents: crate::parse_canonical_u64(parts[4])
                .ok_or_else(|| format!("addon price wants canonical cents, got {:?}", parts[4]))?,
            currency: parts[5].to_string(),
            requires_version: parts[6].to_string(),
            state: AddonState::parse(parts[7])?,
        };
        addon.validate()?;
        Ok(addon)
    }
    pub fn line(&self) -> String {
        format!(
            "{}: {:?} ({}) for {}, {}, needs base {}, {}",
            self.id,
            self.title,
            self.kind.key(),
            self.app_id,
            money(self.price_cents, &self.currency),
            self.requires_version,
            self.state.key()
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnershipState {
    Owned,
    Wishlist,
    Refunded,
}

impl OwnershipState {
    pub fn parse(text: &str) -> Result<OwnershipState, String> {
        match text {
            "owned" => Ok(OwnershipState::Owned),
            "wishlist" => Ok(OwnershipState::Wishlist),
            "refunded" => Ok(OwnershipState::Refunded),
            other => Err(format!(
                "ownership state wants owned|wishlist|refunded, got {other:?}"
            )),
        }
    }
    pub fn key(&self) -> &'static str {
        match self {
            OwnershipState::Owned => "owned",
            OwnershipState::Wishlist => "wishlist",
            OwnershipState::Refunded => "refunded",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ownership {
    pub addon_id: String,
    pub state: OwnershipState,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddonsBook {
    pub addons: Vec<Addon>,
    pub ownership: Vec<Ownership>,
}

impl AddonsBook {
    pub fn validate(&self) -> Result<(), String> {
        if self.addons.len() > MAX_ADDONS || self.ownership.len() > MAX_ADDONS {
            return Err("addons book over bound; refusing".into());
        }
        // Folded-id sets instead of linear `contains`
        // probes and a per-record rescan of every addon
        // (the cap above bounds this at 500 + 500, but the
        // quadratic shape also ran on every save/load
        // validation). Error precedence is unchanged:
        // per addon, its own validation before the
        // duplicate check; per ownership record, id
        // validity, then existence, then duplicate.
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for addon in &self.addons {
            addon.validate()?;
            if !seen.insert(addon.id.to_ascii_lowercase()) {
                return Err(format!(
                    "addon {:?} repeats; refusing a duplicate",
                    addon.id
                ));
            }
        }
        let mut owned_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for record in &self.ownership {
            valid_id(&record.addon_id, "addon id")?;
            let key = record.addon_id.to_ascii_lowercase();
            if !seen.contains(&key) {
                return Err(format!(
                    "ownership for {:?} has no recorded addon; refusing to guess one",
                    record.addon_id
                ));
            }
            if !owned_seen.insert(key) {
                return Err(format!(
                    "ownership for {:?} repeats; refusing a duplicate",
                    record.addon_id
                ));
            }
        }
        Ok(())
    }

    pub fn record_addon(&mut self, addon: Addon) -> Result<String, String> {
        addon.validate()?;
        if self
            .addons
            .iter()
            .any(|a| a.id.eq_ignore_ascii_case(&addon.id))
        {
            return Err(format!(
                "addon {:?} is already recorded; refusing a duplicate",
                addon.id
            ));
        }
        if self.addons.len() >= MAX_ADDONS {
            return Err(format!("already {MAX_ADDONS} addons; refusing"));
        }
        let line = addon.line();
        self.addons.push(addon);
        Ok(line)
    }

    pub fn get(&self, addon_id: &str) -> Option<&Addon> {
        self.addons
            .iter()
            .find(|a| a.id.eq_ignore_ascii_case(addon_id))
    }

    pub fn ownership_of(&self, addon_id: &str) -> Option<OwnershipState> {
        self.ownership
            .iter()
            .find(|o| o.addon_id.eq_ignore_ascii_case(addon_id))
            .map(|o| o.state)
    }

    /// Folded-id ownership index for passes that look up
    /// many addons (quote, listing): first record wins,
    /// exactly as `ownership_of`'s linear `find`.
    fn ownership_index(&self) -> std::collections::HashMap<String, OwnershipState> {
        let mut index = std::collections::HashMap::with_capacity(self.ownership.len());
        for record in &self.ownership {
            index
                .entry(record.addon_id.to_ascii_lowercase())
                .or_insert(record.state);
        }
        index
    }

    /// Record or move ownership. Legal: none -> wishlist/
    /// owned, wishlist -> owned, owned -> refunded,
    /// refunded -> wishlist. Buying a retired/unlisted
    /// addon (moving to owned) refuses.
    pub fn set_ownership(
        &mut self,
        addon_id: &str,
        next: OwnershipState,
    ) -> Result<Vec<String>, String> {
        valid_id(addon_id, "addon id")?;
        let addon = self
            .get(addon_id)
            .ok_or_else(|| format!("no addon {addon_id:?} recorded; refusing to guess one"))?;
        if next == OwnershipState::Owned && addon.state != AddonState::Listed {
            return Err(format!(
                "addon {:?} is {}; only listed addons can become owned, refusing",
                addon.id,
                addon.state.key()
            ));
        }
        let current = self.ownership_of(addon_id);
        let legal = matches!(
            (current, next),
            (None, OwnershipState::Wishlist)
                | (None, OwnershipState::Owned)
                | (Some(OwnershipState::Wishlist), OwnershipState::Owned)
                | (Some(OwnershipState::Owned), OwnershipState::Refunded)
                | (Some(OwnershipState::Refunded), OwnershipState::Wishlist)
        );
        if !legal {
            return Err(format!(
                "addon {addon_id:?} ownership cannot go {} -> {}; refusing the illegal transition",
                current.map(|s| s.key()).unwrap_or("none"),
                next.key()
            ));
        }
        let title = addon.title.clone();
        match self
            .ownership
            .iter_mut()
            .find(|o| o.addon_id.eq_ignore_ascii_case(addon_id))
        {
            Some(record) => record.state = next,
            None => self.ownership.push(Ownership {
                addon_id: addon_id.to_string(),
                state: next,
            }),
        }
        Ok(vec![
            format!(
                "Addon {addon_id:?} ({title:?}) ownership is now {} in this local model.",
                next.key()
            ),
            "Local record only: nothing was bought, refunded or granted.".into(),
        ])
    }

    /// Complete-the-collection quote for one base app:
    /// listed addons not owned, exact total per currency.
    /// Quote only; nothing is bought.
    pub fn collection_quote(&self, app_id: &str) -> Result<Vec<String>, String> {
        valid_id(app_id, "app id")?;
        let mine: Vec<&Addon> = self
            .addons
            .iter()
            .filter(|a| a.app_id.eq_ignore_ascii_case(app_id))
            .collect();
        if mine.is_empty() {
            return Err(format!(
                "no addons recorded for {app_id:?}; refusing to quote an empty collection"
            ));
        }
        let mut lines = vec![format!("Complete-the-collection quote for {app_id:?}:")];
        // Indexed lookups: ownership was rescanned per
        // addon and the per-currency totals per missing
        // addon (a hand-built book is not capped here, so
        // both were quadratic). First-match ownership,
        // first-seen currency order, and the overflow
        // point are unchanged.
        let ownership = self.ownership_index();
        let mut totals: Vec<(String, u64, usize)> = Vec::new();
        let mut total_index: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut missing = 0usize;
        let mut unavailable = 0usize;
        for addon in &mine {
            let owned =
                ownership.get(&addon.id.to_ascii_lowercase()) == Some(&OwnershipState::Owned);
            if owned {
                lines.push(format!("  owned: {} ({:?})", addon.id, addon.title));
            } else if addon.state != AddonState::Listed {
                unavailable += 1;
                lines.push(format!(
                    "  unavailable ({}): {} ({:?})",
                    addon.state.key(),
                    addon.id,
                    addon.title
                ));
            } else {
                missing += 1;
                lines.push(format!(
                    "  missing: {} ({:?}) {}",
                    addon.id,
                    addon.title,
                    money(addon.price_cents, &addon.currency)
                ));
                match total_index.get(addon.currency.as_str()) {
                    Some(&i) => {
                        totals[i].1 =
                            totals[i].1.checked_add(addon.price_cents).ok_or_else(|| {
                                "collection quote total overflow; refusing".to_string()
                            })?;
                        totals[i].2 += 1;
                    }
                    None => {
                        total_index.insert(addon.currency.clone(), totals.len());
                        totals.push((addon.currency.clone(), addon.price_cents, 1));
                    }
                }
            }
        }
        if missing == 0 && unavailable == 0 {
            lines.push("Collection complete on recorded facts: nothing missing.".into());
        } else {
            for (currency, total, count) in &totals {
                lines.push(format!(
                    "Total to complete: {} for {count} addon(s).",
                    money(*total, currency)
                ));
            }
            if unavailable > 0 {
                lines.push(format!(
                    "{unavailable} addon(s) unavailable (retired/unlisted): the collection cannot be completed on recorded facts."
                ));
            }
        }
        lines.push("Quote only: no checkout exists and nothing was bought.".into());
        Ok(lines)
    }

    /// Install plan naming the exact base-app requirement
    /// against a stated installed version. Plan only.
    pub fn install_plan(
        &self,
        addon_id: &str,
        installed_version: &str,
    ) -> Result<Vec<String>, String> {
        valid_id(addon_id, "addon id")?;
        let addon = self
            .get(addon_id)
            .ok_or_else(|| format!("no addon {addon_id:?} recorded; refusing to guess one"))?;
        let mut lines = vec![format!(
            "Install plan for addon {:?} ({:?}, {}) on base {}:",
            addon.id,
            addon.title,
            addon.kind.key(),
            addon.app_id
        )];
        if installed_version.trim().is_empty() {
            lines.push(format!(
                "Blocked: base app {} is not recorded as installed; it needs version {} or newer.",
                addon.app_id, addon.requires_version
            ));
        } else if version_at_least(installed_version, &addon.requires_version)? {
            lines.push(format!(
                "Base {} {installed_version} meets the {} requirement.",
                addon.app_id, addon.requires_version
            ));
        } else {
            lines.push(format!(
                "Blocked: base {} {installed_version} is older than the required {}.",
                addon.app_id, addon.requires_version
            ));
        }
        match self.ownership_of(addon_id) {
            Some(OwnershipState::Owned) => lines.push("Ownership: owned on recorded facts.".into()),
            other => lines.push(format!(
                "Blocked: ownership is {}, not owned.",
                other.map(|s| s.key()).unwrap_or("none")
            )),
        }
        if addon.state != AddonState::Listed {
            lines.push(format!(
                "Note: addon is {} in the recorded catalog.",
                addon.state.key()
            ));
        }
        lines.push("Plan only: no entitlement backend exists and nothing was installed.".into());
        Ok(lines)
    }

    pub fn summary(&self) -> String {
        // One pass per list instead of three filtered
        // recounts.
        let listed = self
            .addons
            .iter()
            .filter(|a| a.state == AddonState::Listed)
            .count();
        let (mut owned, mut wishlist) = (0usize, 0usize);
        for record in &self.ownership {
            match record.state {
                OwnershipState::Owned => owned += 1,
                OwnershipState::Wishlist => wishlist += 1,
                OwnershipState::Refunded => {}
            }
        }
        format!(
            "addons: {} recorded ({listed} listed), {owned} owned, {wishlist} wishlist",
            self.addons.len()
        )
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut lines = vec![self.summary()];
        if self.addons.is_empty() {
            lines.push("No addons recorded yet.".into());
        }
        // Indexed ownership when more than one row is
        // shown; a single row keeps the direct first-match
        // scan and builds no index.
        let shown = self.addons.len().min(max);
        let ownership = (shown > 1).then(|| self.ownership_index());
        for addon in self.addons.iter().take(max) {
            let state = match &ownership {
                Some(index) => index.get(&addon.id.to_ascii_lowercase()).copied(),
                None => self.ownership_of(&addon.id),
            };
            let ownership = state.map(|s| s.key()).unwrap_or("not owned");
            lines.push(format!("{} [{ownership}]", addon.line()));
        }
        lines.push("Recorded locally only: nothing is bought, granted or installed.".into());
        lines
    }

    pub fn demo() -> AddonsBook {
        let mut book = AddonsBook::default();
        for spec in [
            "starforge-dlc-1|com.example.starforge|Ember Deep|dlc|1499|USD|1.2|listed",
            "starforge-pass|com.example.starforge|Season Pass|season-pass|2999|USD|1.0|listed",
            "starforge-ost|com.example.starforge|Soundtrack|soundtrack|999|USD|1.0|listed",
            "notes-theme|com.example.field-notes|Paper Theme|theme|499|USD|2.0|unlisted",
        ] {
            let _ = book.record_addon(Addon::parse_spec(spec).expect("demo addon is valid"));
        }
        let _ = book.set_ownership("starforge-dlc-1", OwnershipState::Owned);
        let _ = book.set_ownership("starforge-pass", OwnershipState::Wishlist);
        book
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-addons v1\n");
        for a in &self.addons {
            out.push_str(&format!(
                "addon: {}|{}|{}|{}|{}|{}|{}|{}\n",
                esc(&a.id),
                esc(&a.app_id),
                esc(&a.title),
                a.kind.key(),
                a.price_cents,
                a.currency,
                a.requires_version,
                a.state.key()
            ));
        }
        for o in &self.ownership {
            out.push_str(&format!(
                "ownership: {}|{}\n",
                esc(&o.addon_id),
                o.state.key()
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<AddonsBook, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_ADDONS_BYTES {
            return Err("addons file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-addons v1") {
            return Err("addons file has an unknown header".into());
        }
        let mut book = AddonsBook::default();
        for line in lines {
            if let Some(rest) = line.strip_prefix("addon: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 8 {
                    return Err(format!("addons record {line:?} is malformed"));
                }
                // Canonical spellings only, as encode emits:
                // the lenient spec parsers (trim/case-fold) must
                // not let a hand-edited file load as a record
                // encode() would never write.
                let kind = AddonKind::parse(parts[3])?;
                let state = AddonState::parse(parts[7])?;
                let price_cents: u64 = parts[4]
                    .parse()
                    .map_err(|_| "addons price is malformed".to_string())?;
                if kind.key() != parts[3]
                    || state.key() != parts[7]
                    || price_cents.to_string() != parts[4]
                {
                    return Err(format!("addons record {line:?} is not canonical"));
                }
                book.record_addon(Addon {
                    id: unesc(parts[0])?,
                    app_id: unesc(parts[1])?,
                    title: unesc(parts[2])?,
                    kind,
                    price_cents,
                    currency: parts[5].to_string(),
                    requires_version: parts[6].to_string(),
                    state,
                })?;
            } else if let Some(rest) = line.strip_prefix("ownership: ") {
                let parts: Vec<&str> = rest.split('|').collect();
                if parts.len() != 2 {
                    return Err(format!("addons record {line:?} is malformed"));
                }
                let state = OwnershipState::parse(parts[1])?;
                if state.key() != parts[1] {
                    return Err(format!("addons record {line:?} is not canonical"));
                }
                if book.ownership.len() >= MAX_ADDONS {
                    // Refuse during the scan, as record_addon
                    // does for addons, instead of building an
                    // unbounded ownership list for validate().
                    return Err("addons book over bound; refusing".into());
                }
                book.ownership.push(Ownership {
                    addon_id: unesc(parts[0])?,
                    state,
                });
            } else {
                return Err(format!("addons file has an unknown record {line:?}"));
            }
        }
        book.validate()?;
        Ok(book)
    }
}

fn esc(text: &str) -> String {
    foundation::text::escape_pipe_comma_field(text)
}

fn unesc(text: &str) -> Result<String, String> {
    crate::unesc_canonical(text, true)
}

pub fn addons_path(dir: &Path) -> PathBuf {
    dir.join(ADDONS_FILE)
}

pub fn load_addons(dir: &Path) -> Result<Option<AddonsBook>, String> {
    let path = addons_path(dir);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "addons {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_nofollow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_ADDONS_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_ADDONS_BYTES {
        return Err(format!("addons file {} is too large", path.display()));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("addons file {} is not UTF-8", path.display()))?;
    AddonsBook::decode(&text).map(Some)
}

pub fn save_addons(dir: &Path, book: &AddonsBook) -> Result<PathBuf, String> {
    book.validate()?;
    // Round-trip guard: validate() caps counts/fields, not
    // encoded length, and spec-encoded fields containing
    // '|' pass validate but fail decode. Never replace a
    // good file with one the loader would refuse.
    // Equality alone can be semantic (a version spelled
    // 1.2 vs 1.2.0), so also require the byte fixed
    // point, and write this checked `encoded` binding
    // exactly rather than re-encoding at write time.
    let encoded = book.encode();
    if encoded.len() > MAX_ADDONS_BYTES {
        return Err(format!(
            "encoded book is {} bytes, over the {MAX_ADDONS_BYTES}-byte load cap; refusing to save a file load would refuse",
            encoded.len()
        ));
    }
    match AddonsBook::decode(&encoded) {
        Ok(round_trip) if round_trip == *book && round_trip.encode() == encoded => {}
        Ok(_) => return Err("book does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("book is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let path = addons_path(dir);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "addons {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = dir.join(format!(
        ".addons.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(d) = fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_quote_and_install_plan() {
        let book = AddonsBook::demo();
        let quote = book
            .collection_quote("com.example.starforge")
            .unwrap()
            .join("\n");
        assert!(quote.contains("owned: starforge-dlc-1"), "{quote}");
        assert!(quote.contains("Total to complete: USD 39.98"), "{quote}");
        let plan = book
            .install_plan("starforge-dlc-1", "1.1")
            .unwrap()
            .join("\n");
        assert!(plan.contains("older than the required 1.2"), "{plan}");
        let plan = book
            .install_plan("starforge-dlc-1", "1.2.1")
            .unwrap()
            .join("\n");
        assert!(plan.contains("meets the 1.2 requirement"), "{plan}");
        assert!(book.collection_quote("com.example.nope").is_err());
        assert!(version_at_least("2.0", "10.0").unwrap() == false);
    }

    #[test]
    fn ownership_transitions_and_unlisted_refuse() {
        let mut book = AddonsBook::demo();
        assert!(
            book.set_ownership("notes-theme", OwnershipState::Owned)
                .is_err(),
            "unlisted"
        );
        assert!(book
            .set_ownership("starforge-dlc-1", OwnershipState::Wishlist)
            .is_err());
        book.set_ownership("starforge-dlc-1", OwnershipState::Refunded)
            .unwrap();
        book.set_ownership("starforge-dlc-1", OwnershipState::Wishlist)
            .unwrap();
        book.set_ownership("starforge-pass", OwnershipState::Owned)
            .unwrap();
        let dup = book.addons[0].clone();
        assert!(book.record_addon(dup).is_err());
    }

    #[test]
    fn proof51_decode_and_version_are_canonical() {
        let book = AddonsBook::demo();
        let text = book.encode();
        // Non-canonical spellings encode() never emits must not
        // load as the same record: padded/upper-case enums,
        // signed or zero-padded price, non-canonical version.
        for bad in [
            text.replacen("|dlc|", "|DLC|", 1),
            text.replacen("|1499|", "|+01499|", 1),
            text.replacen("|1.2|listed", "|01.2|listed", 1),
            text.replacen("|listed\n", "| listed \n", 1),
        ] {
            assert!(AddonsBook::decode(&bad).is_err(), "{bad}");
        }
        assert!(version_at_least("01.2", "1.2").is_err());
        assert!(version_at_least("+1.2", "1.2").is_err());
        assert!(version_at_least("1.2", "1.02").is_err());
        // Format chars in a title spoof the displayed name.
        let mut spoofed = book.clone();
        spoofed.addons[0].title = "Ember\u{202e}Deep".into();
        assert!(spoofed.validate().is_err());
        // A dot-only id is a path component, not an identity.
        assert!(Addon::parse_spec("..|com.example.app|T|dlc|1|USD|1.0|listed").is_err());
        assert!(Addon::parse_spec("a..b|com.example.app|T|dlc|1|USD|1.0|listed").is_err());
    }

    #[test]
    fn indexed_validate_quote_lines_preserve_precedence_and_scale() {
        let addon = |id: &str, currency: &str, price: u64, state: AddonState| Addon {
            id: id.into(),
            app_id: "com.example.app".into(),
            title: format!("Title {id}"),
            kind: AddonKind::Dlc,
            price_cents: price,
            currency: currency.into(),
            requires_version: "1.0".into(),
            state,
        };
        // Validate precedence: an invalid duplicate reports
        // its own invalidity, a valid duplicate reports the
        // duplicate before a later invalid row, ownership
        // existence precedes ownership duplication.
        let mut bad_dup = addon("X", "USD", 1, AddonState::Listed);
        bad_dup.currency = "usd".into();
        let book = AddonsBook {
            addons: vec![addon("x", "USD", 1, AddonState::Listed), bad_dup],
            ownership: Vec::new(),
        };
        assert!(book.validate().unwrap_err().contains("currency"));
        let mut bad_later = addon("y", "USD", 1, AddonState::Listed);
        bad_later.currency = "usd".into();
        let book = AddonsBook {
            addons: vec![
                addon("x", "USD", 1, AddonState::Listed),
                addon("X", "USD", 1, AddonState::Listed),
                bad_later,
            ],
            ownership: Vec::new(),
        };
        assert!(book.validate().unwrap_err().contains("repeats"));
        let book = AddonsBook {
            addons: vec![addon("x", "USD", 1, AddonState::Listed)],
            ownership: vec![
                Ownership {
                    addon_id: "ghost".into(),
                    state: OwnershipState::Owned,
                },
                Ownership {
                    addon_id: "GHOST".into(),
                    state: OwnershipState::Owned,
                },
            ],
        };
        assert!(book.validate().unwrap_err().contains("no recorded addon"));
        let book = AddonsBook {
            addons: vec![addon("x", "USD", 1, AddonState::Listed)],
            ownership: vec![
                Ownership {
                    addon_id: "x".into(),
                    state: OwnershipState::Owned,
                },
                Ownership {
                    addon_id: "X".into(),
                    state: OwnershipState::Wishlist,
                },
            ],
        };
        assert!(book.validate().unwrap_err().contains("ownership"));
        // Quote: first ownership record wins, totals in
        // first-seen currency order.
        let book = AddonsBook {
            addons: vec![
                addon("a1", "USD", 100, AddonState::Listed),
                addon("a2", "EUR", 200, AddonState::Listed),
                addon("a3", "USD", 300, AddonState::Listed),
                addon("a4", "GBP", 400, AddonState::Retired),
            ],
            ownership: vec![
                Ownership {
                    addon_id: "A1".into(),
                    state: OwnershipState::Owned,
                },
                Ownership {
                    addon_id: "a1".into(),
                    state: OwnershipState::Wishlist,
                },
                Ownership {
                    addon_id: "a2".into(),
                    state: OwnershipState::Wishlist,
                },
            ],
        };
        let quote = book.collection_quote("COM.EXAMPLE.APP").unwrap().join("\n");
        assert!(quote.contains("owned: a1"), "{quote}");
        let eur = quote.find("Total to complete: EUR").unwrap();
        let usd = quote.find("Total to complete: USD").unwrap();
        assert!(eur < usd, "{quote}");
        assert!(quote.contains("1 addon(s) unavailable"), "{quote}");
        // Summary counts ownership records, duplicate
        // rows included, as before.
        assert_eq!(
            book.summary(),
            "addons: 4 recorded (3 listed), 1 owned, 2 wishlist"
        );
        let lines = book.lines(2);
        assert_eq!(lines.len(), 4);
        assert!(lines[1].ends_with("[owned]"), "{lines:?}");
        assert!(lines[2].ends_with("[wishlist]"), "{lines:?}");
        assert_eq!(book.lines(0).len(), 2);
        assert_eq!(book.lines(1).len(), 3);
        // Overflow still refuses at the same addon.
        let book = AddonsBook {
            addons: vec![
                addon("big1", "USD", u64::MAX, AddonState::Listed),
                addon("big2", "USD", 1, AddonState::Listed),
            ],
            ownership: Vec::new(),
        };
        assert!(book
            .collection_quote("com.example.app")
            .unwrap_err()
            .contains("overflow"));
        // Large N: hand-built book past the recorded cap
        // (quote/lines/summary do not validate), 20,000
        // addons and ownership rows.
        let book = AddonsBook {
            addons: (0..20_000)
                .map(|i| {
                    addon(
                        &format!("addon{i:05}"),
                        if i % 2 == 0 { "USD" } else { "EUR" },
                        100,
                        AddonState::Listed,
                    )
                })
                .collect(),
            ownership: (0..20_000)
                .map(|i| Ownership {
                    addon_id: format!("ADDON{i:05}"),
                    state: if i % 2 == 0 {
                        OwnershipState::Owned
                    } else {
                        OwnershipState::Wishlist
                    },
                })
                .collect(),
        };
        assert_eq!(
            book.summary(),
            "addons: 20000 recorded (20000 listed), 10000 owned, 10000 wishlist"
        );
        let quote = book.collection_quote("com.example.app").unwrap().join("\n");
        // Odd (EUR) addons are the missing half.
        assert!(
            quote.contains("Total to complete: EUR 10000.00 for 10000 addon(s)"),
            "{quote}"
        );
        assert!(!quote.contains("Total to complete: USD"), "{quote}");
        assert_eq!(book.lines(20_000).len(), 20_002);
    }

    #[test]
    fn encode_decode_corrupt_and_persistence_0600() {
        let book = AddonsBook::demo();
        assert_eq!(AddonsBook::decode(&book.encode()).unwrap(), book);
        assert!(AddonsBook::decode("nope\n").is_err());
        assert!(AddonsBook::decode(&format!("{}junk\n", book.encode())).is_err());
        let dir = std::env::temp_dir().join(format!("crabby-store-addons-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(load_addons(&dir).unwrap(), None);
        save_addons(&dir, &book).unwrap();
        assert_eq!(load_addons(&dir).unwrap(), Some(book.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(addons_path(&dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = dir.join("elsewhere.txt");
            fs::write(&target, book.encode()).unwrap();
            fs::remove_file(addons_path(&dir)).unwrap();
            std::os::unix::fs::symlink(&target, addons_path(&dir)).unwrap();
            assert!(load_addons(&dir).is_err());
            assert!(save_addons(&dir, &book).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        // One byte over the loader bound: refused by name
        // before any header/record scanning, however the
        // payload is framed.
        let over = "x".repeat(MAX_ADDONS_BYTES + 1);
        assert_eq!(
            AddonsBook::decode(&over).unwrap_err(),
            "addons file is too large"
        );
        // Exactly at the bound is not a size refusal (it
        // still fails as malformed content).
        let at = "x".repeat(MAX_ADDONS_BYTES);
        assert_ne!(
            AddonsBook::decode(&at).unwrap_err(),
            "addons file is too large"
        );
    }
    #[test]
    fn chief1441_decode_ownership_over_bound_refuses() {
        // More ownership records than the bound refuse
        // during decode with validate()'s message, instead
        // of building the whole list first.
        let mut text = String::from("crabby-store-addons v1\n");
        for i in 0..=MAX_ADDONS {
            text.push_str(&format!("ownership: addon-{i}|owned\n"));
        }
        assert_eq!(
            AddonsBook::decode(&text).unwrap_err(),
            "addons book over bound; refusing"
        );
    }
}
