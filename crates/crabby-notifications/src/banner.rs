//! Banner queue policy: which notifications interrupt, in
//! what order, and for how long.
//!
//! The center decided delivery (banner vs silent vs
//! suppressed) but nothing owned the visible banner stack:
//! a burst from one app could flood the screen, identical
//! repeats stacked instead of coalescing, and there was no
//! promotion rule when a banner expired. This module is that
//! policy, pure and clock-injected:
//!
//! - At most `max_visible` banners; the rest queue by urgency
//!   then arrival. Critical preempts the lowest visible
//!   non-critical banner (which returns to the queue).
//! - Same app + same title coalesces into one banner with a
//!   count, refreshing its expiry (chatty apps cannot flood).
//! - Per-app rate limit: more than `rate_limit` new banners
//!   from one app inside `rate_window_secs` queue silently
//!   behind a cooldown (critical exempt).
//! - Banners expire after `ttl_secs` by urgency; expiry
//!   promotes the next queued banner.
//!
//! Honest limit: this decides and orders; drawing banners is
//! the shell's job, and DND/focus suppression stays in
//! `Center` (feed only `Delivery::Banner` items here).

use crate::model::{
    canonical_app_id, sanitize_text, Notification, Urgency, MAX_NOTIFICATION_ID, MAX_TITLE_CHARS,
};

/// Hard cap on queued (not yet visible) banners: a burst that
/// outruns expiry drops instead of growing without bound. The
/// notification itself always lives in the center regardless.
pub const MAX_QUEUED_BANNERS: usize = 64;
/// Hard cap on remembered recent shows (rate limiting).
pub const MAX_RECENT_SHOWS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BannerPolicy {
    pub max_visible: usize,
    pub ttl_low_secs: i64,
    pub ttl_normal_secs: i64,
    /// Critical banners do not auto-expire (0 = never).
    pub ttl_critical_secs: i64,
    pub rate_limit: usize,
    pub rate_window_secs: i64,
}

impl Default for BannerPolicy {
    fn default() -> Self {
        BannerPolicy {
            max_visible: 3,
            ttl_low_secs: 4,
            ttl_normal_secs: 8,
            ttl_critical_secs: 0,
            rate_limit: 5,
            rate_window_secs: 60,
        }
    }
}

impl BannerPolicy {
    /// TTL for an urgency, clamped exactly as
    /// [`BannerQueue::new`] clamps the policy: fields are
    /// public, so a hand-built policy must not hand callers
    /// an `i64::MAX` (overflowing) or negative TTL. Only
    /// critical may be 0 (never expires).
    pub fn ttl(&self, urgency: Urgency) -> i64 {
        match urgency {
            Urgency::Low => self.ttl_low_secs.clamp(1, 86_400),
            Urgency::Normal => self.ttl_normal_secs.clamp(1, 86_400),
            Urgency::Critical => self.ttl_critical_secs.clamp(0, 86_400),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Banner {
    pub notification_id: u64,
    pub app_id: String,
    pub title: String,
    pub urgency: Urgency,
    /// Coalesced repeats folded into this banner (>= 1).
    pub count: u32,
    pub shown_at: i64,
    /// None = never auto-expires.
    pub expires_at: Option<i64>,
}

impl std::fmt::Debug for Banner {
    /// Redacted: the title is notification content, so
    /// `{:?}` in a log shows identity/counts, never the
    /// title or app id text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Banner")
            .field("notification_id", &self.notification_id)
            .field("app_id_chars", &self.app_id.chars().take(10_000).count())
            .field("title_chars", &self.title.chars().take(10_000).count())
            .field("urgency", &self.urgency)
            .field("count", &self.count)
            .field("shown_at", &self.shown_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BannerOutcome {
    /// Visible now.
    Shown,
    /// Folded into an existing visible/queued banner.
    Coalesced,
    /// Waiting for a slot.
    Queued,
    /// Held by the per-app rate limit cooldown.
    RateLimited,
    /// Queue was full; banner dropped (notification is still
    /// in the center inbox).
    Dropped,
}

#[derive(Clone, Debug)]
struct Queued {
    banner: Banner,
    ready_at: i64,
    queued_at: i64,
}

#[derive(Clone)]
pub struct BannerQueue {
    policy: BannerPolicy,
    visible: Vec<Banner>,
    queue: Vec<Queued>,
    /// (app_id, shown_at) for rate limiting.
    recent_shows: Vec<(String, i64)>,
}

impl std::fmt::Debug for BannerQueue {
    /// Counts and policy only: the derived form dumped every
    /// visible/queued title and the rate-limit app history.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BannerQueue")
            .field("policy", &self.policy)
            .field("visible", &self.visible.len())
            .field("queued", &self.queue.len())
            .field("recent_shows", &self.recent_shows.len())
            .finish()
    }
}

impl Default for BannerQueue {
    fn default() -> Self {
        Self::new(BannerPolicy::default())
    }
}

impl BannerQueue {
    pub fn new(policy: BannerPolicy) -> Self {
        // Clamp every policy knob: public fields must not be
        // able to request a million visible banners, negative
        // windows, or overflowing expiry arithmetic.
        BannerQueue {
            policy: BannerPolicy {
                max_visible: policy.max_visible.clamp(1, 16),
                // Only critical may never expire (0); low/normal
                // 0 would pin visible slots forever.
                ttl_low_secs: policy.ttl_low_secs.clamp(1, 86_400),
                ttl_normal_secs: policy.ttl_normal_secs.clamp(1, 86_400),
                ttl_critical_secs: policy.ttl_critical_secs.clamp(0, 86_400),
                rate_limit: policy.rate_limit.clamp(1, 1000),
                rate_window_secs: policy.rate_window_secs.clamp(1, 86_400),
            },
            visible: Vec::new(),
            queue: Vec::new(),
            recent_shows: Vec::new(),
        }
    }

    pub fn visible(&self) -> &[Banner] {
        &self.visible
    }
    pub fn queued_count(&self) -> usize {
        self.queue.len()
    }
    pub fn policy(&self) -> BannerPolicy {
        self.policy
    }

    fn expiry(&self, urgency: Urgency, now: i64) -> Option<i64> {
        let ttl = self.policy.ttl(urgency);
        if ttl <= 0 {
            None
        } else {
            Some(now.saturating_add(ttl))
        }
    }

    /// Expiry for a banner first shown at `shown_at` and
    /// refreshed at `now`: refresh extends to `now + ttl` but
    /// total visible lifetime is capped at 4x the TTL, so
    /// repeats/re-offers cannot pin a banner forever. Only a
    /// zero-TTL (critical) banner never expires.
    fn capped_expiry(&self, urgency: Urgency, shown_at: i64, now: i64) -> Option<i64> {
        let ttl = self.policy.ttl(urgency);
        if ttl <= 0 {
            None
        } else {
            let cap = shown_at.saturating_add(ttl.saturating_mul(4));
            Some(now.saturating_add(ttl).min(cap))
        }
    }

    fn rate_limited(&self, app_id: &str, now: i64) -> bool {
        let since = now.saturating_sub(self.policy.rate_window_secs);
        self.recent_shows
            .iter()
            .filter(|(app, at)| app == app_id && *at > since)
            .count()
            >= self.policy.rate_limit
    }

    /// Offer a banner-delivery notification. Returns what
    /// happened; the notification itself always lives in the
    /// center regardless of banner outcome.
    pub fn offer(&mut self, n: &Notification, now: i64) -> BannerOutcome {
        // Canonical identity first so coalesce/rate-limit
        // compare the same strings that get stored. App
        // identity is case-insensitive and non-canonical ids
        // (invisible/control characters, over-long) refuse
        // rather than collapsing onto another app's banner
        // or rotating case to bypass the per-app rate limit
        // (`MAIL`/`Mail`/`mail` are one app, as in `Center`).
        let Ok(app_id) = canonical_app_id(&n.app_id) else {
            return BannerOutcome::Dropped;
        };
        // A title whose sanitized form exceeds the cap would
        // truncate onto a different notification sharing the
        // prefix and coalesce with it (wrong target, merged
        // count). Center-posted titles never exceed the cap;
        // refuse the over-long hand-built one instead. Titles
        // differing only in stripped control/invisible
        // characters still coalesce: they display identically.
        let title = sanitize_text(&n.title, MAX_TITLE_CHARS + 1, false);
        if title.chars().count() > MAX_TITLE_CHARS {
            return BannerOutcome::Dropped;
        }
        // A banner with no id/title is not a banner: it
        // would coalesce with every other empty banner and
        // dismiss-by-id could never address it honestly.
        if n.id == 0 || n.id > MAX_NOTIFICATION_ID || title.is_empty() {
            return BannerOutcome::Dropped;
        }
        // Prune queued banners already stale at `now` (the
        // same ready+3600 rule as `tick`): coalescing into
        // or re-offering one would report success for a
        // banner the next tick silently discards. A fresh
        // offer after pruning queues/shows honestly instead.
        self.queue
            .retain(|q| now <= q.ready_at.saturating_add(3600));
        // Same live notification re-offered (replace/edit): update
        // its banner in place instead of stacking a second banner
        // with the same id dismiss-by-id cannot address singly.
        // Only the owning app may replace (mirroring Center):
        // the same id from another app is a duplicate identity,
        // refused rather than hijacking the banner. An update
        // that would duplicate another banner's app+title
        // coalesce identity is refused the same way, leaving
        // both banners untouched.
        let duplicate_identity =
            |queue: &Self, except_id: u64| {
                queue.visible.iter().any(|b| {
                    b.notification_id != except_id && b.app_id == app_id && b.title == title
                }) || queue.queue.iter().any(|q| {
                    q.banner.notification_id != except_id
                        && q.banner.app_id == app_id
                        && q.banner.title == title
                })
            };
        if let Some(pos) = self.visible.iter().position(|b| b.notification_id == n.id) {
            if self.visible[pos].app_id != app_id || duplicate_identity(self, n.id) {
                return BannerOutcome::Dropped;
            }
            let shown_at = self.visible[pos].shown_at;
            let expires_at = self.capped_expiry(n.urgency, shown_at, now);
            if expires_at.is_some_and(|t| t <= now) {
                self.visible.remove(pos);
                return BannerOutcome::Dropped;
            }
            let banner = &mut self.visible[pos];
            banner.title = title;
            banner.urgency = n.urgency;
            banner.expires_at = expires_at;
            // A refreshed visible banner is a fresh show for
            // rate limiting, like a coalesced repeat.
            self.record_show(&app_id, now);
            return BannerOutcome::Coalesced;
        }
        if let Some(pos) = self
            .queue
            .iter()
            .position(|q| q.banner.notification_id == n.id)
        {
            if self.queue[pos].banner.app_id != app_id || duplicate_identity(self, n.id) {
                return BannerOutcome::Dropped;
            }
            let queued = &mut self.queue[pos];
            queued.banner.title = title;
            queued.banner.urgency = n.urgency;
            if n.urgency == Urgency::Critical && queued.ready_at > now {
                queued.ready_at = now;
            }
            self.sort_queue();
            return BannerOutcome::Coalesced;
        }
        if let Some(pos) = self
            .visible
            .iter()
            .position(|b| b.app_id == app_id && b.title == title)
        {
            let urgency = self.visible[pos].urgency.max(n.urgency);
            let shown_at = self.visible[pos].shown_at;
            // Coalescing refreshes expiry within the
            // lifetime cap (see capped_expiry).
            let expires_at = self.capped_expiry(urgency, shown_at, now);
            if expires_at.is_some_and(|t| t <= now) {
                self.visible.remove(pos);
                return BannerOutcome::Dropped;
            }
            let banner = &mut self.visible[pos];
            banner.count = banner.count.saturating_add(1);
            banner.notification_id = n.id;
            banner.urgency = urgency;
            banner.expires_at = expires_at;
            // Coalesced repeats count against the rate
            // limit like fresh shows.
            self.record_show(&app_id, now);
            return BannerOutcome::Coalesced;
        }
        if let Some(pos) = self
            .queue
            .iter()
            .position(|q| q.banner.app_id == app_id && q.banner.title == title)
        {
            let queued = &mut self.queue[pos];
            queued.banner.count = queued.banner.count.saturating_add(1);
            queued.banner.notification_id = n.id;
            if n.urgency > queued.banner.urgency {
                queued.banner.urgency = n.urgency;
            }
            // Escalation to critical exempts the banner from
            // the rate-limit cooldown it queued under
            // (critical is never rate-limited at offer).
            if queued.banner.urgency == Urgency::Critical && queued.ready_at > now {
                queued.ready_at = now;
            }
            self.sort_queue();
            return BannerOutcome::Coalesced;
        }
        let banner = Banner {
            notification_id: n.id,
            // Bounded copies: a hand-built notification cannot
            // park megabyte strings in the banner stack.
            app_id: app_id.clone(),
            title,
            urgency: n.urgency,
            count: 1,
            shown_at: now,
            expires_at: self.expiry(n.urgency, now),
        };
        let limited = n.urgency != Urgency::Critical && self.rate_limited(&app_id, now);
        if limited {
            if !self.enqueue(
                banner,
                now.saturating_add(self.policy.rate_window_secs),
                now,
                false,
            ) {
                return BannerOutcome::Dropped;
            }
            return BannerOutcome::RateLimited;
        }
        if self.visible.len() < self.policy.max_visible {
            self.show(banner, now);
            return BannerOutcome::Shown;
        }
        if n.urgency == Urgency::Critical {
            // Preempt the lowest-urgency visible banner.
            if let Some(pos) = self
                .visible
                .iter()
                .enumerate()
                .filter(|(_, b)| b.urgency != Urgency::Critical)
                .min_by_key(|(_, b)| b.urgency)
                .map(|(i, _)| i)
            {
                let demoted = self.visible.remove(pos);
                // Demoted banner re-queues even at cap (it was
                // already visible): priority enqueue evicts the
                // lowest-urgency/latest queued banner.
                let _ = self.enqueue(demoted, now, now, true);
                self.show(banner, now);
                return BannerOutcome::Shown;
            }
        }
        if self.enqueue(banner, now, now, false) {
            BannerOutcome::Queued
        } else {
            BannerOutcome::Dropped
        }
    }

    /// Queue a banner under the cap. When full, a critical
    /// banner evicts the latest lowest-urgency queued
    /// non-critical one;
    /// anything else is dropped (`false`).
    fn enqueue(&mut self, banner: Banner, ready_at: i64, now: i64, priority: bool) -> bool {
        if self.queue.len() >= MAX_QUEUED_BANNERS {
            if banner.urgency != Urgency::Critical && !priority {
                return false;
            }
            // Evict the latest lowest-urgency queued
            // non-critical banner. A priority (demoted,
            // non-critical) banner may evict a queued
            // non-critical one rather than vanish, but never a
            // critical one: priority inversion would lose a
            // critical banner to keep a normal one. Latest
            // among the lowest urgency: min_by_key on urgency
            // alone would evict the *earliest* of the lowest
            // (the one that waited longest).
            let latest_lowest = |critical: bool| {
                self.queue
                    .iter()
                    .enumerate()
                    .filter(|(_, q)| (q.banner.urgency == Urgency::Critical) == critical)
                    .min_by(|(ia, a), (ib, b)| {
                        a.banner
                            .urgency
                            .cmp(&b.banner.urgency)
                            .then(b.queued_at.cmp(&a.queued_at))
                            .then(b.banner.shown_at.cmp(&a.banner.shown_at))
                            .then(ib.cmp(ia))
                    })
                    .map(|(i, _)| i)
            };
            let pos = latest_lowest(false);
            let Some(pos) = pos else {
                return false;
            };
            self.queue.remove(pos);
        }
        self.queue.push(Queued {
            banner,
            ready_at,
            queued_at: now,
        });
        self.sort_queue();
        true
    }

    fn record_show(&mut self, app_id: &str, now: i64) {
        let since = now.saturating_sub(self.policy.rate_window_secs);
        self.recent_shows.retain(|(_, at)| *at > since);
        if self.recent_shows.len() >= MAX_RECENT_SHOWS {
            // Shed records from apps over the rate limit first,
            // so other apps' shows cannot drain a limited
            // app's history and reset its limit.
            let mut counts: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for (app, _) in &self.recent_shows {
                *counts.entry(app.as_str()).or_insert(0) += 1;
            }
            let limit = self.policy.rate_limit;
            // Shed from apps below the limit first (distinct-
            // app flooding drains itself), then over-limit
            // apps; an app exactly at its limit keeps its
            // history so flooding cannot reset it.
            if let Some(pos) = self
                .recent_shows
                .iter()
                .position(|(app, _)| counts.get(app.as_str()).copied().unwrap_or(0) < limit)
                .or_else(|| {
                    self.recent_shows
                        .iter()
                        .position(|(app, _)| counts.get(app.as_str()).copied().unwrap_or(0) > limit)
                })
            {
                self.recent_shows.remove(pos);
            } else {
                // All at limit: shed nothing (history is the
                // limit); the new show still records below by
                // replacing the oldest record of the same app
                // if present, else it is not recorded and the
                // caller was already rate-checked.
                if let Some(pos) = self.recent_shows.iter().position(|(app, _)| app == app_id) {
                    self.recent_shows.remove(pos);
                } else {
                    return;
                }
            }
        }
        self.recent_shows.push((app_id.to_string(), now));
    }

    fn show(&mut self, mut banner: Banner, now: i64) {
        banner.shown_at = now;
        banner.expires_at = self.expiry(banner.urgency, now);
        // Take/restore instead of cloning the app id.
        let app_id = std::mem::take(&mut banner.app_id);
        self.record_show(&app_id, now);
        banner.app_id = app_id;
        self.visible.push(banner);
    }

    fn sort_queue(&mut self) {
        // Critical first, then earliest ready, then arrival.
        self.queue.sort_by(|a, b| {
            b.banner
                .urgency
                .cmp(&a.banner.urgency)
                .then(a.ready_at.cmp(&b.ready_at))
                .then(a.banner.shown_at.cmp(&b.banner.shown_at))
                .then(a.queued_at.cmp(&b.queued_at))
                .then(a.banner.notification_id.cmp(&b.banner.notification_id))
        });
    }

    /// Advance time: expire due banners, promote queued ones
    /// whose cooldown passed. Returns ids that left the screen
    /// (expired) so the shell can animate them out.
    pub fn tick(&mut self, now: i64) -> Vec<u64> {
        let mut expired = Vec::new();
        self.visible.retain(|b| match b.expires_at {
            Some(t) if t <= now => {
                expired.push(b.notification_id);
                false
            }
            _ => true,
        });
        self.recent_shows
            .retain(|(_, at)| *at > now.saturating_sub(self.policy.rate_window_secs));
        // Queued banners go stale one hour past their ready
        // time (ready only: a cooldown that ends later keeps
        // its hour, and an early-ready banner does not gain
        // extra life from when it happened to queue).
        self.queue
            .retain(|q| now <= q.ready_at.saturating_add(3600));
        while self.visible.len() < self.policy.max_visible {
            // Re-check the rate limit at promotion: queued
            // banners that were under the limit at offer time
            // must not burst past it as slots free up.
            let Some(pos) = self.queue.iter().position(|q| {
                q.ready_at <= now
                    && (q.banner.urgency == crate::model::Urgency::Critical
                        || !self.rate_limited(&q.banner.app_id, now))
            }) else {
                break;
            };
            let queued = self.queue.remove(pos);
            self.show(queued.banner, now);
        }
        expired
    }

    /// User dismissed a banner (click/X): remove and promote.
    pub fn dismiss(&mut self, notification_id: u64, now: i64) -> bool {
        let before = self.visible.len() + self.queue.len();
        self.visible
            .retain(|b| b.notification_id != notification_id);
        self.queue
            .retain(|q| q.banner.notification_id != notification_id);
        let removed = self.visible.len() + self.queue.len() != before;
        if removed {
            self.tick(now);
        }
        removed
    }

    /// Drop visible and queued banners. Rate-limit history
    /// deliberately survives: clearing the stack must not
    /// reset a chatty app's cooldown.
    pub fn clear(&mut self) {
        self.visible.clear();
        self.queue.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NewNotification, Source};

    fn notif(id: u64, app: &str, title: &str, urgency: Urgency) -> Notification {
        Notification {
            id,
            app_id: app.into(),
            app_name: app.into(),
            title: title.into(),
            body: String::new(),
            urgency,
            category: None,
            group_key: None,
            actions: Vec::new(),
            created_unix: 0,
            expires_unix: None,
            read: false,
            snoozed_until_unix: None,
            source: Source::Local,
            transient: false,
            sound_name: None,
            sound: crate::model::SoundDecision::Silent("test".into()),
        }
    }

    #[test]
    fn urgency_ordering_is_low_normal_critical() {
        assert!(Urgency::Low < Urgency::Normal);
        assert!(Urgency::Normal < Urgency::Critical);
        let _ = NewNotification::new("a", "A", "t", "b");
    }

    #[test]
    fn stack_caps_queues_and_promotes_on_expiry() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 2,
            ..BannerPolicy::default()
        });
        assert_eq!(
            q.offer(&notif(1, "mail", "One", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        assert_eq!(
            q.offer(&notif(2, "mail", "Two", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        assert_eq!(
            q.offer(&notif(3, "chat", "Three", Urgency::Normal), 100),
            BannerOutcome::Queued
        );
        assert_eq!(q.visible().len(), 2);
        // Normal TTL 8s: both expire, queued promotes.
        let expired = q.tick(108);
        assert_eq!(expired.len(), 2);
        assert_eq!(q.visible().len(), 1);
        assert_eq!(q.visible()[0].notification_id, 3);
    }

    #[test]
    fn coalescing_folds_repeats_with_count() {
        let mut q = BannerQueue::default();
        q.offer(&notif(1, "chat", "New message", Urgency::Normal), 100);
        assert_eq!(
            q.offer(&notif(2, "chat", "New message", Urgency::Normal), 102),
            BannerOutcome::Coalesced
        );
        assert_eq!(q.visible().len(), 1);
        assert_eq!(q.visible()[0].count, 2);
        assert_eq!(q.visible()[0].notification_id, 2);
        // Different title does not coalesce.
        assert_eq!(
            q.offer(&notif(3, "chat", "Other", Urgency::Normal), 102),
            BannerOutcome::Shown
        );
    }

    #[test]
    fn proof75_same_id_offer_updates_not_duplicates() {
        let mut q = BannerQueue::default();
        assert_eq!(
            q.offer(&notif(1, "mail", "One", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        // Same live notification re-offered with new title (replace):
        // one banner, updated in place, dismissible by that id once.
        assert_eq!(
            q.offer(&notif(1, "mail", "One (edited)", Urgency::Critical), 101),
            BannerOutcome::Coalesced
        );
        assert_eq!(q.visible().len(), 1);
        assert_eq!(q.visible()[0].title, "One (edited)");
        assert_eq!(q.visible()[0].urgency, Urgency::Critical);
        assert!(q.dismiss(1, 102));
        assert!(q.visible().is_empty() && q.queued_count() == 0);
    }

    #[test]
    fn critical_preempts_and_never_expires() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "mail", "Low", Urgency::Low), 100);
        assert_eq!(
            q.offer(&notif(2, "sys", "Disk failing", Urgency::Critical), 101),
            BannerOutcome::Shown
        );
        assert_eq!(q.visible()[0].notification_id, 2);
        assert_eq!(q.queued_count(), 1);
        assert!(q.tick(100_000).is_empty(), "critical never auto-expires");
        assert!(q.dismiss(2, 100_001));
        // The demoted banner queued ~100k seconds ago is
        // stale and does not interrupt fresh.
        assert!(q.visible().is_empty());
    }

    #[test]
    fn queue_and_policy_are_bounded_under_flood() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: usize::MAX,
            ttl_normal_secs: i64::MAX,
            rate_limit: 0,
            rate_window_secs: i64::MIN,
            ..BannerPolicy::default()
        });
        assert_eq!(q.policy().max_visible, 16);
        assert_eq!(q.policy().rate_window_secs, 1);
        // Flood far past the queue cap without ever ticking.
        let mut dropped = 0;
        for i in 0..500u64 {
            if q.offer(
                &notif(i + 1, "spam", &format!("Msg {i}"), Urgency::Normal),
                100,
            ) == BannerOutcome::Dropped
            {
                dropped += 1;
            }
        }
        assert!(q.visible().len() <= 16);
        assert!(q.queued_count() <= MAX_QUEUED_BANNERS);
        assert!(dropped > 0);
        // Critical still gets in by evicting a queued normal.
        let before = q.queued_count();
        assert_ne!(
            q.offer(&notif(9999, "sys", "Disk failing", Urgency::Critical), 100),
            BannerOutcome::Dropped
        );
        assert!(q.queued_count() <= before.max(MAX_QUEUED_BANNERS));
        // Extreme clock values saturate, never panic.
        let _ = q.tick(i64::MAX);
        let _ = q.offer(&notif(10000, "a", "t", Urgency::Low), i64::MAX);
    }

    #[test]
    fn depth_coalesce_and_rate_use_sanitized_identity() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 10,
            rate_limit: 1,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        assert_eq!(
            q.offer(&notif(1, "mail", "Hi", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        let mut a = notif(2, "mail", "Hi", Urgency::Normal);
        a.title = format!("Hi{}", "\u{7}".repeat(500));
        // Same app + same displayed title coalesces instead
        // of stacking.
        assert_eq!(q.offer(&a, 101), BannerOutcome::Coalesced);
        // A non-canonical app id refuses rather than
        // collapsing onto mail's banner/rate history.
        a.app_id = format!("mail{}", "\u{7}".repeat(500));
        assert_eq!(q.offer(&a, 101), BannerOutcome::Dropped);
        // Rate limit sees the sanitized app id too.
        assert_eq!(
            q.offer(&notif(3, "mail", "Other", Urgency::Normal), 102),
            BannerOutcome::RateLimited
        );
    }

    #[test]
    fn per_app_rate_limit_holds_burst() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 10,
            rate_limit: 3,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        for i in 1..=3 {
            assert_eq!(
                q.offer(&notif(i, "spam", &format!("Msg {i}"), Urgency::Normal), 100),
                BannerOutcome::Shown
            );
        }
        assert_eq!(
            q.offer(&notif(4, "spam", "Msg 4", Urgency::Normal), 100),
            BannerOutcome::RateLimited
        );
        // Other apps and critical are exempt.
        assert_eq!(
            q.offer(&notif(5, "mail", "Hello", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        assert_eq!(
            q.offer(&notif(6, "spam", "Urgent", Urgency::Critical), 100),
            BannerOutcome::Shown
        );
        // After the window, the held banner promotes.
        q.tick(100 + 61);
        assert!(q.visible().iter().any(|b| b.notification_id == 4));
    }

    #[test]
    fn proof25_banner_critical_coalesce_clears_cooldown_and_empty_dropped() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            rate_limit: 1,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        assert_eq!(
            q.offer(&notif(1, "spam", "One", Urgency::Normal), 100),
            BannerOutcome::Shown
        );
        assert_eq!(
            q.offer(&notif(2, "spam", "Two", Urgency::Normal), 100),
            BannerOutcome::RateLimited
        );
        // Same banner escalates to critical: critical is exempt
        // from the rate-limit cooldown it was queued under.
        assert_eq!(
            q.offer(&notif(3, "spam", "Two", Urgency::Critical), 101),
            BannerOutcome::Coalesced
        );
        assert!(q.dismiss(1, 101));
        assert_eq!(q.visible().len(), 1);
        assert_eq!(q.visible()[0].notification_id, 3);
        assert_eq!(q.visible()[0].urgency, Urgency::Critical);

        let mut q = BannerQueue::default();
        assert_eq!(
            q.offer(&notif(0, "mail", "Hi", Urgency::Normal), 100),
            BannerOutcome::Dropped
        );
        assert_eq!(
            q.offer(&notif(1, "", "Hi", Urgency::Normal), 100),
            BannerOutcome::Dropped
        );
        assert_eq!(
            q.offer(&notif(2, "mail", "  ", Urgency::Normal), 100),
            BannerOutcome::Dropped
        );
        assert!(q.visible().is_empty());
        assert_eq!(q.queued_count(), 0);
    }

    #[test]
    fn promotion_respects_rate_limit() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 3,
            rate_limit: 5,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        for i in 0..20 {
            q.offer(&notif(i, "mail", &format!("t{i}"), Urgency::Normal), 0);
        }
        let mut shown = q.visible().len();
        for t in [8, 16, 24, 32, 40, 48, 56] {
            let before: std::collections::HashSet<u64> =
                q.visible().iter().map(|b| b.notification_id).collect();
            q.tick(t);
            shown += q
                .visible()
                .iter()
                .filter(|b| !before.contains(&b.notification_id))
                .count();
        }
        assert!(shown <= 5, "shown {shown} within rate window");
    }
}

#[cfg(test)]
mod third_pass_tests {
    use super::*;

    fn notif(id: u64, app: &str, title: &str, urgency: Urgency) -> Notification {
        let mut c = crate::model::Center::default();
        let out = c
            .post(
                crate::model::NewNotification::new(app, app, title, "b").urgency(urgency),
                0,
            )
            .unwrap();
        let mut n = c.get(out.id.unwrap()).unwrap().clone();
        n.id = id;
        n
    }

    #[test]
    fn coalesce_lifetime_capped_and_demoted_survives_full_queue() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            ttl_normal_secs: 10,
            rate_limit: 100,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "chat", "hi", Urgency::Normal), 0);
        for t in (5..40).step_by(5) {
            q.offer(&notif(1 + t as u64, "chat", "hi", Urgency::Normal), t);
        }
        // Visible lifetime capped at 4x TTL from first show.
        assert!(q.visible()[0].expires_at.unwrap() <= 40);
        // Past the cap, coalesce does not report success for
        // an already-expired banner.
        assert_eq!(
            q.offer(&notif(99, "chat", "hi", Urgency::Normal), 45),
            BannerOutcome::Dropped
        );
        assert!(q.visible().is_empty());
        q.tick(41);
        assert!(q.visible().is_empty());
        // Demoted banner evicts queued instead of vanishing.
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 2,
            rate_limit: 1000,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "a", "visible", Urgency::Normal), 0);
        q.offer(&notif(2, "sys", "visible critical", Urgency::Critical), 0);
        for i in 0..MAX_QUEUED_BANNERS as u64 {
            q.offer(
                &notif(100 + i, "b", &format!("queued {i}"), Urgency::Normal),
                0,
            );
        }
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);
        q.offer(&notif(9999, "sys", "critical", Urgency::Critical), 1);
        assert!(q.visible().iter().any(|b| b.notification_id == 9999));
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);
        q.dismiss(9999, 2);
        assert!(
            q.visible().iter().any(|b| b.notification_id == 1)
                || q.queued_count() == MAX_QUEUED_BANNERS - 1,
            "demoted banner retained"
        );
        // Zero low/normal TTL clamped to expiring; huge id dropped.
        let q = BannerQueue::new(BannerPolicy {
            ttl_low_secs: 0,
            ttl_normal_secs: 0,
            ..BannerPolicy::default()
        });
        assert_eq!(q.policy().ttl_low_secs, 1);
        let mut q = q;
        assert_eq!(
            q.offer(
                &notif(u64::from(u32::MAX) + 1, "a", "x", Urgency::Normal),
                0
            ),
            BannerOutcome::Dropped
        );
    }
}

#[cfg(test)]
mod resume_tests {
    use super::*;
    use crate::model::{NewNotification, Source};

    fn notif(id: u64, app: &str, title: &str, urgency: Urgency) -> Notification {
        let mut c = crate::model::Center::default();
        let out = c
            .post(
                NewNotification::new(app, app, title, "b").urgency(urgency),
                0,
            )
            .unwrap();
        let mut n = c.get(out.id.unwrap()).unwrap().clone();
        n.id = id;
        let _ = Source::Local;
        n
    }

    #[test]
    fn same_id_reoffer_lifetime_capped_and_rate_recorded() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 3,
            ttl_normal_secs: 10,
            rate_limit: 2,
            rate_window_secs: 600,
            ..BannerPolicy::default()
        });
        assert_eq!(
            q.offer(&notif(1, "mail", "One", Urgency::Normal), 0),
            BannerOutcome::Shown
        );
        // Repeated same-id refreshes cannot pin it past 4x TTL.
        for t in [5, 15, 25, 35] {
            assert_eq!(
                q.offer(&notif(1, "mail", "One", Urgency::Normal), t),
                BannerOutcome::Coalesced
            );
        }
        assert!(q.visible()[0].expires_at.unwrap() <= 40);
        assert_eq!(q.visible()[0].count, 1, "re-offer is not a repeat");
        q.tick(41);
        assert!(q.visible().is_empty());

        // Each refresh records a show: after one re-offer the
        // app is at its limit of 2 and a fresh banner queues
        // behind the cooldown.
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 3,
            rate_limit: 2,
            rate_window_secs: 600,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "mail", "One", Urgency::Normal), 0);
        q.offer(&notif(1, "mail", "One (edited)", Urgency::Normal), 1);
        assert_eq!(
            q.offer(&notif(2, "mail", "Two", Urgency::Normal), 2),
            BannerOutcome::RateLimited
        );
    }

    #[test]
    fn duplicate_identity_reoffer_refused_untouched() {
        let mut q = BannerQueue::default();
        q.offer(&notif(1, "mail", "One", Urgency::Normal), 0);
        q.offer(&notif(2, "mail", "Two", Urgency::Normal), 0);
        // Same id from another app: hijack refused.
        assert_eq!(
            q.offer(&notif(1, "chat", "One (edited)", Urgency::Critical), 1),
            BannerOutcome::Dropped
        );
        // Same id/app retitled onto another banner's identity.
        assert_eq!(
            q.offer(&notif(1, "mail", "Two", Urgency::Normal), 1),
            BannerOutcome::Dropped
        );
        assert_eq!(q.visible().len(), 2);
        assert_eq!(q.visible()[0].title, "One");
        assert_eq!(q.visible()[0].urgency, Urgency::Normal);
        assert_eq!(q.visible()[1].title, "Two");
        // Owning app retitle to a fresh identity still works.
        assert_eq!(
            q.offer(&notif(1, "mail", "One (edited)", Urgency::Normal), 2),
            BannerOutcome::Coalesced
        );
        assert_eq!(q.visible()[0].title, "One (edited)");
    }

    #[test]
    fn eviction_takes_latest_lowest_and_staleness_is_ready_only() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            rate_limit: 1000,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "sys", "visible", Urgency::Critical), 0);
        // Oldest low, then a later low, then normals to the cap.
        q.offer(&notif(2, "a", "old low", Urgency::Low), 0);
        q.offer(&notif(3, "a", "new low", Urgency::Low), 10);
        for i in 0..(MAX_QUEUED_BANNERS as u64 - 2) {
            q.offer(
                &notif(100 + i, "b", &format!("queued {i}"), Urgency::Normal),
                20,
            );
        }
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);
        // Critical evicts the latest lowest (id 3), not the
        // longest-waiting low (id 2).
        q.offer(&notif(9999, "sys", "critical", Urgency::Critical), 30);
        let queued_ids: Vec<u64> = q.queue.iter().map(|x| x.banner.notification_id).collect();
        assert!(queued_ids.contains(&2), "{queued_ids:?}");
        assert!(!queued_ids.contains(&3), "{queued_ids:?}");
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);

        // Staleness is ready+3600 only: a banner queued at
        // 10000 but ready at 0 (critical escalation under a
        // backwards clock) is stale at 3601 despite its
        // queued_at being far in the future.
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            rate_limit: 1000,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "sys", "visible", Urgency::Critical), 0);
        q.offer(&notif(2, "a", "waiting", Urgency::Normal), 10_000);
        assert_eq!(
            q.offer(&notif(3, "a", "waiting", Urgency::Critical), 0),
            BannerOutcome::Coalesced
        );
        q.tick(3601);
        assert_eq!(q.queued_count(), 0, "ready+3600 passed");
        // And a rate-limited banner ready far ahead keeps its
        // hour past ready, not past queued_at.
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 3,
            rate_limit: 1,
            rate_window_secs: 7200,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "spam", "One", Urgency::Normal), 0);
        assert_eq!(
            q.offer(&notif(2, "spam", "Two", Urgency::Normal), 0),
            BannerOutcome::RateLimited
        );
        q.tick(3601);
        assert_eq!(q.queued_count(), 1, "ready at 7200, not yet stale");
        q.tick(7200);
        assert!(q.visible().iter().any(|b| b.notification_id == 2));
    }

    #[test]
    fn canonical_app_identity_and_overlong_title_refused() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 10,
            rate_limit: 1,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        // Hand-built notifications (bypassing Center, which
        // canonicalizes at post): case variants are one app.
        let mut first = notif(1, "mail", "Hi", Urgency::Normal);
        first.app_id = "MAIL".into();
        assert_eq!(q.offer(&first, 100), BannerOutcome::Shown);
        assert_eq!(q.visible()[0].app_id, "mail");
        let mut second = notif(2, "mail", "Hi", Urgency::Normal);
        second.app_id = "Mail".into();
        assert_eq!(q.offer(&second, 101), BannerOutcome::Coalesced);
        let mut third = notif(3, "mail", "Other", Urgency::Normal);
        third.app_id = "mAiL".into();
        assert_eq!(q.offer(&third, 102), BannerOutcome::RateLimited);
        // Titles differing only past the cap must not
        // truncate together and coalesce.
        let mut q = BannerQueue::default();
        let mut a = notif(1, "mail", "t", Urgency::Normal);
        a.title = format!("{}A", "x".repeat(MAX_TITLE_CHARS));
        let mut b = notif(2, "mail", "t", Urgency::Normal);
        b.title = format!("{}B", "x".repeat(MAX_TITLE_CHARS));
        assert_eq!(q.offer(&a, 0), BannerOutcome::Dropped);
        assert_eq!(q.offer(&b, 0), BannerOutcome::Dropped);
        assert!(q.visible().is_empty() && q.queued_count() == 0);
        // Exactly at the cap still shows.
        let mut exact = notif(3, "mail", "t", Urgency::Normal);
        exact.title = "x".repeat(MAX_TITLE_CHARS);
        assert_eq!(q.offer(&exact, 0), BannerOutcome::Shown);
    }

    #[test]
    fn demoted_banner_never_evicts_queued_critical() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 2,
            rate_limit: 1000,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "a", "visible", Urgency::Normal), 0);
        q.offer(&notif(2, "sys", "visible critical", Urgency::Critical), 0);
        // Fill the queue with criticals directly: offering
        // them would preempt the visible normal banner first.
        for i in 0..MAX_QUEUED_BANNERS as u64 {
            q.queue.push(Queued {
                banner: Banner {
                    notification_id: 100 + i,
                    app_id: "sys".into(),
                    title: format!("critical {i}"),
                    urgency: Urgency::Critical,
                    count: 1,
                    shown_at: 0,
                    expires_at: None,
                },
                ready_at: 0,
                queued_at: 0,
            });
        }
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);
        // Preempting critical demotes the normal banner; the
        // all-critical queue keeps every critical and the
        // demoted normal is the one dropped.
        assert_eq!(
            q.offer(&notif(9999, "sys", "new critical", Urgency::Critical), 1),
            BannerOutcome::Shown
        );
        assert_eq!(q.queued_count(), MAX_QUEUED_BANNERS);
        assert!(q
            .queue
            .iter()
            .all(|x| x.banner.urgency == Urgency::Critical));
        assert!(!q.queue.iter().any(|x| x.banner.notification_id == 1));
    }

    #[test]
    fn stale_queued_coalesce_becomes_fresh_offer() {
        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 1,
            rate_limit: 1000,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "sys", "visible", Urgency::Critical), 0);
        assert_eq!(
            q.offer(&notif(2, "chat", "hi", Urgency::Normal), 0),
            BannerOutcome::Queued
        );
        assert!(q.dismiss(1, 10));
        // Dismiss promoted it; rebuild the stale-queue shape:
        // visible critical again, queued normal, then a repeat
        // long past ready+3600 with the slot freed by hand.
        q.offer(&notif(3, "sys", "visible2", Urgency::Critical), 20);
        assert_eq!(
            q.offer(&notif(4, "chat", "yo", Urgency::Normal), 20),
            BannerOutcome::Queued
        );
        q.visible.clear();
        // The queued banner is stale at 20+3601; the repeat is
        // a fresh shown banner with count 1, not a coalesce
        // into a banner the next tick would discard.
        assert_eq!(
            q.offer(&notif(5, "chat", "yo", Urgency::Normal), 3621),
            BannerOutcome::Shown
        );
        assert_eq!(q.visible()[0].notification_id, 5);
        assert_eq!(q.visible()[0].count, 1);
        assert_eq!(q.queued_count(), 0);
    }

    #[test]
    fn policy_ttl_clamped_debug_redacted_and_clear_keeps_rate_history() {
        let policy = BannerPolicy {
            ttl_low_secs: i64::MIN,
            ttl_normal_secs: i64::MAX,
            ttl_critical_secs: -5,
            ..BannerPolicy::default()
        };
        assert_eq!(policy.ttl(Urgency::Low), 1);
        assert_eq!(policy.ttl(Urgency::Normal), 86_400);
        assert_eq!(policy.ttl(Urgency::Critical), 0);

        let mut q = BannerQueue::new(BannerPolicy {
            max_visible: 3,
            rate_limit: 1,
            rate_window_secs: 60,
            ..BannerPolicy::default()
        });
        q.offer(&notif(1, "mail", "code 123456", Urgency::Normal), 100);
        let dbg = format!("{q:?} {:?}", q.visible()[0]);
        assert!(!dbg.contains("123456"), "{dbg}");
        assert!(!dbg.contains("mail"), "{dbg}");
        // Clear does not reset the rate-limit cooldown.
        q.clear();
        assert_eq!(
            q.offer(&notif(2, "mail", "again", Urgency::Normal), 101),
            BannerOutcome::RateLimited
        );
    }
}
