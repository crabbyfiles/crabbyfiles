//! Form autofill, deliberately narrow and honest.
//!
//! What is real: classification of form fields from their
//! `autocomplete` token, `type`, name/id and label; a local,
//! non-sensitive profile (name, email, phone, postal address);
//! and a fill *plan* that says, per field, exactly what would be
//! filled or why it would not.
//!
//! What is deliberately NOT here: passwords, one-time codes and
//! payment cards are never stored and never filled by this
//! module — there is no credential vault in Crabby Browser yet,
//! and pretending otherwise would be a security claim we cannot
//! back. Fills are also refused on plaintext `http://` origins
//! (loopback excepted, for local development) and wherever a
//! field says `autocomplete="off"`. Nothing leaves the device:
//! there is no sync and no telemetry.

/// The kind of data a form field asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    GivenName,
    FamilyName,
    FullName,
    Email,
    Phone,
    StreetAddress,
    City,
    Region,
    PostalCode,
    Country,
    Username,
    /// Sensitive: classified so it can be refused, never filled.
    Password,
    /// Sensitive: classified so it can be refused, never filled.
    OneTimeCode,
    /// Sensitive: classified so it can be refused, never filled.
    CardNumber,
    CardExpiry,
    CardCsc,
    Unknown,
}

impl FieldKind {
    pub fn label(self) -> &'static str {
        match self {
            FieldKind::GivenName => "First name",
            FieldKind::FamilyName => "Last name",
            FieldKind::FullName => "Full name",
            FieldKind::Email => "Email",
            FieldKind::Phone => "Phone",
            FieldKind::StreetAddress => "Street address",
            FieldKind::City => "City",
            FieldKind::Region => "State / region",
            FieldKind::PostalCode => "Postal code",
            FieldKind::Country => "Country",
            FieldKind::Username => "Username",
            FieldKind::Password => "Password",
            FieldKind::OneTimeCode => "One-time code",
            FieldKind::CardNumber => "Card number",
            FieldKind::CardExpiry => "Card expiry",
            FieldKind::CardCsc => "Card security code",
            FieldKind::Unknown => "Unrecognized field",
        }
    }

    /// Sensitive kinds are never stored or filled (no vault yet).
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            FieldKind::Password
                | FieldKind::OneTimeCode
                | FieldKind::CardNumber
                | FieldKind::CardExpiry
                | FieldKind::CardCsc
        )
    }
}

/// One form field as the page describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FieldInfo {
    pub name: String,
    pub id: String,
    pub input_type: String,
    pub autocomplete: String,
    pub label: String,
    pub hidden: bool,
}

impl FieldInfo {
    pub fn new(name: &str, input_type: &str) -> Self {
        Self {
            name: name.to_string(),
            input_type: input_type.to_string(),
            ..Default::default()
        }
    }
    pub fn with_autocomplete(mut self, token: &str) -> Self {
        self.autocomplete = token.to_string();
        self
    }
    pub fn with_label(mut self, label: &str) -> Self {
        self.label = label.to_string();
        self
    }
}

/// Classify a field. The `autocomplete` token wins when present
/// (it is the page stating intent); otherwise type, then
/// name/id/label heuristics. Password-typed fields are always
/// [`FieldKind::Password`], whatever the page claims.
pub fn classify(field: &FieldInfo) -> FieldKind {
    let ty = field.input_type.trim();
    if ty.eq_ignore_ascii_case("password") {
        return FieldKind::Password;
    }
    // autocomplete may carry section/shipping prefixes; the last
    // token is the field token (WHATWG autofill grammar).
    if let Some(token) = field.autocomplete.split_whitespace().last() {
        let is = |words: &[&str]| words.iter().any(|w| token.eq_ignore_ascii_case(w));
        let kind = if is(&["given-name"]) {
            Some(FieldKind::GivenName)
        } else if is(&["family-name"]) {
            Some(FieldKind::FamilyName)
        } else if is(&["name"]) {
            Some(FieldKind::FullName)
        } else if is(&["email"]) {
            Some(FieldKind::Email)
        } else if is(&["tel", "tel-national", "tel-country-code"]) {
            Some(FieldKind::Phone)
        } else if is(&["street-address", "address-line1", "address-line2"]) {
            Some(FieldKind::StreetAddress)
        } else if is(&["address-level2"]) {
            Some(FieldKind::City)
        } else if is(&["address-level1"]) {
            Some(FieldKind::Region)
        } else if is(&["postal-code"]) {
            Some(FieldKind::PostalCode)
        } else if is(&["country", "country-name"]) {
            Some(FieldKind::Country)
        } else if is(&["username"]) {
            Some(FieldKind::Username)
        } else if is(&["current-password", "new-password"]) {
            Some(FieldKind::Password)
        } else if is(&["one-time-code"]) {
            Some(FieldKind::OneTimeCode)
        } else if is(&["cc-number"]) {
            Some(FieldKind::CardNumber)
        } else if is(&["cc-exp", "cc-exp-month", "cc-exp-year"]) {
            Some(FieldKind::CardExpiry)
        } else if is(&["cc-csc"]) {
            Some(FieldKind::CardCsc)
        } else {
            None
        };
        if let Some(k) = kind {
            return k;
        }
    }
    if ty.eq_ignore_ascii_case("email") {
        return FieldKind::Email;
    }
    if ty.eq_ignore_ascii_case("tel") {
        return FieldKind::Phone;
    }
    // One allocation: fold ASCII case and `-`/`_` separators
    // while building, instead of format + lowercase + replace.
    let mut hay = String::with_capacity(field.name.len() + field.id.len() + field.label.len() + 2);
    for (i, part) in [&field.name, &field.id, &field.label]
        .into_iter()
        .enumerate()
    {
        if i > 0 {
            hay.push(' ');
        }
        hay.extend(part.chars().map(|c| match c {
            '-' | '_' => ' ',
            c => c.to_ascii_lowercase(),
        }));
    }
    let has = |words: &[&str]| words.iter().any(|w| hay.contains(w));
    // Sensitive first: a misread here must fail closed.
    if has(&["password", "passwd", "passcode"]) {
        FieldKind::Password
    } else if has(&["one time", "otp", "verification code", "2fa", "totp"]) {
        FieldKind::OneTimeCode
    } else if has(&["card number", "cc number", "credit card", "debit card"]) {
        FieldKind::CardNumber
    } else if has(&["cvv", "cvc", "security code"]) {
        FieldKind::CardCsc
    } else if has(&["expiry", "expiration", "exp date"]) {
        FieldKind::CardExpiry
    } else if has(&["first name", "given name", "firstname", "fname"]) {
        FieldKind::GivenName
    } else if has(&["last name", "family name", "lastname", "surname", "lname"]) {
        FieldKind::FamilyName
    } else if has(&["full name", "your name", "name"]) {
        FieldKind::FullName
    } else if has(&["email", "e mail"]) {
        FieldKind::Email
    } else if has(&["phone", "mobile", "telephone"]) {
        FieldKind::Phone
    } else if has(&["street", "address line", "address"]) {
        FieldKind::StreetAddress
    } else if has(&["city", "town"]) {
        FieldKind::City
    } else if has(&["state", "province", "region"]) {
        FieldKind::Region
    } else if has(&["zip", "postal", "postcode"]) {
        FieldKind::PostalCode
    } else if has(&["country"]) {
        FieldKind::Country
    } else if has(&["username", "user name", "login id"]) {
        FieldKind::Username
    } else {
        FieldKind::Unknown
    }
}

/// The stored autofill profile. Non-sensitive fields only — by
/// construction there is nowhere to put a password or a card.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutofillProfile {
    pub given_name: String,
    pub family_name: String,
    pub email: String,
    pub phone: String,
    pub street: String,
    pub city: String,
    pub region: String,
    pub postal_code: String,
    pub country: String,
    pub username: String,
}

impl AutofillProfile {
    pub fn is_empty(&self) -> bool {
        self == &AutofillProfile::default()
    }

    pub fn full_name(&self) -> String {
        match (self.given_name.trim(), self.family_name.trim()) {
            ("", f) => f.to_string(),
            (g, "") => g.to_string(),
            (g, f) => format!("{g} {f}"),
        }
    }

    fn value_for(&self, kind: FieldKind) -> Option<String> {
        let v = match kind {
            FieldKind::GivenName => self.given_name.clone(),
            FieldKind::FamilyName => self.family_name.clone(),
            FieldKind::FullName => self.full_name(),
            FieldKind::Email => self.email.clone(),
            FieldKind::Phone => self.phone.clone(),
            FieldKind::StreetAddress => self.street.clone(),
            FieldKind::City => self.city.clone(),
            FieldKind::Region => self.region.clone(),
            FieldKind::PostalCode => self.postal_code.clone(),
            FieldKind::Country => self.country.clone(),
            FieldKind::Username => self.username.clone(),
            _ => return None,
        };
        let v = v.trim().to_string();
        if v.is_empty() {
            None
        } else {
            Some(v)
        }
    }

    /// Human-readable problems with the saved values (empty =
    /// fine). Checks are deliberately loose: they catch typos,
    /// they do not police formats across countries.
    pub fn validate(&self) -> Vec<String> {
        let mut out = Vec::new();
        let email = self.email.trim();
        if !email.is_empty() {
            let ok = match email.split_once('@') {
                Some((local, domain)) => {
                    !local.is_empty()
                        && domain.contains('.')
                        && !domain.starts_with('.')
                        && !domain.ends_with('.')
                        && !email.contains(char::is_whitespace)
                }
                None => false,
            };
            if !ok {
                out.push(format!("Email {email:?} does not look complete"));
            }
        }
        let phone = self.phone.trim();
        if !phone.is_empty() {
            let digits = phone.chars().filter(|c| c.is_ascii_digit()).count();
            if !(7..=15).contains(&digits) {
                out.push(format!(
                    "Phone {phone:?} has {digits} digits (expected 7-15)"
                ));
            }
        }
        let postal = self.postal_code.trim();
        if !postal.is_empty()
            && !postal
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == ' ' || c == '-')
        {
            out.push(format!("Postal code {postal:?} has unexpected characters"));
        }
        out
    }

    /// Masked one-line preview for UI lists: enough to recognize
    /// the profile, not enough to read it over a shoulder.
    pub fn masked_preview(&self) -> String {
        let mask_email = |e: &str| match e.split_once('@') {
            Some((local, domain)) => {
                let first = local.chars().next().unwrap_or('*');
                format!("{first}***@{domain}")
            }
            None => "***".to_string(),
        };
        let mut parts = Vec::new();
        let name = self.full_name();
        if !name.is_empty() {
            parts.push(name);
        }
        if !self.email.trim().is_empty() {
            parts.push(mask_email(self.email.trim()));
        }
        if !self.city.trim().is_empty() {
            parts.push(self.city.trim().to_string());
        }
        if parts.is_empty() {
            "No autofill profile saved".to_string()
        } else {
            parts.join(" · ")
        }
    }

    /// Line format (`key=value`, `\` and newline escaped) so the
    /// profile can ride in the existing profile file without a
    /// new dependency. Unknown keys are ignored on load.
    pub fn serialize(&self) -> String {
        let rows: [(&str, &str); 10] = [
            ("given_name", &self.given_name),
            ("family_name", &self.family_name),
            ("email", &self.email),
            ("phone", &self.phone),
            ("street", &self.street),
            ("city", &self.city),
            ("region", &self.region),
            ("postal_code", &self.postal_code),
            ("country", &self.country),
            ("username", &self.username),
        ];
        rows.iter()
            .filter(|(_, v)| !v.trim().is_empty())
            .map(|(k, v)| format!("{k}={}", escape(v.trim())))
            .collect::<Vec<_>>()
            .join("\n")
    }

    pub fn deserialize(text: &str) -> AutofillProfile {
        // chief1111: bound scan + per-value length; a hostile
        // profile section must not materialize unbounded
        // values that then ride into every fill plan.
        let mut end = text.len().min(64 * 1024);
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        let text = &text[..end];
        let mut p = AutofillProfile::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value: String = unescape(value).chars().take(4096).collect();
            match key.trim() {
                "given_name" => p.given_name = value,
                "family_name" => p.family_name = value,
                "email" => p.email = value,
                "phone" => p.phone = value,
                "street" => p.street = value,
                "city" => p.city = value,
                "region" => p.region = value,
                "postal_code" => p.postal_code = value,
                "country" => p.country = value,
                "username" => p.username = value,
                // Anything else — including a hand-edited
                // "password=" line — is dropped, never stored.
                _ => {}
            }
        }
        p
    }
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Why a field will or will not be filled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FillDecision {
    Fill(String),
    /// Sensitive kind: never stored, never filled (no vault).
    RefusedSensitive,
    /// Plaintext origin: profile data stays off the wire.
    RefusedInsecureOrigin,
    /// The field itself opted out (`autocomplete="off"`).
    RefusedOptOut,
    /// Hidden fields are never filled (classic exfiltration trap).
    RefusedHidden,
    /// Recognized, but the profile has no value for it.
    NoSavedValue,
    /// Not a field we understand; left exactly as-is.
    Unrecognized,
}

impl FillDecision {
    pub fn explain(&self, kind: FieldKind) -> String {
        match self {
            FillDecision::Fill(_) => format!("Fill {}", kind.label().to_lowercase()),
            FillDecision::RefusedSensitive => {
                format!("Never stored or filled: {}", kind.label().to_lowercase())
            }
            FillDecision::RefusedInsecureOrigin => {
                "Not filled on a plaintext (http) page".to_string()
            }
            FillDecision::RefusedOptOut => "Page asked for no autofill here".to_string(),
            FillDecision::RefusedHidden => "Hidden field: never filled".to_string(),
            FillDecision::NoSavedValue => {
                format!("No saved {} yet", kind.label().to_lowercase())
            }
            FillDecision::Unrecognized => "Left as-is".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFill {
    pub field_index: usize,
    pub kind: FieldKind,
    pub decision: FillDecision,
}

/// Is this origin allowed to receive profile data? HTTPS yes;
/// HTTP only for loopback (local development); everything else
/// (file:, data:, internal pages) no.
pub fn origin_allows_autofill(url: &str) -> bool {
    // chief1111: judge the parsed host, never a hand-split
    // authority -- "[::1]@evil.example" and backslash
    // spellings must not read as loopback.
    let Some(parsed) = crate::url::parse_absolute(url.trim()) else {
        return false;
    };
    match parsed.scheme.as_str() {
        "https" => true,
        // Shared loopback judgement (url::is_local_host), the
        // same one the HTTPS-only exemption and permissions
        // use: sub.localhost, the whole 127.0.0.0/8 block,
        // 0.0.0.0 and IPv4-mapped ::ffff:127.0.0.1 all reach
        // this machine, so refusing them here while the rest
        // of the browser treats them as local was only a
        // spelling lottery for local development.
        "http" => crate::url::is_local_host(&parsed.host),
        _ => false,
    }
}

/// Build the per-field fill plan for a form on `page_url`. Pure:
/// the caller shows the plan and applies only `Fill` decisions,
/// so nothing is ever filled silently.
pub fn plan_fill(
    fields: &[FieldInfo],
    profile: &AutofillProfile,
    page_url: &str,
) -> Vec<PlannedFill> {
    let secure = origin_allows_autofill(page_url);
    fields
        .iter()
        .enumerate()
        .map(|(i, field)| {
            let kind = classify(field);
            let opted_out = field
                .autocomplete
                .split_whitespace()
                .any(|t| t.eq_ignore_ascii_case("off"));
            // The type is authoritative even if the caller
            // forgot the flag: a type=hidden field is the
            // classic exfiltration trap either way.
            let hidden = field.hidden
                || field.input_type.trim().eq_ignore_ascii_case("hidden");
            let decision = if hidden {
                FillDecision::RefusedHidden
            } else if kind.is_sensitive() {
                FillDecision::RefusedSensitive
            } else if kind == FieldKind::Unknown {
                FillDecision::Unrecognized
            } else if opted_out {
                FillDecision::RefusedOptOut
            } else if !secure {
                FillDecision::RefusedInsecureOrigin
            } else {
                match profile.value_for(kind) {
                    Some(v) => FillDecision::Fill(v),
                    None => FillDecision::NoSavedValue,
                }
            };
            PlannedFill {
                field_index: i,
                kind,
                decision,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_deserialize_caps_and_ipv6_loopback() {
        let text = format!("email={}\nusername=u", "x".repeat(100_000));
        let p = AutofillProfile::deserialize(&text);
        assert!(p.email.chars().count() <= 4096);
        assert!(origin_allows_autofill("http://[::1]:8080/form"));
        assert!(!origin_allows_autofill(
            "http://localhost@evil.example/form"
        ));
        assert!(!origin_allows_autofill("http://[::2]/form"));
        // Bracketed text before '@' is userinfo, not the host.
        assert!(!origin_allows_autofill("http://[::1]@evil.example/form"));
        assert!(!origin_allows_autofill(
            "http://[::1]:8080@evil.example/form"
        ));
        // Browsers treat '\' as an authority delimiter like '/'.
        assert!(!origin_allows_autofill(
            "http://evil.example\\@localhost/form"
        ));
    }

    #[test]
    fn chief2211_autofill_loopback_spellings_match_is_local_host() {
        // Every spelling url::is_local_host accepts reaches
        // this machine; autofill must not deny a subset.
        for url in [
            "http://sub.localhost:8080/form",
            "http://127.0.0.2/form",
            "http://[::ffff:127.0.0.1]:8080/form",
            "http://0.0.0.0:8080/form",
            "http://localhost./form",
        ] {
            assert!(origin_allows_autofill(url), "{url}");
        }
        // Lookalikes that leave the machine stay refused.
        for url in [
            "http://localhost.evil.example/form",
            "http://127.0.0.1.evil.example/form",
            "http://[::ffff:8.8.8.8]/form",
            "http://0.0.0.1/form",
            "http://192.168.1.1/form",
        ] {
            assert!(!origin_allows_autofill(url), "{url}");
        }
    }

    #[test]
    fn classify_and_origin_fold_case_without_changing_kind() {
        let mut field = FieldInfo::default();
        field.input_type = "PASSWORD".into();
        assert_eq!(classify(&field), FieldKind::Password);
        field.input_type = "text".into();
        field.autocomplete = "section-x CC-NUMBER".into();
        assert_eq!(classify(&field), FieldKind::CardNumber);
        field.autocomplete = String::new();
        field.name = "user-EMAIL_address".into();
        assert_eq!(classify(&field), FieldKind::Email);
        assert!(origin_allows_autofill("HTTPS://example.com/login"));
        assert!(origin_allows_autofill("http://LOCALHOST:8080/login"));
        assert!(!origin_allows_autofill("http://example.com/login"));
        assert!(!origin_allows_autofill("file:///etc/passwd"));
    }

    fn profile() -> AutofillProfile {
        AutofillProfile {
            given_name: "Ada".into(),
            family_name: "Lovelace".into(),
            email: "ada@example.com".into(),
            phone: "+1 555 010 2030".into(),
            street: "12 Analytical Way".into(),
            city: "London".into(),
            region: "LDN".into(),
            postal_code: "SW1A 1AA".into(),
            country: "United Kingdom".into(),
            username: "ada".into(),
        }
    }

    #[test]
    fn autocomplete_token_wins_and_prefixes_are_stripped() {
        let f = FieldInfo::new("x1", "text").with_autocomplete("section-blue shipping postal-code");
        assert_eq!(classify(&f), FieldKind::PostalCode);
        let f = FieldInfo::new("x2", "text").with_autocomplete("cc-number");
        assert_eq!(classify(&f), FieldKind::CardNumber);
    }

    #[test]
    fn password_type_always_wins_over_page_claims() {
        let f = FieldInfo::new("email", "password").with_autocomplete("email");
        assert_eq!(classify(&f), FieldKind::Password);
    }

    #[test]
    fn heuristics_classify_common_fields() {
        assert_eq!(
            classify(&FieldInfo::new("first_name", "text")),
            FieldKind::GivenName
        );
        assert_eq!(
            classify(&FieldInfo::new("zip", "text").with_label("ZIP code")),
            FieldKind::PostalCode
        );
        assert_eq!(
            classify(&FieldInfo::new("otp_code", "text")),
            FieldKind::OneTimeCode
        );
        assert_eq!(
            classify(&FieldInfo::new("favourite_colour", "text")),
            FieldKind::Unknown
        );
    }

    #[test]
    fn plan_fills_profile_but_refuses_sensitive_hidden_and_optout() {
        let fields = vec![
            FieldInfo::new("email", "email"),
            FieldInfo::new("pw", "password"),
            FieldInfo::new("card", "text").with_autocomplete("cc-number"),
            FieldInfo {
                hidden: true,
                ..FieldInfo::new("email2", "email")
            },
            FieldInfo::new("phone", "tel").with_autocomplete("off"),
            FieldInfo::new("notes", "text"),
        ];
        let plan = plan_fill(&fields, &profile(), "https://shop.example/checkout");
        assert_eq!(
            plan[0].decision,
            FillDecision::Fill("ada@example.com".into())
        );
        assert_eq!(plan[1].decision, FillDecision::RefusedSensitive);
        assert_eq!(plan[2].decision, FillDecision::RefusedSensitive);
        assert_eq!(plan[3].decision, FillDecision::RefusedHidden);
        assert_eq!(plan[4].decision, FillDecision::RefusedOptOut);
        assert_eq!(plan[5].decision, FillDecision::Unrecognized);
    }

    #[test]
    fn plaintext_origin_gets_nothing_but_loopback_does() {
        let fields = vec![FieldInfo::new("email", "email")];
        let plan = plan_fill(&fields, &profile(), "http://shop.example/");
        assert_eq!(plan[0].decision, FillDecision::RefusedInsecureOrigin);
        let plan = plan_fill(&fields, &profile(), "http://localhost:8080/form");
        assert!(matches!(plan[0].decision, FillDecision::Fill(_)));
        assert!(!origin_allows_autofill("file:///tmp/form.html"));
        assert!(!origin_allows_autofill("crabby://settings"));
    }

    #[test]
    fn missing_value_is_reported_not_invented() {
        let mut p = profile();
        p.phone.clear();
        let plan = plan_fill(&[FieldInfo::new("phone", "tel")], &p, "https://x.example/");
        assert_eq!(plan[0].decision, FillDecision::NoSavedValue);
    }

    #[test]
    fn serialize_round_trips_and_drops_sensitive_keys() {
        let p = profile();
        let text = p.serialize();
        assert_eq!(AutofillProfile::deserialize(&text), p);
        let poisoned = format!("{text}\npassword=hunter2\ncc_number=4111111111111111");
        let loaded = AutofillProfile::deserialize(&poisoned);
        assert_eq!(loaded, p);
        assert!(!loaded.serialize().contains("hunter2"));
    }

    #[test]
    fn validate_and_masked_preview() {
        assert!(profile().validate().is_empty());
        let mut bad = profile();
        bad.email = "ada@".into();
        bad.phone = "12".into();
        assert_eq!(bad.validate().len(), 2);
        let preview = profile().masked_preview();
        assert!(preview.contains("Ada Lovelace"));
        assert!(preview.contains("a***@example.com"));
        assert!(!preview.contains("ada@example.com"));
        assert_eq!(
            AutofillProfile::default().masked_preview(),
            "No autofill profile saved"
        );
    }

    #[test]
    fn hidden_input_type_refused_even_without_hidden_flag() {
        let mut field = FieldInfo::new("email", "hidden");
        field.autocomplete = "email".into();
        assert!(!field.hidden);
        let plan = plan_fill(&[field], &profile(), "https://example.com/");
        assert_eq!(plan[0].decision, FillDecision::RefusedHidden);
        let field = FieldInfo::new("email", " HIDDEN ");
        let plan = plan_fill(&[field], &profile(), "https://example.com/");
        assert_eq!(plan[0].decision, FillDecision::RefusedHidden);
    }
}
