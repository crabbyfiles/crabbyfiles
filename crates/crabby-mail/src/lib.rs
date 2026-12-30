//! Crabby Mail core: a local-first mail model on the Crabby suite.
//!
//! Implemented here (dependency-free, unit-tested):
//! - account / folder model (Inbox, Outbox, Sent, Drafts, Trash,
//!   Spam, Archive, plus custom folders),
//! - message model with flags (read/unread, flagged, answered,
//!   draft, deleted), labels and attachment metadata,
//! - MIME header parsing basics: header unfolding, RFC 2047
//!   encoded-words (B and Q), address lists, RFC 2822 dates,
//!   `multipart/*` walking with `text/plain` extraction and
//!   attachment metadata, base64 / quoted-printable bodies,
//! - thread grouping (References / In-Reply-To, with a
//!   normalized-subject fallback for reply chains),
//! - search / filter, compose drafts with autosave state,
//! - rules / filters (conditions -> move, mark read, flag, label),
//!   plus the Leap-10 filter engine (`filter_rules`: priority,
//!   header/size/attachment/auth conditions, dry-run explanations,
//!   conflict detection, JSON import/export, forward plans),
//! - a local JSON store on disk under an app-data-dir abstraction,
//! - a semantic agent facade (`agent`: permissions, confirmation,
//!   audit; bodies and queue-to-Outbox behind their own grants).
//!
//! Network: IMAP (login, folders, header/body fetch, search,
//! flags, IDLE push events, APPEND for Sent/Drafts, EXPUNGE /
//! UID EXPUNGE, CONDSTORE enable/changed-since flag sync and
//! conditional STORE, QRESYNC quick resync, XOAUTH2) and
//! SMTP submission (EHLO/STARTTLS/AUTH incl. XOAUTH2/MAIL/RCPT/DATA)
//! live in [`protocol`], over the foundation TLS 1.3 client, with
//! a persistent offline outbox queue. [`wiring`] connects the
//! account-setup UI, the credential source (session vault, env,
//! OS keychain via [`keychain`], OAuth via [`oauth`]),
//! incremental multi-folder IMAP sync, the SMTP outbox drain,
//! pending APPENDs and draft upload into one sync cycle with
//! honest phase/queue/error surfaces. Credentials are refused
//! on plaintext and are never stored in the local JSON store;
//! an unconfigured account still shows the labeled demo
//! mailbox, never a fake "connected". HTML-only bodies render as
//! safe extracted text (no scripts, images, or link following).
//!
//! Real-server proof is still owed and is not claimed here:
//! the IMAP/SMTP/WKD/keyserver paths are exercised against
//! scripted transports and local fixtures, not against a
//! live provider account. Until a real account sync, send,
//! and key lookup are run end to end, treat server behaviour
//! (provider quirks, OAuth consent, rate limits) as
//! unverified, however green the unit tests are.

/// Current unix time (seconds). Queue timestamps only;
/// never used for ordering server state.
pub fn now_unix() -> i64 {
    foundation::time::now_unix()
}

pub mod charset_mb;
mod charset_mb_tables;
pub mod imap_access;
pub mod imap_rev2;
pub mod imap_urlauth;
pub use imap_access::{
    parse_append_limit, parse_binary_section, parse_extended_status_line, parse_imap_date_time,
    parse_message_meta, parse_multi_appenduid, preview_param, valid_object_id,
    validate_catenate_parts, validate_catenate_url, AppendLimit, BinarySection, CatenatePart,
    ExtendedFolderStatus, MessageMeta, MultiAppendResult,
};
pub use imap_rev2::{
    capability_offered, parse_message_limits, parse_replace_result, session_profile,
    uid_after_criterion, uid_before_criterion, validate_replace, ImapSessionProfile, LimitKind,
    MessageLimits, ReplaceResult, REV2_IMPLIED_CAPS,
};
pub use imap_urlauth::{
    build_urlauth_rump, parse_imap_url, plan_urlauth, validate_authorized, validate_rump, ImapUrl,
    UrlAuthAccess, UrlAuthPlan, UrlFetchResult, UrlMech,
};
pub mod pop3;
pub use pop3::{
    plan_pop3_download, Pop3AuthMethod, Pop3Capabilities, Pop3Client, Pop3Downloaded,
    Pop3FetchOptions, Pop3FetchReport, Pop3Listing, Pop3State, Pop3Uid, MAX_POP3_LISTING,
    MAX_POP3_MESSAGE_BYTES, MAX_POP3_TOTAL_BYTES,
};
pub mod protocol;
pub mod send_options;
pub use send_options::DeliveryOptionsForm;
pub mod sasl;
pub use protocol::{
    apply_mailbox_events, attachment_refetch_blocker, compact_uid_set, drain_queue,
    format_imap_internal_date, imap_label, is_valid_hold_until, is_valid_smtp_address,
    needs_smtputf8, parse_imap_label, parse_uid_set, parse_untagged_event, pending_moves,
    push_pending_moves_with_client, push_pending_server_changes_with_client,
    refetch_attachment_with_client, remote_attachment_ref, send_message, send_message_auth,
    send_queued, send_queued_auth, sync_account, sync_account_auth, sync_with_client_auth,
    with_mt_priority_header, xtext_decode, xtext_encode, AppendResult, AttachmentRefetch,
    AuthCredential, ChangedSinceVanished, ConditionalStoreResult, ConnectionState, DeliverBy,
    DeliverByMode, DrainReport, DsnNotify, DsnRet, EventApplyReport, FlagStoreMode, FolderStatus,
    FutureRelease, IdleEvent, ImapClient, ImapSearch, MailError, MailResult, MailboxEvent,
    MovePushReport, MoveResult, OutgoingMessage, PendingMove, QresyncParams, QresyncSelect,
    QueueState, QueuedMessage, RemoteAttachmentRef, RemoteFolder, RemoteMessage, Secret,
    SelectInfo, ServerChangePushReport, SmtpClient, SmtpReceipt, SmtpSendOptions, SyncReport,
    Transport, IDLE_REISSUE_SECS, MAX_REFETCH_ATTACHMENT_BYTES,
};
pub use sasl::SaslMechanism;

pub mod keychain;
pub mod oauth;
pub mod productivity;
pub use productivity::{
    snooze_until, PendingSend, RenderedTemplate, ReplyTemplate, SavedSearch, Signature,
    SnoozePreset, SnoozeQueue, SnoozedMessage, UndoSendQueue, MAX_SAVED_SEARCHES,
    MAX_SNOOZED_ID_BYTES, MAX_SNOOZED_MESSAGES, UNDO_SEND_WINDOW_SECS,
};

pub mod wiring;
pub use keychain::{
    oauth_refresh_key, password_key, KeychainError, KeychainResult, MemorySecretStore, SecretStore,
    SystemSecretStore, KEYCHAIN_SERVICE,
};
pub use wiring::{
    account_is_configured, append_sent_with_client, apply_oauth_account,
    attachment_refetch_error_label, attempt_pending_appends, complete_oauth_sign_in,
    complete_oauth_sign_in_for_scopes, enqueue_pending_appends, idle_round, is_valid_host,
    jmap_auth_for, message_id_of_raw, perform_cycle_auth_with_clients, perform_cycle_with_clients,
    perform_live_attachment_refetch, perform_live_cycle, perform_live_cycle_auth,
    perform_live_cycle_auth_with_progress, perform_live_cycle_with_progress,
    perform_live_vacation_refresh, perform_pop3_download_with_client, run_idle_session,
    upload_drafts_with_client, validate_jmap_session_url, AccountProtocol, AccountSetupForm,
    CredentialSourceKind, CycleOutcome, IdleAction, IdleSessionOutcome, IdleState, IdleWatch,
    QueueStatus, SessionVault, SyncPhase, SyncSession, IDLE_WATCH_REISSUE_SECS, PASSWORD_ENV,
    POLL_FALLBACK_SECS, SYNC_LIMIT_PER_FOLDER,
};

pub mod agent;
pub mod autodiscovery;
pub mod srv;
pub use autodiscovery::{
    autodiscover_request_body, discover_account_settings, discover_account_settings_with_srv,
    discover_via_srv, parse_autoconfig, parse_autodiscover, plan_discovery, AutodiscoverRedirect,
    DiscoveredAuth, DiscoveredKind, DiscoveredServer, DiscoveryCandidate, DiscoveryPlan,
    DiscoveryResult, DiscoverySource, MAX_DISCOVERED_SERVERS, MAX_DISCOVERY_BYTES,
    MAX_DISCOVERY_REDIRECTS,
};
pub mod authentication;
pub use authentication::{
    display_name_mismatch, domains_aligned, evaluate_sender_authentication, organizational_domain,
    parse_authentication_results, parse_dkim_signature_domain, parse_received_spf, AuthReason,
    AuthResult, AuthVerdict, MethodOutcome, SenderAuthentication, MAX_AUTH_HEADER_BYTES,
    MAX_AUTH_METHODS, MAX_DKIM_SIGNATURES,
};
pub mod i18n;
pub mod triage;
pub use triage::{
    duplicate_groups, followup_subject_key, reply_for, send_later_at, DuplicateGroup, FollowUp,
    FollowUpQueue, FollowUpState, ScheduledSend, ScheduledSendQueue, SendLaterPreset, SenderList,
    SenderVerdict,
};
pub mod interop;
pub mod regex;
pub mod sieve;
pub mod sieve_ext;
pub use sieve::{
    date_part_value, evaluate_sieve, managesieve_authenticate_plain_command,
    managesieve_capability_command, managesieve_checkscript_command,
    managesieve_deletescript_command, managesieve_getscript_command,
    managesieve_listscripts_command, managesieve_logout_command, managesieve_noop_command,
    managesieve_putscript_command, managesieve_renamescript_command, managesieve_setactive_command,
    managesieve_starttls_command, parse_managesieve_capabilities, parse_managesieve_listscripts,
    parse_managesieve_response, parse_sieve, plan_vacation_reply, rules_to_sieve,
    run_vacation_trigger, sieve_matches, vacation_reply_draft, validate_script_name,
    validate_sieve, AddressPart, BodyTransform, Comparator, DatePart, GeneratedSieve,
    ManageSieveCaps, ManageSieveError, ManageSieveResponse, ManageSieveScriptInfo,
    ManageSieveSession, ManageSieveStatus, MatchType, SieveAction, SieveCommand, SieveContext,
    SieveDiagnostic, SieveError, SieveOutcome, SieveScript, SieveSeverity, SieveTest,
    VacationConfig, VacationForm, VacationLedger, VacationReplyDraft, VacationSuppression,
    VacationTriggerReport, MAX_MANAGESIEVE_LINE, MAX_MANAGESIEVE_REPLY_LINES,
    MAX_VACATION_TRIGGER_BATCH,
};
pub mod thread_view;
pub use thread_view::{
    build_thread_view, build_thread_view_from_plan, ConversationViewState, ThreadRow, ThreadView,
};
pub mod duplicates;
pub use duplicates::{
    detect_duplicates, normalized_body_hash, DuplicateGroup as DuplicateMessageGroup,
    DuplicateKind, DuplicateMember, DuplicateReport, DuplicateReviewState, DuplicateTrashPlan,
    MAX_DUPLICATE_GROUPS, MAX_DUPLICATE_SCAN,
};
pub mod leap30;
pub use leap30::{
    assess_autocrypt_readiness, assess_mailing_list, collect_gossip_summaries,
    compose_crypto_inputs, draft_crypto_state_for, list_action_plans, mailto_draft_for,
    peer_freshness, plan_compose_crypto, plan_one_click_unsubscribe, summarize_autocrypt_header,
    AutocryptReadiness, AutocryptRecipientRow, AutocryptSummary, ComposeCryptoDecision,
    ComposeCryptoInput, ComposeCryptoPlan, DraftCryptoState, KeyReadiness, ListActionKind,
    ListActionPlan, ListTarget, MailingListInfo, OneClickPlan, PeerFreshness, MAX_LIST_TARGETS,
};
pub mod leap31;
pub use leap31::{
    apply_template_to_draft, assess_reminders, b64_decode, b64_encode, build_cms_signed_data,
    build_multipart_signed, build_opaque_signed, demo_certificate_der, import_certificates,
    parse_public_cert, plan_smime_signing, plan_snooze, render_template, unknown_placeholders,
    CannedTemplate, CertPurpose, CertStore, CmsSignatureAlg, CmsSignedPlan, CmsSigner,
    ReminderAssessment, ReminderKind, ReminderRow, ReminderState, RenderedCanned, StoredCert,
    TemplateLibrary, TemplateValues, MAX_CERTS, MAX_TEMPLATES, TEMPLATE_PLACEHOLDERS,
};
pub mod leap32;
pub use leap32::{
    account_diagnostics, apply_contact_merge, apply_mailbox_import, builtin_smart_folders,
    connection_test_plan, contact_date_records, expand_compose_recipients, explain_error,
    fnv1a_hex, group_summaries, plan_contact_merge, plan_mailbox_export, plan_mailbox_import,
    redact_email, rename_group, set_group_membership, split_mbox_content_length, thread_messages,
    validate_group_name, AccountDiagnostics, ComposeExpansion, ConnectionTestStep,
    ContactDateRecord, DiagnosticError, ExportManifest, ExportManifestEntry, GroupSummary,
    ImportPlan, ImportRow, MergeChoice, MergeFieldPlan, MergePlan, SmartFolder, SmartFolderBook,
    MAX_DIAGNOSTIC_ERRORS, MAX_SMART_FOLDERS,
};
pub mod leap33;
pub use leap33::{
    bind_import_dry_run, diagnostics_copy_summary, export_manifest_path, html_escape,
    inspect_message_source, plan_file_write, plan_mailbox_export_write, print_preview,
    validate_smart_query, verify_import_binding, CryptoDefault, FileWritePlan, FolderPolicy,
    FolderPolicyBook, HeaderLine, IdentityBook, ImportBinding, MailIdentity, PrintPreview,
    RetentionDryRun, RetentionOutcome, RetentionRow, SourceInspection, LEGAL_HOLD_LABEL,
    MAX_FOLDER_POLICIES, MAX_IDENTITIES, SMART_QUERY_OPERATORS,
};
pub mod leap34;
pub use leap34::{
    apply_focus_action, attachment_audit, attachment_verdict, focus_queue, focus_score,
    folder_forecasts, waiting_on, AttachmentAudit, AttachmentRow, FocusAction, FocusRow,
    FolderForecast, WaitingOn, LARGE_ATTACHMENT_BYTES, MAX_FOCUS_ROWS,
};
pub mod managesieve_client;
pub use managesieve_client::{
    check_script_local, classify_managesieve_response, extract_literal,
    login_challenge_is_username, managesieve_authenticate_login_command,
    managesieve_havespace_command, managesieve_login_response, parse_literal_header,
    plan_managesieve_auth, AuthPlan, AuthStep, ChannelSecurity, LiteralHeader,
    ManageSieveErrorKind, ScriptCheck, ScriptInventory, ServerScriptsConnection,
    ServerScriptsState, MAX_MANAGESIEVE_LITERAL_BYTES, MAX_SERVER_SCRIPTS,
};
pub mod trust_reporting;
pub use trust_reporting::{
    mta_sts_mx_matches, mta_sts_policy_url, parse_bimi_record, parse_mta_sts_policy,
    parse_mta_sts_txt, parse_tls_rpt_record, plan_bimi_display, plan_mta_sts_delivery,
    summarize_tls_rpt_report, trust_posture_lines, BimiDisplayPlan, BimiRecord, MtaStsDecision,
    MtaStsMode, MtaStsPolicy, MtaStsTxtRecord, TlsRptRecord, TlsRptSummary, MAX_MTA_STS_MAX_AGE,
    MAX_MTA_STS_MX_PATTERNS, MAX_TLS_RPT_ENDPOINTS, MAX_TRUST_RECORD_BYTES,
};
pub mod arc;
pub mod arc_verify;
pub mod dkim_verify;
pub use dkim_verify::{
    dkim_key_names, verify_dkim, DkimReport, DkimSignatureResult, DkimVerdict,
    MAX_DKIM_SIGNATURES_CHECKED,
};
pub mod smime;
pub use smime::{
    assess_smime, is_smime_content_type, CertSummary, RecipientSummary, SignerResult, SmimeKind,
    SmimeReport, MAX_SMIME_BYTES,
};
pub mod tnef;
pub use arc_verify::{
    arc_key_names, verify_arc_chain, verify_dkim_signature, ArcCryptoReport, ArcCryptoVerdict,
    ArcInstanceResult, MAX_ARC_TXT_RECORDS, MAX_ARC_VERIFY_MESSAGE_BYTES,
};
pub use tnef::{
    decode_tnef, decompress_rtf, is_tnef, rtf_to_text, TnefAttachment, TnefMessage, MAX_TNEF_BYTES,
};
pub mod jmap;
pub mod jmap_sync;
pub use arc::{
    arc_summary, parse_arc_header_block, parse_arc_headers, plan_arc_seal, plan_arc_trust,
    validate_arc_chain, ArcAuthResults, ArcChain, ArcError, ArcIssue, ArcMessageSignature,
    ArcResult, ArcSeal, ArcSealPlan, ArcSet, ArcTrust, ArcValidation, ArcVerdict, ChainValidation,
    MAX_ARC_HEADERS, MAX_ARC_HEADER_BYTES, MAX_ARC_INSTANCES, MAX_ARC_METHODS,
};
pub use jmap::{
    build_request, expand_download_url, expand_event_source_url, expand_upload_url,
    flags_from_keywords, keywords_from_flags, local_folder_for_role, negotiate, parse_changes,
    parse_email_summary, parse_identity, parse_mailbox, parse_quota, parse_response,
    parse_search_snippet, parse_session, parse_set_result, parse_state_change, parse_thread,
    parse_vacation, plan_changes, plan_email_patch, plan_email_query, plan_get,
    plan_push_subscription, plan_search_snippets, plan_set, plan_submission, plan_sync_round,
    plan_upload, plan_vacation, plan_vacation_update, result_reference, validate_creation_id,
    validate_email_filter, validate_id, validate_keyword, Changes, CoreLimits, JmapAccount,
    JmapEmailSummary, JmapError, JmapIdentity, JmapMailbox, JmapQuota, JmapResult, JmapThread,
    MethodCall, MethodResponse, Negotiation, Response, SearchSnippet, Session, SetResult,
    StateChange, SyncStep, UploadPlan, CAP_CORE, CAP_MAIL, CAP_QUOTA, CAP_SUBMISSION, CAP_VACATION,
    MAX_JMAP_BYTES,
};
pub use jmap_sync::{
    fetch_jmap_attachment, parse_https_url, parse_jmap_date, parse_sse_chunk,
    refresh_jmap_vacation, run_jmap_event_watch, submit_jmap_queued, sync_jmap_account,
    sync_jmap_account_with_progress, HttpsJmapEventTransport, HttpsJmapTransport, HttpsUrl,
    JmapAuth, JmapClient, JmapEventTransport, JmapHttpRequest, JmapHttpResponse, JmapSyncProgress,
    JmapTransport, JmapWatchOutcome, SseEvent, JMAP_SYNC_LIMIT_PER_MAILBOX,
    JMAP_SYNC_MAX_PER_MAILBOX, MAX_JMAP_RESPONSE_BYTES,
};
pub mod delivery;
pub mod dsn;
pub use dsn::{
    parse_delivery_status, parse_disposition_notification, plan_dsn_follow_up, DeliveryStatus,
    DispositionKind, DispositionNotification, DsnAction, DsnError, DsnPlan, DsnRecipient,
    DsnResult, EnhancedStatus, FollowUp as DsnFollowUp, RecipientPlan, StatusClass, MAX_DSN_BYTES,
    MAX_DSN_FIELD_BYTES, MAX_DSN_RECIPIENTS,
};
pub mod carddav;
pub mod carddav_sync;
pub use carddav::{
    addressbook_home_request, apply_remote_cards, card_content_hash, collection_list_request,
    collection_props_request, contact_content_hash, delete_request, href_for_uid,
    href_in_collection, multiget_request, parse_card_listing, parse_discovery, plan_carddav_sync,
    principal_discovery_request, put_new_request, put_update_request, query_request,
    sync_collection_request, ApplyReport as CardDavApplyReport, CardDavAction, CardDavActionKind,
    CardDavError, CardDavPlan, CardDavPlanOptions, CardDavResult, CardDavState, CardListing,
    CollectionInfo, DavRequest, Discovery as CardDavDiscovery, RemoteCard,
    SyncEntry as CardDavSyncEntry, MAX_CARDDAV_BYTES, MAX_CARDDAV_RESOURCES,
};
pub mod carddav_transport;
pub use carddav_transport::{
    CardDavSession, CardDavSyncModel, CardDavSyncRow, DavAuth, DavEndpoint, DavResponse, DavResult,
    DavTransportError, SyncRoundReport as CardDavSyncRoundReport,
};
pub mod dav_digest;
pub use dav_digest::{
    best_digest_challenge, parse_www_authenticate, DigestAlgorithm, DigestChallenge,
    DigestResponder, WwwChallenge,
};
pub mod contacts;
pub use contacts::{
    autocomplete, history_counts, import_contacts, normalize_email, parse_contacts_csv,
    parse_vcards, plausible_email, suggest_contacts, write_contacts_csv, write_vcards, AddressBook,
    AutocompleteHit, Contact, ContactDate, ContactEmail, ContactError, ContactGroup,
    ContactImportReport, ContactPhone, ContactSuggestion, EmailKind, MAX_AUTOCOMPLETE,
    MAX_CONTACTS, MAX_EMAILS_PER_CONTACT, MAX_GROUPS, MAX_PHONES_PER_CONTACT, MAX_SUGGESTIONS,
};
pub mod conversation;
pub mod deferral;
pub use deferral::{
    expand_recurring, is_quiet, plan_deferral, Adjustment, AdjustmentKind, CrossKindPolicy,
    DeferError, DeferKind, DeferPolicy, DeferPreset, DeferPriority, DeferRecurrence, DeferResult,
    DeferState, DeferralEntry, DeferralQueue, DrainedDeferral, EnqueueOutcome, GapPolicy,
    OffsetTransition, OverlapPolicy, PlannedDeferral, QueueConflict, QuietPolicy, QuietWindow,
    ResolvedWall, WallResolutionKind, WallTime, ZoneClock,
};
pub mod filter_rules;
pub use filter_rules::{
    fold_case, glob_matches, message_headers, message_size_bytes, ApplyOptions, ApplyReport,
    ConditionExplanation, DiagnosticSeverity, FilterAction, FilterCondition, FilterEvaluation,
    FilterRule, FilterRuleSet, ForwardPlan, Pattern, PlannedAction, RuleDiagnostic, RuleEvaluation,
    TextMatch, MAX_BATCH_MESSAGES, MAX_BODY_SCAN_CHARS, MAX_FILTER_ACTIONS, MAX_FILTER_CONDITIONS,
    MAX_FILTER_RULES, MAX_FORWARD_RECIPIENTS, MAX_PATTERN_CHARS, MAX_RULE_SET_JSON_BYTES,
};
pub mod retention;
pub use retention::{
    plan_retention, sender_domain, storage_report, validate_retention_policies, LargestMessage,
    RetentionAction, RetentionBucket, RetentionConfig, RetentionDecision, RetentionDiagnostic,
    RetentionItem, RetentionPlan, RetentionPolicy, RetentionReport, RetentionScope,
    RetentionSeverity, StorageReport, MAX_KEEP_NEWEST_PER_SENDER, MAX_POLICY_PROTECTIONS,
    MAX_POLICY_TEXT_CHARS, MAX_RETENTION_AGE_DAYS, MAX_RETENTION_BUCKETS, MAX_RETENTION_ITEMS,
    MAX_RETENTION_MESSAGES, MAX_RETENTION_POLICIES, MAX_RETENTION_SUBJECT_CHARS,
};
pub mod outbox_planner;
pub mod quota;
pub use outbox_planner::{
    backoff_delay_secs, classify_smtp_reply, parse_enhanced_status, plan_outbox,
    plan_recipient_retry, snapshots_from_queue, DrainDecision, FailureClass, OutboxEntrySnapshot,
    OutboxError, OutboxPlan, OutboxPolicy, OutboxResult, PlannedDrainEntry, RecipientOutcome,
    RecipientRetryPlan, RetryVerdict, SendPriority, MAX_BACKOFF_SECS, MAX_DRAIN_BATCH,
    MAX_OUTBOX_AGE_SECS, MAX_OUTBOX_ATTEMPTS, MAX_OUTBOX_ID_BYTES, MAX_OUTBOX_MESSAGE_BYTES,
    MAX_OUTBOX_PLAN_ENTRIES, MAX_OUTBOX_RECIPIENTS,
};
pub use quota::{
    capabilities_offer_quota, parse_quota_response, parse_quota_responses,
    parse_quotaroot_response, quota_resources_from_capabilities, storage_reclaim_bytes,
    validate_setquota, MailboxQuota, QuotaBook, QuotaPressure, QuotaResource, QuotaRoot,
    QuotaSnapshot, MAX_QUOTA_RESOURCES, MAX_QUOTA_ROOTS, MAX_QUOTA_SNAPSHOTS,
    QUOTA_STALE_AFTER_SECS,
};
pub mod imap_shared;
pub use imap_shared::{
    effective_rights, validate_metadata_entry, AclChange, AclEntry, AclIdKind, AclIdentifier,
    AclPrincipal, AclRights, GetMetadataOptions, ListRights, MetadataDepth, MetadataEntry,
    MetadataResult, Namespace, NamespaceKind, Namespaces, ACL_RIGHT_MEANINGS, MAX_ACL_ENTRIES,
    MAX_ACL_IDENTIFIER_BYTES, MAX_LISTRIGHTS_GROUPS, MAX_METADATA_ENTRIES, MAX_METADATA_NAME_BYTES,
    MAX_METADATA_VALUE_BYTES, MAX_NAMESPACES_PER_GROUP, MAX_NAMESPACE_EXTENSIONS,
};
pub mod imap_notify;
pub use imap_notify::{
    parse_notification, NotifyEvent, NotifyEventKind, NotifyFilter, NotifyGroup,
    NotifyNotification, NotifyRequest, NotifySetOutcome, MAX_NOTIFICATION_LINE_BYTES,
    MAX_NOTIFY_EVENTS_PER_GROUP, MAX_NOTIFY_FETCH_ATTS, MAX_NOTIFY_FETCH_ATT_BYTES,
    MAX_NOTIFY_GROUPS, MAX_NOTIFY_INITIAL_NOTIFICATIONS, MAX_NOTIFY_MAILBOXES,
    MAX_NOTIFY_MAILBOX_BYTES,
};
pub mod itip_queue;
pub use itip_queue::{
    handoff_counts, handoff_file_name, parse_itip_handoff, queue_itip_reply, scan_handoff_inbox,
    serialize_itip_handoff, HandoffEntry, ItipQueueOutcome, ItipQueueRequest, ItipQueueState,
    ITIP_HANDOFF_VERSION, MAX_HANDOFF_INBOX, MAX_ITIP_HANDOFF_BYTES,
};
pub mod openpgp;
pub mod pgp_surface;
pub use openpgp::{
    assess_message, build_autocrypt_header, build_encrypted_mime, build_signed_mime, clearsign,
    contains_armor, decrypt_encrypted_mime, decrypt_message, encrypt_symmetric, encrypt_to,
    encrypt_to_bytes, export_public_key, export_secret_key, fingerprint_grouped, generate_key,
    key_summary, parse_armor, parse_autocrypt_header, parse_keys, parse_packets, parse_pgp_mime,
    protect_key, revoke_key, sign_detached, sign_inline, unlock_key, verify_clearsigned,
    verify_detached, verify_signed_mime, AeadMode, ArmorBlock, ArmorKind, AutocryptHeader,
    DecryptedMessage, EncryptOptions, ImportReport as PgpImportReport, KeyComponent, KeyStatus,
    KeyTrust, Keyring, MessageSecurity, MessageSecurityKind, MimeSecurity, Packet, PgpCipher,
    PgpError, PgpHash, PgpKey, PgpResult, PublicMaterial, SigVerdict, SigVerdictKind,
    Signature as PgpSignature, Subkey, UserId,
};
pub use pgp_surface::{
    build_compose_pgp_mime, build_inner_mime_part, build_key_get_request, effective_trust,
    encryption_recommendation, fetch_key_lookup, fetch_key_lookup_chain, fingerprint_chunks,
    harvest_message, harvest_message_fingerprint, harvest_store, harvest_store_watermarked,
    import_fetched_key, key_rows, key_rows_with_trust, normalize_fingerprint_input,
    parse_key_http_response, parse_key_https_url, parse_keyserver_index, plan_key_lookup,
    plan_key_lookup_chain, recipient_trust_warnings, resolve_key_redirect, resolve_recipient_keys,
    wkd_url, zbase32_encode, AutocryptPeer, AutocryptPeers, AutocryptPreference, ComposePgpMode,
    EffectiveTrust, EncryptionRecommendation, HarvestAction, HarvestOutcome, HarvestWatermark,
    HttpsKeyFetchTransport, KeyAction, KeyFetchResponse, KeyFetchTransport, KeyFormMode,
    KeyFormState, KeyLookupAttempt, KeyLookupFetchReport, KeyLookupPlan, KeyManager, KeyPager,
    KeyRow, KeyserverIndexEntry, LookupSource, TrustRecord, TrustRecords, VerificationMethod,
    VerifyCeremony, MAX_AUTOCRYPT_PEERS, MAX_HARVEST_WATERMARK, MAX_KEY_FETCH_BYTES,
    MAX_KEY_FETCH_REDIRECTS, MAX_TRUST_RECORDS,
};
pub mod safety;
pub use safety::{
    assess_attachment, assess_attachments, assess_link, assess_message_safety, assess_sender,
    build_mdn_draft, extract_links_html, extract_links_text, parse_mdn_request, plan_mdn,
    AttachmentAssessment, AttachmentKind, AttachmentReport, LinkAssessment, MdnDecision, MdnPlan,
    MdnPolicy, MessageSafety, RiskLevel, SenderAssessment, MAX_ATTACHMENTS_ASSESSED,
    MAX_BODY_SCAN_BYTES, MAX_LINKS_ASSESSED,
};
pub mod mailbox;
pub use mailbox::{
    canonical_mailbox, is_valid_mailbox, parse_mailbox as parse_addr_spec, MailDomain, Mailbox,
    MAX_DOMAIN_BYTES, MAX_LOCAL_BYTES, MAX_MAILBOX_BYTES,
};
pub mod imap_multisearch;
pub use imap_multisearch::{
    capabilities_offer_multisearch, collect_multisearch_results, parse_multisearch_line,
    parse_multisearch_source_opts, summarize_multisearch, MultiSearchMailboxResult,
    MultiSearchRequest, MultiSearchSource, MultiSearchSummary, MAX_MULTISEARCH_MAILBOXES,
    MAX_MULTISEARCH_MAILBOX_BYTES, MAX_MULTISEARCH_RESULTS, MAX_MULTISEARCH_SOURCES,
};
pub mod imap_esearch;
pub use imap_esearch::{
    capabilities_offer_search, parse_esearch_all, parse_esearch_line, parse_partial_range,
    parse_sort_line, parse_thread_line, sort_keys_wire, validate_saved_ref,
    validate_search_charset, EsearchResult, EsearchReturn, PartialRange, PartialResult,
    SortCriterion, SortKey, ThreadAlgorithm, ThreadTreeNode, MAX_CHARSET_BYTES, MAX_ESEARCH_RANGES,
    MAX_IMAP_NUMBER, MAX_IMAP_THREAD_DEPTH, MAX_PARTIAL_PAGE, MAX_RELEVANCY_SCORES, MAX_SORT_KEYS,
    MAX_SORT_RESULTS, MAX_THREAD_NODES,
};
pub mod imap_gmail;
pub use imap_gmail::{
    crabby_id_fields, decode_modified_utf7, encode_modified_utf7, gmail_label_wire,
    gmail_labels_wire, imap_id_wire, parse_gmail_fetch_line, parse_imap_id_line,
    validate_gmail_label, validate_gmail_raw, within_wire, GmailFetch, GmailLabel, WithinAge,
    MAX_GMAIL_LABELS, MAX_GMAIL_LABEL_BYTES, MAX_GMAIL_RAW_BYTES, MAX_ID_FIELDS, MAX_ID_NAME_BYTES,
    MAX_ID_VALUE_BYTES, MAX_WITHIN_SECS,
};
pub mod search_index;
pub mod threading;
pub use conversation::{
    apply_conversation_plan, classify_focus, plan_conversation_action, sender_volume,
    split_focused, summarize_conversations, thread_key, ConversationAction, ConversationPlan,
    ConversationSummary, Focus, FocusContext, FocusVerdict, MuteList, MutedThread, SenderVolume,
};
pub use search_index::{
    parse_query, preview_rules, tokenize, Clause, ClauseKind, Filter, IndexField, ParsedQuery,
    RulePreview, SearchHit, SearchIndex,
};
pub use threading::{
    canonical_address, canonical_message_id, normalize_thread_subject, plan_threads,
    plan_threads_from_messages, sanitize_participant, subject_has_reply_prefix, LinkKind,
    PlannedThread, ThreadInput, ThreadNode, ThreadParticipant, ThreadPlan, ThreadingConfig,
    ThreadingReport, MAX_MESSAGE_ID_BYTES, MAX_PARTICIPANT_NAME_CHARS, MAX_REFERENCES_PER_MESSAGE,
    MAX_THREAD_DEPTH, MAX_THREAD_MESSAGES, MAX_THREAD_PARTICIPANTS, MAX_THREAD_SIZE,
    MAX_THREAD_SUBJECT_CHARS,
};

pub use i18n::{folder_label, tr, Locale};
pub use interop::{
    message_invite, message_to_eml, messages_to_mbox, parse_calendar_invite, parse_mbox,
    parse_mbox_capped, rfc2822_date, rsvp_draft, unsubscribe_actions, CalendarInvite, ImportReport,
    Rsvp, UnsubscribeAction, MAX_IMPORT_BYTES, MAX_IMPORT_MESSAGES,
};

pub use agent::{
    AccountView, ActionInfo as AgentActionInfo, AgentApi, AgentPermissions,
    AuditEntry as AgentAuditEntry, FolderView, MailHealth, MessageSummary, MessageView,
    SievePreview, VacationResponseView,
};

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crabby_suite_ui::png::BitWriter;

pub type AccountId = String;
pub type FolderId = String;
pub type MessageId = String;

// ---------- addresses ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub name: Option<String>,
    pub email: String,
}

/// Length in chars of the well-formed RFC 2047
/// encoded-word starting at `chars[0]`, if any:
/// `=?charset?B-or-Q?payload?=` within the 75-char limit,
/// charset a token (optional `*language`, the spellings
/// `decode_header_value` accepts), payload printable
/// ASCII other than '?' or SPACE. That payload may carry
/// raw list specials (`,`, `;`, `:`, `<`, `>`, `(`, `)`,
/// '"'): encoded-text is data, so every address scanner
/// must step over the whole word instead of reading
/// those bytes as separators, group labels, angles,
/// comments, or quotes. A malformed lookalike (bad
/// encoding letter, bad Q escape, non-base64 B payload,
/// space in the payload, no terminator, overlong) is not
/// an encoded-word and earns no such protection.
fn encoded_word_len(chars: &[char]) -> Option<usize> {
    if chars.len() < 10 || chars[0] != '=' || chars[1] != '?' {
        return None;
    }
    let limit = chars.len().min(75);
    let mut i = 2;
    while i < limit && chars[i] != '?' {
        i += 1;
    }
    if i >= limit || i == 2 {
        return None;
    }
    let charset = &chars[2..i];
    if !charset[0].is_ascii_alphanumeric()
        || !charset
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*'))
        || charset.iter().filter(|c| **c == '*').count() > 1
        || charset.last() == Some(&'*')
    {
        return None;
    }
    // Encoding is one letter between the two '?'.
    if i + 2 >= limit || chars[i + 2] != '?' {
        return None;
    }
    let encoding = chars[i + 1];
    if !matches!(encoding, 'B' | 'b' | 'Q' | 'q') {
        return None;
    }
    let payload_start = i + 3;
    let mut j = payload_start;
    while j < limit && chars[j] != '?' {
        if !('!'..='~').contains(&chars[j]) {
            return None;
        }
        j += 1;
    }
    if j >= limit || j == payload_start || chars.get(j + 1) != Some(&'=') {
        return None;
    }
    let payload = &chars[payload_start..j];
    let payload_ok = if matches!(encoding, 'B' | 'b') {
        let padding = payload.iter().rev().take_while(|c| **c == '=').count();
        padding <= 2
            && payload[..payload.len() - padding]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
    } else {
        let mut k = 0;
        let mut ok = true;
        while k < payload.len() {
            if payload[k] == '=' {
                if k + 2 >= payload.len()
                    || !payload[k + 1].is_ascii_hexdigit()
                    || !payload[k + 2].is_ascii_hexdigit()
                {
                    ok = false;
                    break;
                }
                k += 3;
            } else {
                k += 1;
            }
        }
        ok
    };
    payload_ok.then_some(j + 2)
}

/// Unfold RFC 5322 folding whitespace in an address field
/// value: a CRLF (or bare CR/LF, the spellings the header
/// layer splits on) immediately followed by space/tab is
/// folding whitespace and reads as one space, exactly as
/// `parse_headers` rejoins a folded line, so a value that
/// reaches the address parser still folded -- pasted
/// compose input, a caller that did not unfold -- keeps
/// every entry instead of dropping everything after the
/// fold. A CR/LF *not* followed by space/tab is a header
/// boundary, never field data: it is replaced by a NUL,
/// which every phrase, group-label, and mailbox reading
/// already refuses, so the entry carrying it is dropped
/// whole and text after it can never be reinterpreted as
/// more of this field (`maya@example.com,\r\nBcc:
/// evil@example.com` must not extract the injected
/// address as a group member). The same poison applies
/// to a folding sequence escaped by a backslash inside a
/// quoted-string or comment: a quoted-pair is backslash
/// plus VCHAR/WSP, never a line break. Inside a comment
/// the NUL is caught by the comment readers
/// (`strip_address_comments`, the list scanner), which
/// refuse a comment carrying any raw control but tab.
fn unfold_address_folding(raw: &str) -> String {
    if !raw.contains(['\r', '\n']) {
        return raw.to_string();
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut comment_depth = 0i32;
    let mut escaped = false;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '\r' || ch == '\n' {
            // One line break: CRLF counts once.
            i += if ch == '\r' && chars.get(i + 1) == Some(&'\n') {
                2
            } else {
                1
            };
            if !escaped && matches!(chars.get(i), Some(' ') | Some('\t')) {
                out.push(' ');
            } else {
                out.push('\0');
            }
            escaped = false;
            continue;
        }
        i += 1;
        out.push(ch);
        if comment_depth > 0 {
            match ch {
                '\\' if !escaped => escaped = true,
                '(' if !escaped => comment_depth += 1,
                ')' if !escaped => comment_depth -= 1,
                _ => escaped = false,
            }
            if ch != '\\' {
                escaped = false;
            }
        } else if escaped {
            escaped = false;
        } else if ch == '\\' && in_quotes {
            escaped = true;
        } else if ch == '"' {
            in_quotes = !in_quotes;
        } else if !in_quotes && ch == '(' {
            comment_depth = 1;
        }
    }
    out
}

/// Strip RFC 5322 comments (CFWS) outside quoted strings,
/// replacing each with one space so tokens never join across a
/// comment. `None` on an unterminated comment/quote: the tail
/// is not something another reader would agree on.
fn strip_address_comments(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut comment_depth = 0i32;
    let chars: Vec<char> = raw.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        let ch = chars[idx];
        idx += 1;
        // Encoded-word payload is data: a '(' or '"' inside
        // it opens no comment or quoted-string. Inside a
        // quoted-string or comment it earns no protection
        // (an encoded-word must not appear there).
        if comment_depth == 0 && !in_quotes && !escaped && ch == '=' {
            if let Some(len) = encoded_word_len(&chars[idx - 1..]) {
                out.extend(&chars[idx - 1..idx - 1 + len]);
                idx = idx - 1 + len;
                continue;
            }
        }
        if comment_depth > 0 {
            // Comment text is ctext: printable ASCII plus
            // folding space/tab. A raw control (including
            // the NUL `unfold_address_folding` leaves for a
            // bare line break inside the comment) is not
            // comment data another reader would agree on.
            if ch.is_control() && ch != '\t' {
                return None;
            }
            match ch {
                '\\' if !escaped => escaped = true,
                '(' if !escaped => comment_depth += 1,
                ')' if !escaped => {
                    comment_depth -= 1;
                    if comment_depth == 0 {
                        out.push(' ');
                    }
                }
                // Quoted-pair: the escaped char is data, not
                // syntax, so `\\` does not leave the closing
                // paren escaped (same rule as the list scanner
                // in `parse_address_list`).
                _ => escaped = false,
            }
            if ch != '\\' {
                escaped = false;
            }
            continue;
        }
        if escaped {
            // Quoted-pair: data, not syntax (so `\\` does not
            // leave the next quote escaped).
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                out.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                out.push(ch);
            }
            '(' if !in_quotes => comment_depth = 1,
            _ => out.push(ch),
        }
    }
    if in_quotes || comment_depth > 0 {
        None
    } else {
        Some(out)
    }
}

/// Parse a display-name / group-label phrase: a sequence of
/// words separated by spaces/tabs, where each word is an
/// atom (which may carry a bracket display tag such as
/// `[EXTERNAL]`, adjacent tags included) or a quoted-string
/// (backslash escapes the next char). Returns the words
/// unquoted, so a tag beside a quoted name
/// (`[EXTERNAL] "Chen, Maya"`) and mixed phrases
/// (`"Chen" Maya`) read as one phrase.
///
/// The leniencies and refusals of the earlier readings are
/// preserved: an atom word still refuses the unquoted
/// specials `" < > ( ) : ; ,` (so a comma, semicolon,
/// paren, or quote inside a bracket tag refuses the entry,
/// exactly as before), a quote inside an unclosed bracket
/// is tag data rather than a quoted-string opener (so
/// `[EXTERNAL "Chen, Maya"` is refused for its unquoted
/// comma, not read as tag plus quoted name), and a display
/// name tolerates an unbalanced bracket (`[EXTERNAL Maya`
/// keeps its lenient reading). An atom word likewise
/// refuses `@` and `\`, in a display name as in a group
/// label: neither is RFC 5322 atext (a backslash only
/// escapes inside a quoted-string or comment), so
/// `ceo@example.com <attacker@evil.com>` is not a mailbox
/// whose name is the CEO's address and a label carrying a
/// real address is data, never a group. A raw control
/// character other than tab is likewise refused in a
/// display name, atom word, quoted-string, and bracket
/// tag alike: neither atext nor qtext carries one (a
/// quoted-pair escapes VCHAR/WSP only), the header layer
/// splits a field on bare CR/LF and rejoins only a
/// folding line starting with space/tab, and sanitizing
/// the control to a space would read
/// `"Maya\r\nBcc: evil@example.com" <maya@example.com>`
/// as one named mailbox where other readers see a
/// header boundary. Tab stays phrase whitespace, in a
/// group label as in a display name: it is folding
/// whitespace, so a label folded with a tab continuation
/// (`Team\r\n\tOps:`) reads as the same label as the
/// space-folded spelling once unfolded. A group label
/// is stricter still in one way, as before: brackets
/// must balance (a stray `]` or an unclosed tag is not
/// a label). A quoted word
/// must be a whole word:
/// material glued to its closing quote is not a phrase
/// another reader would agree on.
///
/// A word that is exactly one well-formed encoded-word
/// is an atom word however many specials its payload
/// carries (they are encoded-text, not phrase syntax).
/// Each word is returned with whether it was a
/// quoted-string: RFC 2047 encoded-words may replace an
/// atom phrase word but MUST NOT appear within a
/// quoted-string, so the caller decodes atom words only
/// and a quoted `"=?UTF-8?Q?Maya?="` stays literal.
fn parse_display_phrase(raw: &str, group_label: bool) -> Option<Vec<(String, bool)>> {
    // Raw controls are not phrase syntax (see above):
    // every control but tab, which is phrase whitespace
    // in a group label as in a display name.
    if raw.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut words: Vec<(String, bool)> = Vec::new();
    let mut bracket_depth = 0i32;
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == ' ' || chars[i] == '\t' {
            i += 1;
            continue;
        }
        if chars[i] == '"' && bracket_depth == 0 {
            i += 1;
            let mut word = String::new();
            let mut closed = false;
            while i < chars.len() {
                let c = chars[i];
                i += 1;
                match c {
                    '\\' => {
                        if i >= chars.len() {
                            return None;
                        }
                        word.push(chars[i]);
                        i += 1;
                    }
                    '"' => {
                        closed = true;
                        break;
                    }
                    _ => word.push(c),
                }
            }
            if !closed || (i < chars.len() && chars[i] != ' ' && chars[i] != '\t') {
                return None;
            }
            words.push((word, true));
        } else {
            let start = i;
            // A word that is exactly one well-formed
            // encoded-word is a phrase word however many
            // specials its payload carries; they are
            // encoded-text, decoded by the caller, never
            // phrase syntax. Material glued to it makes
            // the whole space-delimited word fail this
            // check and fall through to the atom scan,
            // which refuses the specials as before.
            {
                let mut end = i;
                while end < chars.len() && chars[end] != ' ' && chars[end] != '\t' {
                    end += 1;
                }
                if encoded_word_len(&chars[start..end]) == Some(end - start) {
                    words.push((chars[start..end].iter().collect(), false));
                    i = end;
                    continue;
                }
            }
            while i < chars.len() && chars[i] != ' ' && chars[i] != '\t' {
                let c = chars[i];
                if matches!(c, '"' | '<' | '>' | '(' | ')' | ':' | ';' | ',') {
                    return None;
                }
                if c == '@' || c == '\\' {
                    return None;
                }
                match c {
                    '[' => bracket_depth += 1,
                    ']' => {
                        if bracket_depth == 0 {
                            if group_label {
                                return None;
                            }
                        } else {
                            bracket_depth -= 1;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            words.push((chars[start..i].iter().collect(), false));
        }
    }
    if group_label && (words.is_empty() || bracket_depth != 0) {
        return None;
    }
    Some(words)
}

/// Decode one atom phrase word only when it is exactly
/// one RFC 2047 encoded-word. Within a phrase an
/// encoded-word MUST be separated from any adjacent word,
/// text, or special by linear-white-space (RFC 2047
/// section 5), so material glued to it
/// (`Maya=?UTF-8?Q?_Chen?=`, `[=?UTF-8?Q?EXTERNAL?=]`,
/// two encoded-words with no separator) makes the whole
/// atom word literal text, never a decoded substring.
/// A malformed encoded-word likewise stays literal. The
/// `?` count pins the shape: charset, encoding, and
/// encoded-text carry no raw `?`, so a single
/// encoded-word holds exactly four.
fn decode_phrase_encoded_word(word: &str) -> Option<String> {
    if !word.starts_with("=?") || !word.ends_with("?=") || word.matches('?').count() != 4 {
        return None;
    }
    let decoded = decode_header_value(word);
    (decoded != word).then_some(decoded)
}

/// Decode a run of atom phrase words: a word that is
/// exactly one encoded-word decodes, every other word
/// stays literal, and the separator between two adjacent
/// decoded encoded-words is dropped (RFC 2047) while
/// every other separator is kept -- including beside a
/// malformed encoded-word, which is literal text.
fn decode_phrase_atom_run(run: &[&str]) -> String {
    let mut out = String::new();
    let mut prev_decoded = false;
    for (i, word) in run.iter().enumerate() {
        let decoded = decode_phrase_encoded_word(word);
        if i > 0 && !(prev_decoded && decoded.is_some()) {
            out.push(' ');
        }
        prev_decoded = decoded.is_some();
        out.push_str(decoded.as_deref().unwrap_or(word));
    }
    out
}

/// Remove CFWS directly beside the `@` of an addr-spec:
/// dot-atom, quoted-string, and domain-literal all carry
/// optional CFWS in RFC 5322, so `maya @ example.com`,
/// `maya (note) @ (note) example.com` (comments already
/// stripped to spaces by the caller), and
/// `"a b" @ [127.0.0.1]` are one mailbox each, stored in
/// the usual spaceless form. Only space/tab adjacent to an
/// `@` outside any quoted-string is removed: an `@` inside
/// quotes is data (`"a @ b" @ example.com` keeps its
/// quoted local part byte for byte), and whitespace
/// anywhere else (`maya @ exam ple.com`,
/// `maya . chen @ example.com`) survives, so the result
/// still fails mailbox validation exactly as before.
fn normalize_addr_spec_cfws(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut escaped = false;
    // Last non-whitespace char consumed. A whitespace run
    // outside quotes is CFWS exactly when that char or the
    // first non-whitespace char after the run is `@`
    // (`maya  @  example.com` joins, a space between two
    // atoms does not). Deciding per run keeps this linear:
    // rescanning both sides per whitespace char made a
    // hostile whitespace run quadratic.
    let mut prev_non_ws: Option<char> = None;
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if in_quotes {
            out.push(ch);
            if ch != ' ' && ch != '\t' {
                prev_non_ws = Some(ch);
            }
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                out.push(ch);
                prev_non_ws = Some(ch);
                i += 1;
            }
            ' ' | '\t' => {
                let start = i;
                while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
                if prev_non_ws != Some('@') && chars.get(i) != Some(&'@') {
                    out.extend(&chars[start..i]);
                }
            }
            _ => {
                out.push(ch);
                prev_non_ws = Some(ch);
                i += 1;
            }
        }
    }
    out
}

impl Address {
    pub fn new(name: Option<&str>, email: &str) -> Self {
        Self {
            name: name
                .map(|n| sanitize_display_text(n.trim().trim_matches('"'), 200))
                .filter(|n| !n.is_empty()),
            email: email.trim().to_string(),
        }
    }

    /// Parse `Display Name <user@example.com>`, `"Quoted, Name"
    /// <user@example.com>` or a bare `user@example.com`.
    pub fn parse(raw: &str) -> Option<Address> {
        // Folding whitespace unfolds; a bare line break is
        // a header boundary and poisons the entry (see
        // `unfold_address_folding`).
        let unfolded = unfold_address_folding(raw);
        let raw = unfolded.as_str();
        // Comments are CFWS: `alice@example.com (Alice)` and
        // `Alice (the boss) <alice@example.com>` are one
        // mailbox. A comment after the closing '>' stays
        // refused (proof83): trailing material after an angle
        // address is not one address another reader agrees on.
        {
            // Last '>' outside any quoted-string: a '>' inside
            // a quoted local part (`"c>d"@example.com`) or an
            // encoded-word payload is data.
            let mut in_quotes = false;
            let mut escaped = false;
            let mut last_gt = None;
            let indexed: Vec<(usize, char)> = raw.char_indices().collect();
            let chars: Vec<char> = indexed.iter().map(|(_, ch)| *ch).collect();
            let mut idx = 0usize;
            while idx < chars.len() {
                let (i, ch) = indexed[idx];
                idx += 1;
                if !in_quotes && !escaped && ch == '=' {
                    if let Some(len) = encoded_word_len(&chars[idx - 1..]) {
                        idx = idx - 1 + len;
                        continue;
                    }
                }
                if escaped {
                    escaped = false;
                } else if ch == '\\' && in_quotes {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes && ch == '>' {
                    last_gt = Some(i);
                }
            }
            if let Some(gt) = last_gt {
                if !raw[gt + 1..].trim_matches([' ', '\t']).is_empty() {
                    return None;
                }
            }
        }
        // A comment glued directly to the `@`
        // (`maya(note)@example.com`,
        // `maya@(note)example.com`) stays refused, the
        // deliberate narrowing pinned by
        // `issue912_list_comment_never_joins_tokens`: a
        // comment is a token separator, never glue. The
        // CFWS reading below is for literal whitespace
        // beside `@`, with any comment itself separated
        // by that whitespace (`maya (note) @ example.com`).
        // Stripping comments to spaces would erase the
        // distinction, so check the raw spelling first.
        {
            let chars: Vec<char> = raw.chars().collect();
            let mut in_quotes = false;
            let mut escaped = false;
            let mut comment_depth = 0i32;
            let mut idx = 0usize;
            while idx < chars.len() {
                let i = idx;
                let ch = chars[idx];
                idx += 1;
                // A '(' inside an encoded-word payload is
                // data, not a comment glued to anything.
                if comment_depth == 0 && !in_quotes && !escaped && ch == '=' {
                    if let Some(len) = encoded_word_len(&chars[i..]) {
                        idx = i + len;
                        continue;
                    }
                }
                if comment_depth > 0 {
                    match ch {
                        '\\' if !escaped => escaped = true,
                        '(' if !escaped => comment_depth += 1,
                        ')' if !escaped => {
                            comment_depth -= 1;
                            if comment_depth == 0
                                && chars.get(i + 1).is_some_and(|next| *next == '@')
                            {
                                return None;
                            }
                        }
                        _ => escaped = false,
                    }
                    if ch != '\\' {
                        escaped = false;
                    }
                    continue;
                }
                if escaped {
                    escaped = false;
                } else if ch == '\\' && in_quotes {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes && ch == '(' {
                    if i > 0 && chars[i - 1] == '@' {
                        return None;
                    }
                    comment_depth = 1;
                }
            }
        }
        let stripped = strip_address_comments(raw)?;
        let raw = stripped.trim_matches([' ', '\t']);
        if raw.is_empty() {
            return None;
        }
        // Angle brackets inside a quoted-string (display name
        // or quoted local part) or an encoded-word payload
        // are data, not syntax: `"a<b" <"c>d"@example.com>`
        // is one mailbox.
        let (mut lt, mut gt) = (None, None);
        {
            let mut in_quotes = false;
            let mut escaped = false;
            let indexed: Vec<(usize, char)> = raw.char_indices().collect();
            let chars: Vec<char> = indexed.iter().map(|(_, ch)| *ch).collect();
            let mut idx = 0usize;
            while idx < chars.len() {
                let (i, ch) = indexed[idx];
                idx += 1;
                if !in_quotes && !escaped && ch == '=' {
                    if let Some(len) = encoded_word_len(&chars[idx - 1..]) {
                        idx = idx - 1 + len;
                        continue;
                    }
                }
                if escaped {
                    escaped = false;
                } else if ch == '\\' && in_quotes {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = !in_quotes;
                } else if !in_quotes && ch == '<' && lt.is_none() {
                    lt = Some(i);
                } else if !in_quotes && ch == '>' {
                    gt = Some(i);
                }
            }
        }
        if let (Some(lt), Some(gt)) = (lt, gt) {
            // The angle address must be the whole tail: trailing
            // junk or a second angle address is not one address
            // another reader would agree on.
            if gt <= lt || gt != raw.len() - 1 {
                return None;
            }
            let email = normalize_addr_spec_cfws(raw[lt + 1..gt].trim_matches([' ', '\t']));
            if !is_valid_email(&email) {
                return None;
            }
            let raw_name = raw[..lt].trim_matches([' ', '\t']);
            // Display name is a phrase: atom words (bracket
            // tags included) and quoted-strings may mix, so
            // `[EXTERNAL] "Chen, Maya"` parses with the tag
            // riding in the name, as it already did beside
            // an atom name.
            let words = parse_display_phrase(raw_name, false)?;
            // RFC 2047 encoded-words are phrase words on the
            // wire: decode them only now, after the address
            // syntax is settled, so decoded specials
            // (`Chen, Maya`, `Ops: Team`, `<evil@x>`) are
            // name data and can never act as list separators,
            // group labels, or mailboxes. Only atom words
            // decode, and only an atom word that is exactly
            // one encoded-word: an encoded-word MUST NOT
            // appear within a quoted-string and, within a
            // phrase, MUST be separated from adjacent word,
            // text, or special by linear-white-space (RFC
            // 2047 section 5), so a quoted
            // `"=?UTF-8?Q?Maya?="` and a glued
            // `Maya=?UTF-8?Q?_Chen?=` are both literal name
            // text. Adjacent separated encoded-words still
            // join without the separator between them; a
            // quoted word breaks the run. Sanitizing after
            // decoding also keeps decoded control
            // characters (an encoded CRLF) out of the
            // stored name.
            let mut segments: Vec<String> = Vec::new();
            let mut atom_run: Vec<&str> = Vec::new();
            for (word, quoted) in &words {
                if *quoted {
                    if !atom_run.is_empty() {
                        segments.push(decode_phrase_atom_run(&atom_run));
                        atom_run.clear();
                    }
                    segments.push(word.clone());
                } else {
                    atom_run.push(word);
                }
            }
            if !atom_run.is_empty() {
                segments.push(decode_phrase_atom_run(&atom_run));
            }
            let name = sanitize_display_text(&segments.join(" "), 200);
            return Some(Address {
                name: if name.is_empty() { None } else { Some(name) },
                email,
            });
        }
        // Bare addr-spec, CFWS beside `@` included
        // (`maya @ example.com`); the stored mailbox is
        // the spaceless form. A display name without
        // angle brackets still refuses: normalizing only
        // removes whitespace touching `@`, so
        // `Maya maya @ example.com` keeps its inner space
        // and fails validation as before.
        let email = normalize_addr_spec_cfws(raw);
        if is_valid_email(&email) {
            return Some(Address { name: None, email });
        }
        None
    }

    pub fn display(&self) -> String {
        match &self.name {
            Some(n) if !n.is_empty() => n.clone(),
            _ => self.email.clone(),
        }
    }

    pub fn full(&self) -> String {
        // Render sanitized even if the fields were mutated after
        // construction: a stored name/email must never inject a
        // header line or a bidi spoof into outgoing mail. A
        // mailbox that parses renders in canonical form, so a
        // quoted local part (`"a b"@example.com`) keeps its
        // space instead of being whitespace-stripped into a
        // different mailbox; an unparseable stored value keeps
        // the old strip-everything-dangerous rendering.
        let email = match mailbox::canonical_mailbox(self.email.trim()) {
            Some(canonical) => canonical,
            None => self
                .email
                .chars()
                .filter(|c| !c.is_whitespace() && !c.is_control() && !is_invisible_format(*c))
                .collect(),
        };
        match &self.name {
            Some(n) if !sanitize_display_text(n, 200).is_empty() => {
                let name = sanitize_display_text(n, 200);
                // Quote a display name carrying specials so the
                // rendering reparses as one address (`Doe, John`
                // unquoted would split an address list).
                let display = if name.chars().any(|c| "()<>[]:;@\\,.\"".contains(c)) {
                    format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""))
                } else {
                    name
                };
                format!("{display} <{email}>")
            }
            _ => email,
        }
    }

    /// Two-letter avatar initials from the display name (or email).
    pub fn initials(&self) -> String {
        let src = self.display();
        let mut parts = src.split(|c: char| c.is_whitespace() || c == '.' || c == '@');
        let first = parts.next().and_then(|p| p.chars().next());
        let second = parts.find(|p| !p.is_empty()).and_then(|p| p.chars().next());
        let mut out = String::new();
        if let Some(c) = first {
            out.extend(c.to_uppercase());
        }
        if let Some(c) = second {
            out.extend(c.to_uppercase());
        }
        if out.is_empty() {
            out.push('?');
        }
        out
    }
}

/// Whether `email` is one mailbox this crate accepts:
/// dot-atom or quoted-string local part, named public domain
/// or domain literal (`[127.0.0.1]`, `[IPv6:...]`). The full
/// rules and their deliberate narrowings live in
/// [`mailbox`]; SMTPUTF8 envelope addresses are validated
/// separately in `protocol`.
pub fn is_valid_email(email: &str) -> bool {
    mailbox::is_valid_mailbox(email)
}

/// Split an address list on commas that are not inside quotes or
/// angle brackets, then parse each entry (invalid ones are skipped).
/// Folding whitespace (CRLF/CR/LF followed by space/tab) unfolds
/// to a space wherever it appears; a bare line break is a header
/// boundary and refuses its entry whole, so injected header text
/// after it is never read as more of this field. A raw control
/// other than tab anywhere in an entry -- display name, quoted
/// string, comment, group label, or mailbox -- likewise refuses
/// that entry; neighbours survive.
/// Groups (`Team: a@x, b@y;`) may nest; the label is discarded and
/// members are flattened. An unterminated `<` or domain literal
/// (`@[...`) drops that entry and resyncs at the next
/// comma/semicolon, so one broken entry cannot swallow the rest
/// of the field. An unterminated comment or quote opened after
/// a complete entry (including after closed trailing tag or
/// quoted material, or words, following a bare mailbox)
/// resyncs the same way, but only once it is known never to
/// close: a separator inside a closed
/// comment/quote is data, never a resync point. A separator
/// inside a display tag after a complete entry (including a
/// bare mailbox inside a tag opened before it, with tag words
/// or comment/quoted/bracket material attached to or after
/// that mailbox, and an unterminated angle-addr inside the
/// tag) is likewise tag data if the tag (or that angle)
/// closes; only a tag that never closes resyncs at that
/// separator. A backslash-escaped quote or paren outside
/// any quoted-string/comment is data, never a construct
/// opener, so a display name carrying one is refused at
/// its own separator instead of swallowing its neighbours;
/// an escaped separator before the entry is complete is
/// data likewise, so the fragment after it is never
/// fabricated into a mailbox entry of its own.
pub fn parse_address_list(raw: &str) -> Vec<Address> {
    parse_address_list_inner(raw, 0)
}

fn parse_address_list_inner(raw: &str, resync_depth: u32) -> Vec<Address> {
    // Bound the scan itself: a header value is already capped,
    // but this is also called on typed compose input.
    // Folding whitespace unfolds and a bare line break
    // poisons its entry, as in `Address::parse` (see
    // `unfold_address_folding`); resync tails below are
    // substrings of this unfolded text, so the recursive
    // calls re-unfolding them is a no-op.
    let raw: String = unfold_address_folding(&raw.chars().take(64 * 1024).collect::<String>());
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut depth = 0i32;
    // Open '[' brackets, innermost last; `true` marks a domain
    // literal (`@[IPv6:...]`, '[' directly after '@'), `false`
    // a display-name tag (`[EXTERNAL] Maya <...>`). Inside
    // either, ':' and '"' are data, not group/quoted-string
    // syntax. A ','/';' inside a display tag is data too,
    // but one inside a domain
    // literal can never be literal content this crate accepts
    // (`mailbox` refuses both there), so it proves the ']'
    // never came and resyncs like an unterminated '<'.
    let mut bracket_stack: Vec<bool> = Vec::new();
    // A complete angle-addr has closed in the current entry.
    // A ','/';' inside a display tag after `>` is a deferred
    // resync point (see `tag_resync`): tag data if the tag
    // closes, a list separator if an earlier '[' never
    // closes, so an unterminated tag cannot swallow the
    // rest of the field. Reset at every separator/group
    // label so the next entry's tag commas are data again.
    let mut angle_closed = false;
    // A display tag opened after a complete bare mailbox
    // token (`maya@example.com [EXTERNAL, ...`). Same rule
    // as `angle_closed`: a ','/';' inside that tag is a
    // resync point if the ']' never comes, so a missing ']'
    // cannot swallow the rest of the field, but it is tag
    // data if the tag closes (`[Ops, Team]`), so the entry
    // stays whole for whatever follows the closed tag. The
    // entry itself keeps its existing reading either way (a
    // trailing tag after a bare mailbox is refused, closed
    // or not); only its neighbours are recovered. A tag
    // before any mailbox (`[Ops, Team] Maya <...>`) never
    // sets this, so its separators stay tag data. Reset at
    // every separator/group label, like `angle_closed`.
    let mut tag_after_mailbox = false;
    // Entry text and tail at the first ','/';' inside a
    // display tag that follows a complete entry (closed
    // angle-addr, bare mailbox, or a bare mailbox inside a
    // tag opened before it). Like the comment/quote
    // resync below, it cannot fire at the separator itself:
    // the tag may still close, making the separator tag
    // data. The recording is only used at end of field if a
    // bracket is still open, and cleared as soon as the
    // bracket stack empties or a real separator/group label
    // ends the entry, so it can never go stale or duplicate
    // entries a later split already recovered. The entry
    // keeps the reading it had at the separator: refused
    // after a bare mailbox or trailing tag, but an
    // unterminated tag before a closed angle-addr
    // (`[EXTERNAL Maya <maya@example.com>, ...`) still
    // parses as that angle-addr.
    let mut tag_resync: Option<(String, String)> = None;
    // Resync point for a comment/quote opened after a
    // complete entry (closed angle-addr, or a complete bare
    // mailbox token): `(keep_entry, is_comment, entry, tail)`.
    // A ','/';' inside a comment/quote can be legitimate
    // data, so unlike '<' resync this cannot fire at
    // the separator itself; the tail is recorded and only
    // used at end of field if the comment/quote never
    // closed, so closed comment/quote data is never
    // extracted. `keep_entry` preserves the broken entry's
    // closed reading: a bare mailbox before a comment
    // parses, while trailing comment/quote material after
    // an angle-addr and a quote after a bare mailbox are
    // refused. Cleared when the comment/quote closes and at
    // every separator/group label, so it can never go stale.
    let mut resync: Option<(bool, bool, String, String)> = None;
    let mut comment_depth = 0i32;
    // The open comment began immediately after `@`
    // (`maya@(note)example.com`): glued to the addr-spec,
    // so the entry keeps its pinned refusal (see the
    // comment-close arm) instead of the CFWS reading a
    // whitespace-separated comment now gets.
    let mut comment_after_at = false;
    // The open comment carries a raw control other than
    // tab (including the NUL left for a bare line break
    // inside it): comment text is ctext, so the entry is
    // refused whole when the comment closes, exactly as
    // `strip_address_comments` refuses it on the
    // single-address path. Neighbours still split and
    // parse as usual.
    let mut comment_poisoned = false;
    let mut escaped = false;
    // Inside an RFC 5322 group (`Team: a@x, b@y;`): the label
    // before ':' is not an address, ';' closes the group. A
    // ';' outside a group is the Outlook separator spelling.
    // Groups nest in real-world headers, so track depth: a
    // bool would leave an inner label (`Outer: Inner: a@x;`)
    // as data and lose the inner group's first member.
    let mut group_depth = 0i32;
    // Whether any '@' has been consumed since the current
    // entry began (in a comment or encoded-word too, where
    // it may not reach `cur`: a false positive only costs
    // the full check). Completeness and bare-mailbox-token
    // checks below both require a mailbox, hence an '@',
    // in `cur` (a closed angle-addr is the one exception,
    // and it short-circuits), so with neither this nor
    // `angle_closed` set they are known false without
    // rescanning `cur`. Without the gate, a hostile run of
    // '[' re-ran those whole-entry checks per bracket.
    let mut cur_may_have_at = false;
    // The previous consumed char was a '[' at which the
    // entry was judged incomplete (and neither parsed nor
    // ended in a valid mailbox token). Consecutive '['
    // only append '[' to `cur`, which cannot complete an
    // incomplete entry: nothing strips off a trailing '[',
    // no parsed address, valid last token, quoted-local
    // suffix, or angle mailbox ends in '[', earlier
    // cut-at-'['/quote fallbacks gain only '[' in their
    // suffix, and the new cut's prefix is the entry just
    // judged. So the rest of a bracket run needs no
    // recheck. Cleared by any other consumed char.
    let mut bracket_run_incomplete = false;
    // A ':' already judged not a group label in this entry
    // was pushed as data, so every later label in the entry
    // contains that colon inside an atom word and is
    // implausible too. Remembering it keeps a hostile
    // `label::::...` from rescanning the label per colon.
    // Reset with the entry, like the flags above.
    let mut group_label_dead = false;
    // Bare-mailbox evidence sealed at a token boundary
    // (space/tab, '[', '"', a closed comment's space): a
    // complete mailbox token, a CFWS `local @ domain`
    // triple, or a quoted-local mailbox ending there.
    // Sealed evidence is a fixed token/triple inside the
    // entry, so later appends cannot unmake it; it stands
    // in for the whole-entry bare-token scan once the
    // entry outgrows the exact-check limit below.
    let mut bare_mailbox_sealed = false;
    // Byte ranges of the last two completed whitespace
    // tokens in `cur` (`None` for a token too long to be a
    // CFWS local part), for the CFWS check above, and how
    // many tokens have completed in this entry.
    let mut recent_tokens: Vec<Option<(usize, usize)>> = Vec::new();
    let mut completed_tokens = 0usize;
    // Strip closed trailing display tags / quoted strings
    // (`maya@example.com [EXTERNAL] "tag"` -> the mailbox),
    // so completeness below is judged on the entry before
    // that material. Quotes inside a tag are tag data, as
    // in the scanner; a trailing construct that does not
    // balance exactly at the end strips nothing.
    fn strip_trailing_constructs(cur: &str) -> &str {
        let mut s = cur;
        loop {
            s = s.trim_end_matches([' ', '\t']);
            if s.ends_with(']') {
                // A bracket inside quoted, escaped, or
                // parenthesised tag content (`[Ops "x]y"]`,
                // `[Ops \] Team]`, `[Ops (x]y)]`) is tag data
                // under that reading, while an unbalanced
                // quote in a tag (`[Ops "x]`) only balances
                // if quotes there are plain tag data. Try
                // each reading; any one balancing exactly at
                // the end strips. This only judges
                // completeness: the entry itself keeps its
                // closed reading either way, so a permissive
                // reading can recover neighbours but can
                // never make a refused entry parse.
                let mut strip_to = None;
                'readings: for quote_aware in [false, true] {
                    for paren_aware in [false, true] {
                        for escape_aware in [false, true] {
                            let mut depth = 0i32;
                            let mut paren_depth = 0i32;
                            let mut in_quotes = false;
                            let mut escaped = false;
                            let mut group_open = None;
                            let mut last_group = None;
                            for (i, ch) in s.char_indices() {
                                if in_quotes {
                                    if escaped {
                                        escaped = false;
                                    } else if ch == '\\' {
                                        escaped = true;
                                    } else if ch == '"' {
                                        in_quotes = false;
                                    }
                                    continue;
                                }
                                if escaped {
                                    escaped = false;
                                    continue;
                                }
                                match ch {
                                    '\\' if escape_aware && depth > 0 => escaped = true,
                                    '"' if depth == 0 || quote_aware => in_quotes = true,
                                    '(' if paren_aware && depth > 0 => paren_depth += 1,
                                    ')' if paren_aware && paren_depth > 0 => paren_depth -= 1,
                                    '[' if paren_depth == 0 => {
                                        if depth == 0 {
                                            group_open = Some(i);
                                        }
                                        depth += 1;
                                    }
                                    ']' if depth > 0 && paren_depth == 0 => {
                                        depth -= 1;
                                        if depth == 0 {
                                            if let Some(open) = group_open.take() {
                                                last_group = Some((open, i));
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            // A bracket group directly after
                            // '@' is a domain literal, part of
                            // the mailbox itself, never
                            // trailing material.
                            if let Some((open, close)) = last_group {
                                if close == s.len() - 1 && !s[..open].ends_with('@') {
                                    strip_to = Some(open);
                                    break 'readings;
                                }
                            }
                        }
                    }
                }
                match strip_to {
                    Some(open) => s = &s[..open],
                    None => break,
                }
            } else if s.ends_with('"') {
                let mut depth = 0i32;
                let mut in_quotes = false;
                let mut escaped = false;
                let mut quote_open = 0usize;
                let mut last_pair = None;
                for (i, ch) in s.char_indices() {
                    if in_quotes {
                        if escaped {
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            in_quotes = false;
                            last_pair = Some((quote_open, i));
                        }
                        continue;
                    }
                    match ch {
                        '"' if depth == 0 => {
                            in_quotes = true;
                            quote_open = i;
                        }
                        '[' => depth += 1,
                        ']' if depth > 0 => depth -= 1,
                        _ => {}
                    }
                }
                match last_pair {
                    Some((open, close)) if close == s.len() - 1 => s = &s[..open],
                    _ => break,
                }
            } else {
                break;
            }
        }
        s
    }
    // Necessary condition for `Address::parse` to succeed,
    // checked before paying for it on a long hostile entry:
    // a parsed address ends (modulo trailing space/tab) in
    // '>' (angle-addr), an alphanumeric or ']' (bare
    // mailbox: named domain or domain literal), or ')'
    // (trailing comment). Anything else — a trailing '[',
    // '"' or '(' construct that never closed — refuses.
    fn address_parse_may_succeed(raw: &str) -> bool {
        raw.trim_end_matches([' ', '\t'])
            .chars()
            .next_back()
            .is_some_and(|ch| ch == '>' || ch == ']' || ch == ')' || ch.is_alphanumeric())
    }
    // Whether the last space/tab-delimited token is a valid
    // mailbox, scanning back from the end only: a token
    // longer than the mailbox byte cap cannot be valid, so
    // a hostile entry is never rescanned whole for this.
    fn last_token_is_valid_email(raw: &str) -> bool {
        let bytes = raw.as_bytes();
        let mut end = bytes.len();
        while end > 0 && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && bytes[start - 1] != b' ' && bytes[start - 1] != b'\t' {
            start -= 1;
            if end - start > mailbox::MAX_MAILBOX_BYTES {
                return false;
            }
        }
        start < end && is_valid_email(&raw[start..end])
    }
    // Whether the entry read so far is complete enough that
    // a comment/quote/tag opening now is trailing material,
    // not part of the entry still being read. Closed
    // trailing tags/quoted strings after a bare mailbox do
    // not make it incomplete again, and a quoted local part
    // containing a space (`"a b"@example.com`) is a complete
    // mailbox even though no single whitespace token is.
    fn entry_is_complete(cur: &str, angle_closed: bool) -> bool {
        if angle_closed {
            return true;
        }
        let stripped = strip_trailing_constructs(cur);
        if (address_parse_may_succeed(stripped) && Address::parse(stripped).is_some())
            || last_token_is_valid_email(stripped)
        {
            return true;
        }
        // A quoted local part at the end of the entry
        // (`[EXTERNAL "a b"@example.com`) is a complete
        // mailbox even though neither the whole entry nor
        // its last whitespace token parses: the suffix from
        // the opening quote does.
        // Every suffix ends where `stripped` ends and must
        // carry the mailbox '@', so both gates are checked
        // once instead of per quote.
        if address_parse_may_succeed(stripped) {
            if let Some(last_at) = stripped.rfind('@') {
                if stripped
                    .char_indices()
                    .filter(|(i, ch)| *ch == '"' && *i < last_at)
                    .any(|(i, _)| Address::parse(&stripped[i..]).is_some())
                {
                    return true;
                }
            }
        }
        // A complete mailbox after '<' whose '>' has not
        // arrived yet (`Maya <maya@example.com`, also with a
        // closed trailing tag stripped above) is complete
        // enough for a resync point: a comment/quote/tag
        // opening now is trailing material inside a broken
        // angle-addr, not part of the mailbox, so an
        // unterminated tail must not swallow the neighbours
        // after its first separator. The broken entry itself
        // still keeps its closed reading (refused: the '>'
        // never came); only neighbours are recovered. An
        // incomplete mailbox after '<' earns no resync.
        if stripped.rsplit_once('<').is_some_and(|(_, mailbox)| {
            is_valid_email(&normalize_addr_spec_cfws(mailbox.trim_matches([' ', '\t'])))
        }) {
            return true;
        }
        // A bracket inside quoted tag content closes the
        // tag early in the scanner (`[Ops "x]y"]`: the ']'
        // pops the tag, so the closing '"' then opens a
        // quoted string), so the construct that never
        // closes can start before the trailing material
        // does. Completeness still holds if cutting at a
        // trailing '[' or '"' leaves a complete entry and
        // the cut material carries no separator or angle
        // bracket that would make it another entry. As
        // above, this only records a resync point: the
        // entry itself keeps its closed reading.
        // Only a cut after the last separator/angle can
        // leave a suffix free of them, and its prefix must
        // carry the mailbox '@': both are settled once here
        // instead of rescanning the suffix (and reparsing
        // the prefix) for every '[' in a hostile run, which
        // made this check quadratic in the entry length.
        let last_separator_or_angle = cur.rfind([',', ';', '<', '>']);
        let first_at = cur.find('@');
        cur.char_indices()
            .filter(|(_, ch)| *ch == '[' || *ch == '"')
            .any(|(i, _)| {
                if last_separator_or_angle.is_some_and(|bad| i <= bad)
                    || first_at.is_none_or(|at| i <= at)
                {
                    return false;
                }
                let prefix = &cur[..i];
                (address_parse_may_succeed(prefix) && Address::parse(prefix).is_some())
                    || last_token_is_valid_email(prefix)
            })
    }
    // Whether some complete mailbox token appears anywhere
    // in the entry, not only as its last token: tag words
    // after a bare mailbox inside an unterminated tag
    // (`[EXTERNAL maya@example.com note`), an unterminated
    // angle-addr inside that tag (`[EXTERNAL Maya
    // <maya@example.com note`), and comment, quoted, or
    // bracket material attached directly to either mailbox
    // (`maya@example.com(note)`, `<maya@example.com"note"`,
    // `<maya@[127.0.0.1][note]`) all leave a complete
    // mailbox token that `entry_is_complete` cannot see.
    // Strippings compose: suffix after the token's last
    // '<', then the prefix before each '(', '"', or '[' in
    // that candidate (each, not just the first, so a domain
    // literal's own '[' does not hide the attached one).
    // A quoted local part containing a space is not one
    // whitespace token, so it is also accepted as a prefix
    // ending at a whitespace, '(', '"', or '[' boundary.
    // Like `entry_is_complete`, this only earns a deferred
    // resync recording: the broken entry itself still fails
    // `Address::parse`, so only neighbours are recovered,
    // and a tag or angle that later closes clears it.
    fn entry_has_bare_mailbox_token(cur: &str) -> bool {
        // A CFWS mailbox spans three whitespace tokens
        // (`maya @ example.com`, also `<maya @
        // example.com` and with comment/quoted/bracket
        // material attached to the domain token): no
        // single token is a mailbox, but the joined
        // addr-spec is, so it earns the same resync.
        let tokens: Vec<&str> = cur
            .split([' ', '\t'])
            .filter(|token| !token.is_empty())
            .collect();
        if tokens.windows(3).any(|window| {
            if window[1] != "@" {
                return false;
            }
            let local = window[0]
                .rsplit_once('<')
                .map_or(window[0], |(_, suffix)| suffix);
            let domain = window[2];
            is_valid_email(&format!("{local}@{domain}"))
                || domain
                    .char_indices()
                    .filter(|(_, ch)| *ch == '(' || *ch == '"' || *ch == '[')
                    .any(|(i, _)| is_valid_email(&format!("{local}@{}", &domain[..i])))
        }) {
            return true;
        }
        if cur.split([' ', '\t']).any(|token| {
            let candidate = token.rsplit_once('<').map_or(token, |(_, suffix)| suffix);
            is_valid_email(candidate)
                || candidate
                    .char_indices()
                    .filter(|(_, ch)| *ch == '(' || *ch == '"' || *ch == '[')
                    .any(|(i, _)| is_valid_email(&candidate[..i]))
        }) {
            return true;
        }
        cur.char_indices()
            .filter(|(_, ch)| *ch == '"')
            .any(|(start, _)| {
                let suffix = &cur[start..];
                suffix.char_indices().any(|(i, ch)| {
                    i > 0
                        && (ch == ' ' || ch == '\t' || ch == '(' || ch == '"' || ch == '[')
                        && address_parse_may_succeed(&suffix[..i])
                        && Address::parse(&suffix[..i]).is_some()
                })
            })
    }
    // Whether the recorded entry contains an unmatched '<'
    // (more '<' than '>' outside quotes): when a later '>'
    // returns the angle depth to zero, that angle did
    // close, so separators recorded inside it were angle
    // data, exactly as a closing ']' clears the recording
    // for tag data.
    fn entry_has_unmatched_angle(entry: &str) -> bool {
        let mut depth = 0i32;
        let mut in_quotes = false;
        let mut escaped = false;
        for ch in entry.chars() {
            if in_quotes {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_quotes = false;
                }
                continue;
            }
            match ch {
                '"' => in_quotes = true,
                '<' => depth += 1,
                '>' if depth > 0 => depth -= 1,
                _ => {}
            }
        }
        depth > 0
    }
    // Bounded completeness / bare-mailbox evidence.
    //
    // `entry_is_complete` and `entry_has_bare_mailbox_token`
    // rescan the whole entry and try a parse per quote or
    // bracket cut, so calling them at every construct
    // opener is quadratic-to-cubic on interleaved hostile
    // patterns (`@[a[a[a...`, `@ \"a \"a...`, a tag after
    // trailing words), even though a plain run of '[' is
    // already bounded above. They therefore run exactly
    // only on entries up to this limit; past it, the
    // checks below use evidence that is bounded by the
    // mailbox byte cap: a closed angle-addr, the last
    // token, sealed bare-mailbox evidence (see
    // `bare_mailbox_sealed`), the current partial token,
    // a CFWS triple ending at it, and a quoted-local
    // mailbox ending at the entry's end. Each is a subset
    // of the exact reading, so a long entry can lose a
    // resync the exact scan would have found (a mailbox
    // buried under a long closed tag, say) but can never
    // gain one the exact scan would refuse: neighbours
    // are recovered exactly as before for ordinary
    // entries, and for long ones whenever the mailbox
    // evidence is sealed or near the separator, which is
    // where a broken entry's neighbours are decided.
    const EXACT_ENTRY_CHECK_LIMIT: usize = 64;
    // The whitespace token at the end of `cur`: its byte
    // start, the token (truncated to its last 320 bytes
    // when longer, flagged), so no check rescans a huge
    // token. A mailbox is at most 254 bytes, so a longer
    // token can only carry evidence after a '<' inside
    // the retained suffix or sealed at an earlier
    // boundary inside it.
    fn partial_token(cur: &str) -> (usize, &str, bool) {
        let bytes = cur.as_bytes();
        let mut start = bytes.len();
        while start > 0
            && bytes.len() - start < 320
            && bytes[start - 1] != b' '
            && bytes[start - 1] != b'\t'
        {
            start -= 1;
        }
        let truncated = start > 0 && bytes[start - 1] != b' ' && bytes[start - 1] != b'\t';
        while start < bytes.len() && !cur.is_char_boundary(start) {
            start += 1;
        }
        (start, &cur[start..], truncated)
    }
    // Whether a token candidate (the part after its last
    // '<') is a mailbox, or a mailbox with comment,
    // quoted, or bracket material attached: the prefix
    // before the first such special, or before the first
    // special after a domain literal. Later prefixes
    // contain that first special and cannot be mailboxes
    // (a quoted local part's own quotes are stepped
    // over), so at most three bounded validations run
    // however many specials the candidate carries.
    fn candidate_mailbox(candidate: &str) -> bool {
        if candidate.len() <= mailbox::MAX_MAILBOX_BYTES
            && candidate.contains('@')
            && is_valid_email(candidate)
        {
            return true;
        }
        let bytes = candidate.as_bytes();
        let mut from = 0usize;
        if bytes.first() == Some(&b'"') {
            // Quoted local part: specials inside it are
            // data; only a special after its closing quote
            // can cut attached material off.
            let mut i = 1usize;
            let mut closing = None;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 2,
                    b'"' => {
                        closing = Some(i);
                        break;
                    }
                    _ => i += 1,
                }
            }
            match closing {
                Some(close) => from = close + 1,
                None => return false,
            }
        }
        let Some(first) = bytes[from..]
            .iter()
            .position(|b| matches!(b, b'(' | b'"' | b'['))
            .map(|pos| pos + from)
        else {
            return false;
        };
        if first > 0
            && first <= mailbox::MAX_MAILBOX_BYTES
            && candidate[..first].contains('@')
            && is_valid_email(&candidate[..first])
        {
            return true;
        }
        // Domain literal (`maya@[127.0.0.1][note]`): the
        // first special is the literal's '[', so also try
        // the cut at the first special after its ']'.
        if bytes[first] == b'[' && first > 0 && bytes[first - 1] == b'@' {
            if let Some(close) = bytes[first..].iter().position(|b| *b == b']') {
                let after = first + close + 1;
                if let Some(next) = bytes[after..]
                    .iter()
                    .position(|b| matches!(b, b'(' | b'"' | b'['))
                {
                    let cut = after + next;
                    if cut <= mailbox::MAX_MAILBOX_BYTES && is_valid_email(&candidate[..cut]) {
                        return true;
                    }
                }
            }
        }
        false
    }
    // A CFWS triple ending at the partial token:
    // `maya @ example.com`, also with attached material
    // cut off the domain token. The two completed tokens
    // before it come from `recent_tokens`.
    fn cfws_bare_evidence(
        cur: &str,
        recent_tokens: &[Option<(usize, usize)>],
        domain: &str,
        domain_truncated: bool,
    ) -> bool {
        if domain_truncated || recent_tokens.len() < 2 {
            return false;
        }
        let (Some((local_start, local_end)), Some((at_start, at_end))) = (
            recent_tokens[recent_tokens.len() - 2],
            recent_tokens[recent_tokens.len() - 1],
        ) else {
            return false;
        };
        if &cur[at_start..at_end] != "@" {
            return false;
        }
        let local_token = &cur[local_start..local_end];
        let local = local_token
            .rsplit_once('<')
            .map_or(local_token, |(_, suffix)| suffix);
        if local.is_empty() || local.len() > mailbox::MAX_MAILBOX_BYTES {
            return false;
        }
        let try_domain = |domain: &str| {
            local.len() + 1 + domain.len() <= mailbox::MAX_MAILBOX_BYTES
                && is_valid_email(&format!("{local}@{domain}"))
        };
        if try_domain(domain) {
            return true;
        }
        let bytes = domain.as_bytes();
        if bytes.first() == Some(&b'[') {
            // Domain literal with attached material after
            // its ']': cut there.
            if let Some(close) = bytes.iter().position(|b| *b == b']') {
                let after = close + 1;
                if after < bytes.len()
                    && matches!(bytes[after], b'(' | b'"' | b'[')
                    && try_domain(&domain[..after])
                {
                    return true;
                }
            }
            return false;
        }
        match bytes.iter().position(|b| matches!(b, b'(' | b'"' | b'[')) {
            Some(cut) => cut > 0 && try_domain(&domain[..cut]),
            None => false,
        }
    }
    // A quoted-local mailbox ending at the end of `cur`
    // (`"a b"@example.com`, CFWS beside the '@' and
    // attached material after the domain included),
    // found by scanning back from the last '@' within a
    // bounded window instead of trying every quote.
    fn quoted_mailbox_at_end(cur: &str) -> bool {
        let s = cur.trim_end_matches([' ', '\t']);
        let mut window_start = s.len().saturating_sub(320);
        while window_start < s.len() && !s.is_char_boundary(window_start) {
            window_start += 1;
        }
        let Some(at) = s[window_start..].rfind('@').map(|pos| window_start + pos) else {
            return false;
        };
        let domain = s[at + 1..].trim_start_matches([' ', '\t']);
        if domain.is_empty() || domain.contains([' ', '\t']) {
            return false;
        }
        let before = s[..at].trim_end_matches([' ', '\t']);
        if !before.ends_with('"') {
            return false;
        }
        // Opening quote: the first unescaped '"' scanning
        // back from the closing one, within the window.
        let bytes = before.as_bytes();
        let closing = bytes.len() - 1;
        let mut opening = None;
        let mut i = closing;
        while i > 0 && closing - i <= 320 {
            i -= 1;
            if bytes[i] == b'"' {
                let mut backslashes = 0usize;
                let mut j = i;
                while j > 0 && bytes[j - 1] == b'\\' {
                    backslashes += 1;
                    j -= 1;
                }
                if backslashes % 2 == 0 {
                    opening = Some(i);
                    break;
                }
            }
        }
        let Some(opening) = opening else {
            return false;
        };
        let quoted = &before[opening..];
        // Cut attached material off the domain, as in
        // `candidate_mailbox`.
        let domain_bytes = domain.as_bytes();
        let domain = if domain_bytes.first() == Some(&b'[') {
            match domain_bytes.iter().position(|b| *b == b']') {
                Some(close)
                    if close + 1 < domain_bytes.len()
                        && matches!(domain_bytes[close + 1], b'(' | b'"' | b'[') =>
                {
                    &domain[..close + 1]
                }
                _ => domain,
            }
        } else {
            match domain_bytes
                .iter()
                .position(|b| matches!(b, b'(' | b'"' | b'['))
            {
                Some(cut) => &domain[..cut],
                None => domain,
            }
        };
        quoted.len() + 1 + domain.len() <= mailbox::MAX_MAILBOX_BYTES
            && is_valid_email(&format!("{quoted}@{domain}"))
    }
    // Bounded bare-mailbox evidence at the end of `cur`:
    // the last token, the partial token's candidate, a
    // CFWS triple ending there, or a quoted-local mailbox
    // ending there. Also the sealing test at a token
    // boundary: evidence found there is fixed inside the
    // entry from then on.
    fn bare_evidence_at_boundary(cur: &str, recent_tokens: &[Option<(usize, usize)>]) -> bool {
        let (_, token, truncated) = partial_token(cur);
        if token.is_empty() {
            // `cur` ends in whitespace: the last completed
            // token is the evidence candidate, unless the
            // whitespace run is already two long, in which
            // case that token was sealed (or not) at the
            // run's first whitespace and rescanning the
            // run per whitespace char would be quadratic.
            let bytes = cur.as_bytes();
            if bytes.len() >= 2 && matches!(bytes[bytes.len() - 2], b' ' | b'\t') {
                return false;
            }
            if last_token_is_valid_email(cur) {
                return true;
            }
        } else {
            let candidate = if truncated {
                // Only a candidate after a '<' inside the
                // retained suffix is whole; a truncated
                // token's own prefix evidence was sealed at
                // the boundary where it formed.
                token.rsplit_once('<').map(|(_, suffix)| suffix)
            } else {
                Some(token.rsplit_once('<').map_or(token, |(_, suffix)| suffix))
            };
            if candidate.is_some_and(candidate_mailbox) {
                return true;
            }
            if cfws_bare_evidence(cur, recent_tokens, token, truncated) {
                return true;
            }
        }
        quoted_mailbox_at_end(cur)
    }
    // Record the token ending at the end of `cur` as
    // completed (a space/tab or a closed comment's space
    // is about to be pushed after it).
    fn record_completed_token(
        cur: &str,
        recent_tokens: &mut Vec<Option<(usize, usize)>>,
        completed_tokens: &mut usize,
    ) {
        let (start, token, truncated) = partial_token(cur);
        if token.is_empty() {
            return;
        }
        *completed_tokens += 1;
        recent_tokens.push(if truncated {
            None
        } else {
            Some((start, cur.len()))
        });
        if recent_tokens.len() > 2 {
            recent_tokens.remove(0);
        }
    }
    // Whether the entry is complete enough that a tag
    // opening now is trailing material: exact on short
    // entries, bounded evidence on long ones (a closed
    // angle-addr, the last token, a quoted-local mailbox
    // at the end, a CFWS mailbox that is the whole entry,
    // or a mailbox before a short closed trailing tag or
    // quoted string).
    fn entry_complete_bounded(
        cur: &str,
        angle_closed: bool,
        cur_may_have_at: bool,
        recent_tokens: &[Option<(usize, usize)>],
        completed_tokens: usize,
    ) -> bool {
        if angle_closed {
            return true;
        }
        if !cur_may_have_at {
            return false;
        }
        if cur.len() <= EXACT_ENTRY_CHECK_LIMIT {
            return entry_is_complete(cur, false);
        }
        if last_token_is_valid_email(cur) || quoted_mailbox_at_end(cur) {
            return true;
        }
        // A CFWS mailbox that is the whole entry
        // (`maya @ example.com`, however long the
        // whitespace runs): exactly the local and '@'
        // tokens completed, the domain token partial.
        if completed_tokens == 2 {
            let (_, token, truncated) = partial_token(cur);
            if !truncated
                && !token.is_empty()
                && cfws_bare_evidence(cur, recent_tokens, token, false)
            {
                // The domain must end the entry whole, not
                // carry attached material.
                let bytes = token.as_bytes();
                let attached = if bytes.first() == Some(&b'[') {
                    bytes
                        .iter()
                        .position(|b| *b == b']')
                        .is_some_and(|close| close + 1 < bytes.len())
                } else {
                    bytes.iter().any(|b| matches!(b, b'(' | b'"' | b'['))
                };
                if !attached {
                    return true;
                }
            }
        }
        // A mailbox before a short closed trailing tag or
        // quoted string (`maya@example.com [EXTERNAL]`):
        // scan back over the construct within a bounded
        // window; a backslash in it makes the simple
        // matching untrustworthy, so it earns nothing.
        let s = cur.trim_end_matches([' ', '\t']);
        let bytes = s.as_bytes();
        let scan_from = s.len().saturating_sub(320);
        if s.ends_with(']') {
            let mut depth = 0i32;
            let mut i = s.len();
            while i > scan_from {
                i -= 1;
                match bytes[i] {
                    b'\\' => return false,
                    b']' => depth += 1,
                    b'[' => {
                        depth -= 1;
                        if depth == 0 {
                            let prefix = &s[..i];
                            return !prefix.trim_end_matches([' ', '\t']).ends_with('@')
                                && (last_token_is_valid_email(prefix)
                                    || quoted_mailbox_at_end(prefix));
                        }
                    }
                    _ => {}
                }
            }
        } else if s.ends_with('"') && s.len() >= 2 {
            let mut i = s.len() - 1;
            while i > scan_from {
                i -= 1;
                match bytes[i] {
                    b'\\' => return false,
                    b'"' => {
                        let prefix = &s[..i];
                        return last_token_is_valid_email(prefix) || quoted_mailbox_at_end(prefix);
                    }
                    _ => {}
                }
            }
        }
        false
    }
    // Whether a construct opening now, or a separator
    // inside a tag, earns a deferred resync: the entry is
    // complete or carries a bare mailbox token. Exact on
    // short entries; on long ones, sealed or bounded
    // evidence (see the limit's comment).
    fn entry_resync_worthy(
        cur: &str,
        angle_closed: bool,
        cur_may_have_at: bool,
        bare_mailbox_sealed: bool,
        recent_tokens: &[Option<(usize, usize)>],
    ) -> bool {
        if angle_closed {
            return true;
        }
        if !cur_may_have_at {
            return false;
        }
        if cur.len() <= EXACT_ENTRY_CHECK_LIMIT {
            entry_is_complete(cur, false) || entry_has_bare_mailbox_token(cur)
        } else {
            bare_mailbox_sealed || bare_evidence_at_boundary(cur, recent_tokens)
        }
    }
    // Bare-mailbox-token evidence alone, for the one
    // separator case that distinguishes it from
    // completeness (a reopened '<' after a tag that
    // followed a complete entry).
    fn entry_bare_bounded(
        cur: &str,
        cur_may_have_at: bool,
        bare_mailbox_sealed: bool,
        recent_tokens: &[Option<(usize, usize)>],
    ) -> bool {
        if !cur_may_have_at {
            return false;
        }
        if cur.len() <= EXACT_ENTRY_CHECK_LIMIT {
            entry_has_bare_mailbox_token(cur)
        } else {
            bare_mailbox_sealed || bare_evidence_at_boundary(cur, recent_tokens)
        }
    }
    let chars: Vec<char> = raw.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        let ch = chars[idx];
        idx += 1;
        if ch == '@' {
            cur_may_have_at = true;
        }
        if ch != '[' {
            bracket_run_incomplete = false;
        }
        // A well-formed encoded-word is one phrase token:
        // specials in its payload are encoded-text, never
        // list separators, group labels, angles, comments,
        // or quotes, so consume it whole. Inside a
        // quoted-string or comment it earns no protection.
        if comment_depth == 0 && !in_quotes && ch == '=' {
            if let Some(len) = encoded_word_len(&chars[idx - 1..]) {
                let word: String = chars[idx - 1..idx - 1 + len].iter().collect();
                if word.contains('@') {
                    cur_may_have_at = true;
                }
                if let Some((_, _, _, tail)) = &mut resync {
                    tail.push_str(&word);
                }
                if let Some((_, tail)) = &mut tag_resync {
                    tail.push_str(&word);
                }
                cur.push_str(&word);
                idx = idx - 1 + len;
                continue;
            }
        }
        if let Some((_, _, _, tail)) = &mut resync {
            tail.push(ch);
        }
        if let Some((_, tail)) = &mut tag_resync {
            tail.push(ch);
        }
        if comment_depth > 0 {
            // RFC 5322 comments `(like this)` carry no address;
            // drop them (nested, backslash-escaped) so a comment
            // comma cannot split an address. A closed comment
            // leaves one space, as in `strip_address_comments`:
            // it is a token separator, so tokens never join
            // across it into a mailbox no other reader agrees
            // on (`maya@exam(comment)ple.com` is not
            // `maya@example.com`).
            if ch.is_control() && ch != '\t' {
                comment_poisoned = true;
            }
            match ch {
                '\\' if !escaped => escaped = true,
                '(' if !escaped => comment_depth += 1,
                ')' if !escaped => {
                    comment_depth -= 1;
                    if comment_depth == 0 {
                        // A comment glued directly to the
                        // `@` on either side
                        // (`maya@(note)example.com`,
                        // `maya(note)@example.com`) keeps
                        // the refusal pinned by
                        // `issue912_list_comment_never_joins_tokens`:
                        // dropping it to a space would now
                        // read as CFWS beside `@` and
                        // fabricate the mailbox that pin
                        // refuses. Leave a ':' marker in
                        // its place instead: no mailbox,
                        // phrase, or group label accepts
                        // one there, so the entry refuses
                        // while its neighbours split and
                        // parse as usual. (The single-address
                        // path checks the raw spelling for
                        // the same glue.)
                        if comment_after_at || comment_poisoned || chars.get(idx) == Some(&'@') {
                            // The ':' marker refuses the entry
                            // (see above); a poisoned comment
                            // earns the same marker.
                            cur.push(':');
                        } else {
                            // The space seals the token before
                            // the comment (see
                            // `bare_mailbox_sealed`); the ':'
                            // marker above glues to it instead,
                            // so it seals nothing.
                            if !bare_mailbox_sealed
                                && cur_may_have_at
                                && bare_evidence_at_boundary(&cur, &recent_tokens)
                            {
                                bare_mailbox_sealed = true;
                            }
                            record_completed_token(&cur, &mut recent_tokens, &mut completed_tokens);
                            cur.push(' ');
                        }
                        comment_after_at = false;
                        comment_poisoned = false;
                        // Closed: its separators were data.
                        resync = None;
                    }
                }
                _ => escaped = false,
            }
            if ch != '\\' {
                escaped = false;
            }
            continue;
        }
        // A backslash-escaped quote or paren outside any
        // quoted-string/comment (`Maya \"Chen\" <...>`,
        // `Maya \(Chen) <...>`) is data, never a construct
        // opener: the phrase already refuses the backslash,
        // so that entry is dropped either way, but reading
        // `\"` as a quoted-string opener (the next `\"`
        // then escaped inside it) or `\(` as a comment
        // opener left a construct that never closed and
        // swallowed every neighbour after it. An escaped
        // separator (`Maya \, Chen <...>`, `Maya \; Chen
        // <...>`) is data the same way: splitting there
        // fabricated the fragment after it (`Chen <...>`,
        // a nameless `<attacker@...>`) into a mailbox the
        // field never contained as an entry, where the
        // entry as written is refused whole. A `\\` pair
        // is consumed as a pair, so a quote or separator
        // after it is real syntax as before. Only where no
        // resync point would protect the neighbours: after
        // a complete entry (or words following a complete
        // mailbox token) the existing quote/comment resync
        // and separator readings stand. A backslash before
        // anything else (a group colon) suppresses nothing.
        if ch == '\\' && !in_quotes {
            if let Some(&next) = chars.get(idx) {
                if matches!(next, '\\' | '"' | '(' | ',' | ';')
                    && !entry_resync_worthy(
                        &cur,
                        angle_closed,
                        cur_may_have_at,
                        bare_mailbox_sealed,
                        &recent_tokens,
                    )
                {
                    // The backslash already reached any
                    // recorded tail above; the escaped char
                    // must reach it too.
                    if let Some((_, _, _, tail)) = &mut resync {
                        tail.push(next);
                    }
                    if let Some((_, tail)) = &mut tag_resync {
                        tail.push(next);
                    }
                    cur.push(ch);
                    cur.push(next);
                    idx += 1;
                    continue;
                }
            }
        }
        match ch {
            // Quoted-pair first: the escaped char is data, not
            // syntax, so `\\` does not leave the closing quote
            // escaped (same rule as `strip_address_comments`).
            _ if in_quotes && escaped => {
                cur.push(ch);
                escaped = false;
            }
            '\\' if in_quotes => {
                cur.push(ch);
                escaped = true;
            }
            // A '"' inside brackets is bracket data, never a
            // quoted-string opener: domain-literal content
            // this crate accepts excludes it, and a display
            // tag is data too, so a stray quote there must
            // not merge the rest of the field into one
            // unterminated entry (same rule as '(' / ':' /
            // ',' / ';' inside brackets below). Invariant:
            // `in_quotes` implies the bracket stack is empty
            // ('[' only pushes outside quotes), so the
            // closing quote is never bracket-guarded away.
            '"' if bracket_stack.is_empty() => {
                // The quote cuts attached material off the
                // token before it, sealing any mailbox
                // evidence there.
                if !bare_mailbox_sealed
                    && cur_may_have_at
                    && bare_evidence_at_boundary(&cur, &recent_tokens)
                {
                    bare_mailbox_sealed = true;
                }
                if in_quotes {
                    // Closed: its separators were data.
                    resync = None;
                } else if entry_resync_worthy(
                    &cur,
                    angle_closed,
                    cur_may_have_at,
                    bare_mailbox_sealed,
                    &recent_tokens,
                ) {
                    // Trailing quote after a complete entry
                    // (or after words following a complete
                    // mailbox token, which refuse the entry
                    // but earn the same resync as an
                    // unterminated tag there): record a resync
                    // point in case it never closes. The entry
                    // itself is refused either way, as closed.
                    resync = Some((false, false, cur.clone(), String::new()));
                }
                in_quotes = !in_quotes;
                cur.push(ch);
                escaped = false;
            }
            '[' if !in_quotes => {
                let domain_literal = cur.trim_end_matches([' ', '\t']).ends_with('@');
                // Once set, `tag_after_mailbox` needs no
                // recheck; a bracket run judged incomplete
                // at its first '[' needs none either (see
                // `bracket_run_incomplete`).
                if !domain_literal && !tag_after_mailbox && !bracket_run_incomplete {
                    if entry_complete_bounded(
                        &cur,
                        angle_closed,
                        cur_may_have_at,
                        &recent_tokens,
                        completed_tokens,
                    ) {
                        tag_after_mailbox = true;
                    } else if !cur_may_have_at {
                        bracket_run_incomplete = true;
                    } else {
                        // Past the exact-check limit the
                        // bounded completeness judgement above
                        // stands in for the whole-entry parse:
                        // a consecutive bracket run needs no
                        // recheck either way, and an interleaved
                        // char clears the flag for a fresh
                        // bounded check.
                        bracket_run_incomplete = cur.len() > EXACT_ENTRY_CHECK_LIMIT
                            || (Address::parse(&cur).is_none() && !last_token_is_valid_email(&cur));
                    }
                }
                // The bracket cuts attached material off
                // the token before it, sealing any mailbox
                // evidence there (a domain literal's '['
                // seals nothing: the mailbox is not whole
                // until its ']', and the candidate before
                // it ends in '@').
                if !bare_mailbox_sealed
                    && cur_may_have_at
                    && bare_evidence_at_boundary(&cur, &recent_tokens)
                {
                    bare_mailbox_sealed = true;
                }
                if bracket_stack.len() < 8 {
                    bracket_stack.push(domain_literal);
                }
                cur.push(ch);
            }
            ']' if !in_quotes => {
                bracket_stack.pop();
                if bracket_stack.is_empty() {
                    // The tag closed: its separators were
                    // data, and the entry stayed whole.
                    tag_resync = None;
                }
                cur.push(ch);
            }
            '(' if !in_quotes && bracket_stack.is_empty() => {
                if entry_resync_worthy(
                    &cur,
                    angle_closed,
                    cur_may_have_at,
                    bare_mailbox_sealed,
                    &recent_tokens,
                ) {
                    // Trailing comment after a complete entry
                    // (or after words following a complete
                    // mailbox token, as for a trailing quote
                    // above): record a resync point in case it
                    // never closes. A bare mailbox before it
                    // parses, as with a closed comment; trailing
                    // comment after an angle-addr, and an entry
                    // refused for its trailing words, stay
                    // refused (`Address::parse` decides).
                    resync = Some((!angle_closed, true, cur.clone(), String::new()));
                }
                comment_after_at = cur.ends_with('@');
                comment_depth = 1;
            }
            '<' if !in_quotes => {
                depth = (depth + 1).min(8);
                cur.push(ch);
            }
            '>' if !in_quotes => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        angle_closed = true;
                        // The angle that a deferred tag
                        // resync was recorded inside did
                        // close: its separators were angle
                        // data, so clear the recording as a
                        // closing ']' does for tag data.
                        if tag_resync
                            .as_ref()
                            .is_some_and(|(entry, _)| entry_has_unmatched_angle(entry))
                        {
                            tag_resync = None;
                        }
                    }
                }
                cur.push(ch);
            }
            ':' if !in_quotes && depth <= 0 && bracket_stack.is_empty() && group_depth < 32 => {
                // Group label (possibly quoted, handled above):
                // discard it; members follow until ';'. Only a
                // plausible display-name label qualifies: a colon
                // after a real address, an empty label, or
                // control/header-shaped text is data, so that
                // entry fails parsing instead of being silently
                // reinterpreted as a group.
                // A group label is the same phrase as a
                // display name, stricter: a bracket tag or a
                // quoted word beside atom words still labels
                // the group (`[EXTERNAL] "Team, Ops":`), but
                // a label carrying a real address, an
                // angle-addr, or unbalanced brackets is data.
                // Once one colon in this entry was data, the
                // rest are too (see `group_label_dead`), so
                // the phrase scan runs at most once per entry.
                // Space/tab trim only: a Unicode trim would
                // also strip VT/FF/NEL and other whitespace
                // controls off the label's edge and read
                // `\u{b}Bcc:` as a clean group label, where
                // the phrase check refuses controls in a
                // label anywhere, edge included.
                let plausible = !group_label_dead
                    && parse_display_phrase(cur.trim_matches([' ', '\t']), true).is_some();
                if plausible {
                    cur.clear();
                    angle_closed = false;
                    tag_after_mailbox = false;
                    cur_may_have_at = false;
                    group_label_dead = false;
                    bare_mailbox_sealed = false;
                    recent_tokens.clear();
                    completed_tokens = 0;
                    resync = None;
                    tag_resync = None;
                    group_depth += 1;
                } else {
                    group_label_dead = true;
                    cur.push(ch);
                }
            }
            // Separator inside a display tag after a complete
            // entry (including a bare mailbox inside a tag
            // opened before it, where neither flag is set, tag
            // words or attached comment/quoted/bracket
            // material after that mailbox, and an unterminated
            // angle-addr inside the tag): record the first one
            // as a deferred resync point and keep reading the
            // tag whole. If the tag closes, the separator was
            // tag data (cleared in the ']' arm); if the angle
            // closes, it was angle data (cleared in the '>'
            // arm); if neither closes, the recorded tail is
            // parsed at end of field. Later separators inside
            // the tag are already in the recorded tail. At
            // angle depth above zero the recording is scoped
            // to an angle that has not closed, and the
            // `tag_after_mailbox` case (bracket material
            // attached to the angle mailbox set it) is admitted
            // only on complete-mailbox-token proof, so a
            // reopened '<' after a complete entry still
            // resyncs immediately in the arms below, as does a
            // separator inside a domain literal.
            ',' | ';'
                if !in_quotes
                    && !bracket_stack.is_empty()
                    && !bracket_stack.contains(&true)
                    && ((depth <= 0
                        && (angle_closed
                            || tag_after_mailbox
                            || (tag_resync.is_none()
                                && entry_resync_worthy(
                                    &cur,
                                    angle_closed,
                                    cur_may_have_at,
                                    bare_mailbox_sealed,
                                    &recent_tokens,
                                ))))
                        || (depth > 0
                            && !angle_closed
                            && tag_resync.is_none()
                            && ((!tag_after_mailbox
                                && entry_resync_worthy(
                                    &cur,
                                    angle_closed,
                                    cur_may_have_at,
                                    bare_mailbox_sealed,
                                    &recent_tokens,
                                ))
                                || (tag_after_mailbox
                                    && entry_bare_bounded(
                                        &cur,
                                        cur_may_have_at,
                                        bare_mailbox_sealed,
                                        &recent_tokens,
                                    ))))) =>
            {
                if tag_resync.is_none() {
                    tag_resync = Some((cur.clone(), String::new()));
                }
                cur.push(ch);
            }
            ';' if !in_quotes
                && (bracket_stack.is_empty()
                    || bracket_stack.contains(&true)
                    || angle_closed
                    || tag_after_mailbox) =>
            {
                if depth > 0 || bracket_stack.contains(&true) {
                    // Unterminated '<' or domain literal: an
                    // unquoted ';' is never angle-addr or
                    // literal data, so this entry is broken.
                    // Drop it and resync here instead of letting
                    // it swallow the rest of the field.
                    cur.clear();
                    depth = 0;
                    bracket_stack.clear();
                } else if !cur.trim().is_empty() {
                    parts.push(std::mem::take(&mut cur));
                    bracket_stack.clear();
                } else {
                    cur.clear();
                    bracket_stack.clear();
                }
                angle_closed = false;
                tag_after_mailbox = false;
                cur_may_have_at = false;
                group_label_dead = false;
                bare_mailbox_sealed = false;
                recent_tokens.clear();
                completed_tokens = 0;
                resync = None;
                tag_resync = None;
                group_depth = (group_depth - 1).max(0);
                if parts.len() >= MAX_ADDRESSES_PER_FIELD {
                    break;
                }
            }
            ',' if !in_quotes
                && (bracket_stack.is_empty()
                    || bracket_stack.contains(&true)
                    || angle_closed
                    || tag_after_mailbox) =>
            {
                if depth > 0 || bracket_stack.contains(&true) {
                    // Unterminated '<' / domain-literal
                    // comma-resync, as for ';' above: a comma
                    // inside a closed angle-addr is quoted
                    // data, and a comma is never domain-literal
                    // content this crate accepts, so an
                    // unquoted one means the entry never
                    // closed. Drop the broken entry, keep the
                    // entries after the comma.
                    cur.clear();
                    depth = 0;
                    bracket_stack.clear();
                } else {
                    parts.push(std::mem::take(&mut cur));
                    bracket_stack.clear();
                }
                angle_closed = false;
                tag_after_mailbox = false;
                cur_may_have_at = false;
                group_label_dead = false;
                bare_mailbox_sealed = false;
                recent_tokens.clear();
                completed_tokens = 0;
                resync = None;
                tag_resync = None;
                if parts.len() >= MAX_ADDRESSES_PER_FIELD {
                    break;
                }
            }
            _ => {
                if ch == ' ' || ch == '\t' {
                    // Whitespace seals the token before it
                    // (see `bare_mailbox_sealed`) and records
                    // it for the CFWS check.
                    if !bare_mailbox_sealed
                        && cur_may_have_at
                        && bare_evidence_at_boundary(&cur, &recent_tokens)
                    {
                        bare_mailbox_sealed = true;
                    }
                    record_completed_token(&cur, &mut recent_tokens, &mut completed_tokens);
                }
                cur.push(ch);
            }
        }
    }
    // An unterminated quote/comment/angle tail is not trusted:
    // drop that final partial entry, keep completed ones.
    if !in_quotes
        && comment_depth == 0
        && depth <= 0
        && bracket_stack.is_empty()
        && !cur.trim().is_empty()
        && parts.len() < MAX_ADDRESSES_PER_FIELD
    {
        parts.push(cur);
    }
    let mut addresses: Vec<Address> = parts
        .iter()
        .filter_map(|p| Address::parse(p))
        .take(MAX_ADDRESSES_PER_FIELD)
        .collect();
    // Unterminated comment/quote after a complete entry: it
    // never closed, so the first unescaped separator at its
    // outer level was a list separator after all, not data.
    // Resync there instead of losing every neighbour after
    // it. No separator in the tail: still dropped whole.
    // Depth-bounded so a field of nested unterminated tails
    // cannot recurse without limit.
    if (in_quotes || comment_depth > 0) && resync_depth < 8 {
        if let Some((keep_entry, is_comment, entry, tail)) = resync {
            let mut tail_depth = 1i32;
            let mut tail_escaped = false;
            let mut resync_at = None;
            for (i, ch) in tail.char_indices() {
                if tail_escaped {
                    tail_escaped = false;
                } else if ch == '\\' {
                    tail_escaped = true;
                } else if is_comment && ch == '(' {
                    tail_depth += 1;
                } else if is_comment && ch == ')' {
                    tail_depth -= 1;
                } else if (ch == ',' || ch == ';') && tail_depth == 1 {
                    resync_at = Some(i + ch.len_utf8());
                    break;
                }
            }
            if let Some(at) = resync_at {
                if keep_entry && addresses.len() < MAX_ADDRESSES_PER_FIELD {
                    if let Some(address) = Address::parse(&entry) {
                        addresses.push(address);
                    }
                }
                for address in parse_address_list_inner(&tail[at..], resync_depth + 1) {
                    if addresses.len() >= MAX_ADDRESSES_PER_FIELD {
                        break;
                    }
                    addresses.push(address);
                }
            }
        }
    }
    // Display tag after a complete entry that never closed:
    // the first separator inside it was a list separator
    // after all, not tag data. Keep the entry's reading at
    // that separator and resync from the recorded tail
    // instead of losing every neighbour after it. A tag
    // that closed cleared the recording, so closed tag data
    // is never extracted. Depth-bounded like the resync
    // above.
    if !in_quotes && comment_depth == 0 && !bracket_stack.is_empty() && resync_depth < 8 {
        if let Some((entry, tail)) = tag_resync {
            if addresses.len() < MAX_ADDRESSES_PER_FIELD {
                if let Some(address) = Address::parse(&entry) {
                    addresses.push(address);
                }
            }
            for address in parse_address_list_inner(&tail, resync_depth + 1) {
                if addresses.len() >= MAX_ADDRESSES_PER_FIELD {
                    break;
                }
                addresses.push(address);
            }
        }
    }
    addresses
}

// ---------- accounts and folders ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsMode {
    None,
    StartTls,
    ImplicitTls,
}

impl TlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            TlsMode::None => "none",
            TlsMode::StartTls => "starttls",
            TlsMode::ImplicitTls => "implicit-tls",
        }
    }
    pub fn from_str(s: &str) -> Option<TlsMode> {
        match s {
            "none" => Some(TlsMode::None),
            "starttls" => Some(TlsMode::StartTls),
            "implicit-tls" => Some(TlsMode::ImplicitTls),
            _ => None,
        }
    }
}

/// Server settings only. Passwords are never stored in the local
/// JSON store; a future sync layer must take them from the OS
/// credential vault at connect time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub username: String,
}

/// How a JMAP account authenticates (RFC 8620 section 2):
/// a Bearer token (provider API token, or an OAuth access
/// token when the vault holds one) or HTTP Basic with an app
/// password. Configuration only: the secret itself lives in
/// the session vault / OS keychain, never in the JSON store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum JmapAuthMode {
    #[default]
    Bearer,
    Basic,
}

impl JmapAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            JmapAuthMode::Bearer => "bearer",
            JmapAuthMode::Basic => "basic",
        }
    }
    pub fn from_str(s: &str) -> Option<JmapAuthMode> {
        match s {
            "bearer" => Some(JmapAuthMode::Bearer),
            "basic" => Some(JmapAuthMode::Basic),
            _ => None,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            JmapAuthMode::Bearer => "Bearer token",
            JmapAuthMode::Basic => "Basic (app password)",
        }
    }
}

/// JMAP account configuration (Leap-23). `session_url` is the
/// discovery endpoint the user configured (usually
/// `https://<domain>/.well-known/jmap`); the API/upload/
/// download endpoints are taken from the session object at
/// sync time and requests stay pinned to them. The remote
/// account id and Email/Mailbox state strings are recorded
/// after a successful sync so the next round can use
/// `Email/changes`; they are server state tokens, not
/// credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JmapAccountConfig {
    pub session_url: String,
    pub username: String,
    pub auth_mode: JmapAuthMode,
    /// API endpoint from the last fetched session object
    /// (display/diagnostics; re-fetched every sync).
    pub api_url: Option<String>,
    /// Primary mail account id from the session object.
    pub remote_account_id: Option<String>,
    pub email_state: Option<String>,
    pub mailbox_state: Option<String>,
    /// Leap-24: VacationResponse state string from the last
    /// fetch/push, used as `ifInState` so a concurrent change
    /// on another client is a named conflict, never silently
    /// overwritten.
    pub vacation_state: Option<String>,
    /// Leap-24: last server-reported VacationResponse
    /// singleton (cached for the dialog/agent verb; `None`
    /// means never fetched, never assumed disabled).
    pub vacation: Option<JmapVacation>,
    /// When `vacation` was last fetched from the server.
    pub vacation_fetched_unix: Option<i64>,
}

impl JmapAccountConfig {
    pub fn new(session_url: &str, username: &str, auth_mode: JmapAuthMode) -> Self {
        JmapAccountConfig {
            session_url: session_url.to_string(),
            username: username.to_string(),
            auth_mode,
            api_url: None,
            remote_account_id: None,
            email_state: None,
            mailbox_state: None,
            vacation_state: None,
            vacation: None,
            vacation_fetched_unix: None,
        }
    }
}

/// Leap-24: the JMAP VacationResponse singleton (RFC 8621
/// section 8) as last reported by the server, or as queued
/// for the next sync cycle. Dates are UTCDate strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JmapVacation {
    pub enabled: bool,
    pub from_date: Option<String>,
    pub to_date: Option<String>,
    pub subject: Option<String>,
    pub text_body: Option<String>,
    pub html_body: Option<String>,
}

impl JmapVacation {
    /// One-line honest summary (never includes the body).
    pub fn summary(&self) -> String {
        let mut parts = vec![if self.enabled {
            "vacation reply on".to_string()
        } else {
            "vacation reply off".to_string()
        }];
        // Dates arrive from the server: truncate to the date
        // part on a char boundary so a multibyte char
        // straddling byte 10 cannot panic the summary.
        let date_part: fn(&str) -> &str = |value| {
            let mut cut = value.len().min(10);
            while !value.is_char_boundary(cut) {
                cut -= 1;
            }
            &value[..cut]
        };
        if let Some(from) = &self.from_date {
            parts.push(format!("from {}", date_part(from)));
        }
        if let Some(to) = &self.to_date {
            parts.push(format!("until {}", date_part(to)));
        }
        if let Some(subject) = &self.subject {
            if !subject.is_empty() {
                parts.push(format!("subject {subject:?}"));
            }
        }
        parts.join(", ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncState {
    /// No server configured at all.
    NotConfigured,
    /// The built-in local sample mailbox.
    DemoLocal,
    /// Kept so old store files still load; new code uses Offline.
    OfflineStub,
    Connecting,
    Connected,
    /// No link right now; queued mail waits in the Outbox.
    Offline,
    Failed,
}

impl SyncState {
    pub fn label(self) -> &'static str {
        match self {
            SyncState::NotConfigured => "Not connected",
            SyncState::DemoLocal => "Demo data - local only",
            SyncState::OfflineStub => "Offline - queued mail will retry",
            SyncState::Connecting => "Connecting...",
            SyncState::Connected => "Connected",
            SyncState::Offline => "Offline - queued mail will retry",
            SyncState::Failed => "Connection failed",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            SyncState::NotConfigured => "not-configured",
            SyncState::DemoLocal => "demo-local",
            SyncState::OfflineStub => "offline",
            SyncState::Connecting => "connecting",
            SyncState::Connected => "connected",
            SyncState::Offline => "offline",
            SyncState::Failed => "failed",
        }
    }
    pub fn from_str(s: &str) -> Option<SyncState> {
        match s {
            "not-configured" => Some(SyncState::NotConfigured),
            "demo-local" => Some(SyncState::DemoLocal),
            "offline-stub" => Some(SyncState::Offline),
            "connecting" => Some(SyncState::Connecting),
            "connected" => Some(SyncState::Connected),
            "offline" => Some(SyncState::Offline),
            "failed" => Some(SyncState::Failed),
            _ => None,
        }
    }
}

/// How an account authenticates. This is configuration, not a
/// credential: the password / refresh token itself lives in the
/// session vault or the OS keychain (`crate::keychain`), never
/// in the JSON store.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum AuthMethod {
    #[default]
    Password,
    /// OAuth2 provider id (`crate::oauth::provider_by_id`);
    /// IMAP/SMTP authenticate with SASL XOAUTH2.
    OAuth(String),
}

impl AuthMethod {
    pub fn as_str(&self) -> String {
        match self {
            AuthMethod::Password => "password".into(),
            AuthMethod::OAuth(provider) => format!("oauth:{provider}"),
        }
    }
    pub fn from_store_str(s: &str) -> AuthMethod {
        match s.strip_prefix("oauth:") {
            Some(provider) if !provider.is_empty() => AuthMethod::OAuth(provider.to_string()),
            _ => AuthMethod::Password,
        }
    }
    pub fn label(&self) -> String {
        match self {
            AuthMethod::Password => "password / app password".into(),
            AuthMethod::OAuth(provider) => format!("OAuth sign-in ({provider})"),
        }
    }
}

/// POP3 account configuration: the download server, the
/// delete-after-download opt-in (default off: leave mail on
/// the server), and the persisted seen-UIDL set that makes
/// the next download pass fetch only new mail. UIDLs are
/// server-assigned unique-ids (RFC 1939), not credentials;
/// they are bounded and validated on load so a hostile or
/// corrupt store cannot grow them without limit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pop3AccountConfig {
    pub server: ServerConfig,
    pub delete_after_download: bool,
    /// UIDLs already downloaded into the local Inbox,
    /// sorted and de-duplicated.
    pub seen_uidls: Vec<String>,
}

/// Cap on persisted seen UIDLs per POP3 account. Past the
/// cap the oldest entries are dropped on record: a dropped
/// UIDL whose message is still on the server would be
/// re-downloaded once and re-recorded, never lost.
pub const MAX_POP3_SEEN_UIDLS: usize = 100_000;

impl Pop3AccountConfig {
    pub fn new(server: ServerConfig, delete_after_download: bool) -> Self {
        Pop3AccountConfig {
            server,
            delete_after_download,
            seen_uidls: Vec::new(),
        }
    }
    /// A UIDL is 1-70 printable ASCII octets, no spaces
    /// (RFC 1939 section 7). Anything else is refused, so a
    /// seen entry can never smuggle control characters into
    /// a label or the store.
    pub fn is_valid_uidl(uidl: &str) -> bool {
        !uidl.is_empty() && uidl.len() <= 70 && uidl.bytes().all(|b| (0x21..=0x7e).contains(&b))
    }
    pub fn seen_set(&self) -> std::collections::HashSet<String> {
        self.seen_uidls.iter().cloned().collect()
    }
    /// Record newly downloaded UIDLs (valid ones only),
    /// keeping the set sorted, de-duplicated, and capped.
    pub fn record_seen<'a>(&mut self, uidls: impl IntoIterator<Item = &'a str>) {
        let mut set: std::collections::BTreeSet<String> = self.seen_uidls.iter().cloned().collect();
        for uidl in uidls {
            if Self::is_valid_uidl(uidl) {
                set.insert(uidl.to_string());
            }
        }
        while set.len() > MAX_POP3_SEEN_UIDLS {
            set.pop_first();
        }
        self.seen_uidls = set.into_iter().collect();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    pub display_name: String,
    pub email: String,
    pub imap: Option<ServerConfig>,
    pub smtp: Option<ServerConfig>,
    /// POP3 download configuration when this is a POP3/SMTP
    /// account. Mutually exclusive with IMAP and JMAP in the
    /// account dialog: applying one account type clears the
    /// others, so sync never guesses which transport owns
    /// the account. SMTP stays the outgoing leg.
    pub pop3: Option<Pop3AccountConfig>,
    /// JMAP configuration when this is a JMAP account
    /// (Leap-23). Mutually exclusive with IMAP/SMTP in the
    /// account dialog: applying one account type clears the
    /// other, so sync never guesses which transport owns
    /// the account.
    pub jmap: Option<JmapAccountConfig>,
    pub sync_state: SyncState,
    pub auth_method: AuthMethod,
}

/// Per-folder incremental-sync state persisted between cycles:
/// the UIDVALIDITY the local `imap:` labels belong to, the
/// CONDSTORE HIGHESTMODSEQ last seen (flag sync via
/// CHANGEDSINCE), and the highest UID imported. Keyed by remote
/// folder name because that is what SELECT uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderSyncState {
    pub account_id: AccountId,
    pub remote_folder: String,
    pub uid_validity: Option<u64>,
    pub highest_modseq: Option<u64>,
    pub last_uid: u64,
}

/// A sent message that still has to be APPENDed to the server
/// Sent folder. Persisted (raw message only, never credentials)
/// so a failed APPEND is retried on later cycles instead of
/// silently leaving the server copy missing; retries first
/// check the server for the Message-ID so a crash after a
/// successful APPEND cannot file a duplicate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAppend {
    pub id: String,
    pub account_id: AccountId,
    /// Remote folder kind to file into (Sent today).
    pub folder_kind: FolderKind,
    pub raw_message: String,
    pub message_id: Option<String>,
    pub queued_unix: i64,
    pub attempts: u32,
    pub next_attempt_unix: i64,
    pub last_error: Option<String>,
}

impl PendingAppend {
    pub fn is_due(&self, now_unix: i64) -> bool {
        self.next_attempt_unix <= now_unix
    }
    /// Exponential backoff, 1 min doubling to a 1 h cap.
    pub fn backoff_secs(attempts: u32) -> i64 {
        (60i64 << attempts.saturating_sub(1).min(6)).min(3600)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FolderKind {
    Inbox,
    Outbox,
    Sent,
    Drafts,
    Trash,
    Spam,
    Archive,
    Custom,
}

impl FolderKind {
    pub fn label(self) -> &'static str {
        match self {
            FolderKind::Inbox => "Inbox",
            FolderKind::Outbox => "Outbox",
            FolderKind::Sent => "Sent",
            FolderKind::Drafts => "Drafts",
            FolderKind::Trash => "Trash",
            FolderKind::Spam => "Spam",
            FolderKind::Archive => "Archive",
            FolderKind::Custom => "Folder",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            FolderKind::Inbox => "inbox",
            FolderKind::Outbox => "outbox",
            FolderKind::Sent => "sent",
            FolderKind::Drafts => "drafts",
            FolderKind::Trash => "trash",
            FolderKind::Spam => "spam",
            FolderKind::Archive => "archive",
            FolderKind::Custom => "custom",
        }
    }
    pub fn from_str(s: &str) -> Option<FolderKind> {
        Some(match s {
            "inbox" => FolderKind::Inbox,
            "outbox" => FolderKind::Outbox,
            "sent" => FolderKind::Sent,
            "drafts" => FolderKind::Drafts,
            "trash" => FolderKind::Trash,
            "spam" => FolderKind::Spam,
            "archive" => FolderKind::Archive,
            "custom" => FolderKind::Custom,
            _ => return None,
        })
    }
    pub fn is_system(self) -> bool {
        self != FolderKind::Custom
    }
    /// System folders created for every account, in display order.
    pub const SYSTEM: [FolderKind; 7] = [
        FolderKind::Inbox,
        FolderKind::Outbox,
        FolderKind::Sent,
        FolderKind::Drafts,
        FolderKind::Archive,
        FolderKind::Spam,
        FolderKind::Trash,
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    pub id: FolderId,
    pub account_id: AccountId,
    pub name: String,
    pub kind: FolderKind,
    pub parent_id: Option<FolderId>,
    /// Last counts the IMAP server reported for this folder
    /// (LIST-STATUS, RFC 5819), refreshed on every sync that
    /// lists folders and persisted with the store. `None` when
    /// the server never reported counts (no LIST-STATUS, or a
    /// local-only/demo folder): the sidebar then falls back to
    /// local counts and never presents a fabricated server
    /// number. A sync whose listing carries no counts clears
    /// this rather than leaving a stale badge behind.
    pub remote_status: Option<FolderStatus>,
    /// Server-side folder identity when the sync transport
    /// has one (JMAP mailbox id, Leap-23). `None` for
    /// IMAP/local folders, which are matched by name/kind.
    pub remote_id: Option<String>,
}

// ---------- messages ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags {
    pub read: bool,
    pub flagged: bool,
    pub answered: bool,
    pub draft: bool,
    pub deleted: bool,
}

impl Flags {
    pub fn is_empty(self) -> bool {
        self == Flags::default()
    }
    /// Flags in `self` that are not in `other`.
    pub fn difference(self, other: Flags) -> Flags {
        Flags {
            read: self.read && !other.read,
            flagged: self.flagged && !other.flagged,
            answered: self.answered && !other.answered,
            draft: self.draft && !other.draft,
            deleted: self.deleted && !other.deleted,
        }
    }
    pub fn intersection(self, other: Flags) -> Flags {
        Flags {
            read: self.read && other.read,
            flagged: self.flagged && other.flagged,
            answered: self.answered && other.answered,
            draft: self.draft && other.draft,
            deleted: self.deleted && other.deleted,
        }
    }
    pub fn union(self, other: Flags) -> Flags {
        Flags {
            read: self.read || other.read,
            flagged: self.flagged || other.flagged,
            answered: self.answered || other.answered,
            draft: self.draft || other.draft,
            deleted: self.deleted || other.deleted,
        }
    }
    /// Apply an add/remove delta (remove wins on overlap).
    pub fn apply_delta(&mut self, add: Flags, remove: Flags) {
        *self = self.union(add).difference(remove);
    }
}

/// A local flag edit (read/unread, flag/star, rule or agent
/// edits) on server mail that has not reached the server yet.
/// Persisted in the store and coalesced per message: toggling
/// a flag back before sync cancels the pending delta instead
/// of queueing both directions. The remote folder/UID are
/// resolved from the message's `imap:` label at push time, so
/// a pending move pushed first carries the flag edit to the
/// destination identity. `\Deleted` is never carried here;
/// permanent deletion is [`PendingExpunge`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingFlagChange {
    pub account_id: AccountId,
    pub message_id: MessageId,
    pub add: Flags,
    pub remove: Flags,
}

impl PendingFlagChange {
    /// Compose a later delta into this one. Adding a flag
    /// whose removal is pending (or removing one whose add is
    /// pending) cancels both: the server state is already
    /// what the user wants again.
    pub fn absorb(&mut self, add: Flags, remove: Flags) {
        let new_add = self
            .add
            .union(add)
            .difference(remove)
            .difference(self.remove);
        let new_remove = self
            .remove
            .union(remove)
            .difference(add)
            .difference(self.add);
        self.add = new_add;
        self.remove = new_remove;
    }
}

/// A permanent local deletion of server mail that has not
/// reached the server yet. The message is already gone
/// locally, so the remote identity (folder, UIDVALIDITY, UID)
/// is captured at deletion time. Persisted until sync pushes
/// `UID STORE +FLAGS (\Deleted)` + `UID EXPUNGE` (UIDPLUS);
/// while it is pending, import skips that UID so the server
/// copy cannot resurrect locally.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingExpunge {
    pub account_id: AccountId,
    pub remote_folder: String,
    pub uid_validity: Option<u64>,
    pub uid: u64,
}

/// Leap-24: a local edit on JMAP server mail that has not
/// reached the server yet (flag/keyword change, move to
/// another mailbox, or permanent deletion). Persisted and
/// coalesced per remote email id, mirroring the IMAP
/// pending flag/expunge queues: toggling a flag back before
/// sync cancels the pending keyword delta, the latest move
/// wins, and a destroy supersedes every other pending edit
/// for that email. The remote email id is captured at edit
/// time so a deletion still pushes after the local copy is
/// gone. Pushed by `jmap_sync` via `Email/set` with
/// `ifInState`; failures and conflicts stay queued with
/// `last_error` named, never reported as applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingJmapEdit {
    pub account_id: AccountId,
    /// Remote JMAP Email id (the `jmap:` sync label value).
    pub email_id: String,
    /// Local message id when the copy still exists locally.
    pub message_id: Option<MessageId>,
    pub add_keywords: Vec<String>,
    pub remove_keywords: Vec<String>,
    /// Local folder id the message was filed into; resolved
    /// to the remote mailbox id at push time (a folder the
    /// server does not know yet keeps the edit queued).
    pub move_to_folder_id: Option<FolderId>,
    /// Local folder id the message was filed out of at the
    /// first pending move; the push conflict check compares
    /// the server mailbox set against source and destination.
    pub move_from_folder_id: Option<FolderId>,
    /// Permanent deletion (`Email/set` destroy). Supersedes
    /// keyword/move edits for the same email.
    pub destroy: bool,
    pub queued_unix: i64,
    pub attempts: u32,
    pub last_error: Option<String>,
}

impl PendingJmapEdit {
    pub fn new(account_id: &str, email_id: &str, message_id: Option<&str>, now_unix: i64) -> Self {
        PendingJmapEdit {
            account_id: account_id.to_string(),
            email_id: email_id.to_string(),
            message_id: message_id.map(str::to_string),
            add_keywords: Vec::new(),
            remove_keywords: Vec::new(),
            move_to_folder_id: None,
            move_from_folder_id: None,
            destroy: false,
            queued_unix: now_unix,
            attempts: 0,
            last_error: None,
        }
    }

    /// Nothing left to push (deltas cancelled out).
    pub fn is_empty(&self) -> bool {
        !self.destroy
            && self.add_keywords.is_empty()
            && self.remove_keywords.is_empty()
            && self.move_to_folder_id.is_none()
    }

    /// Compose a keyword delta into this edit. Adding a
    /// keyword whose removal is pending (or the reverse)
    /// cancels both, like [`PendingFlagChange::absorb`].
    pub fn absorb_keywords(&mut self, add: &[String], remove: &[String]) {
        // Same algebra as PendingFlagChange::absorb:
        // toggling back cancels the pending delta instead
        // of flipping it into the opposite delta.
        let old_add = std::mem::take(&mut self.add_keywords);
        let old_remove = std::mem::take(&mut self.remove_keywords);
        let mut new_add: Vec<String> = Vec::new();
        for kw in old_add.iter().chain(add.iter()) {
            if !remove.contains(kw) && !old_remove.contains(kw) && !new_add.contains(kw) {
                new_add.push(kw.clone());
            }
        }
        let mut new_remove: Vec<String> = Vec::new();
        for kw in old_remove.iter().chain(remove.iter()) {
            if !add.contains(kw) && !old_add.contains(kw) && !new_remove.contains(kw) {
                new_remove.push(kw.clone());
            }
        }
        self.add_keywords = new_add;
        self.remove_keywords = new_remove;
    }

    /// Short honest description for status/agent surfaces.
    pub fn summary(&self) -> String {
        if self.destroy {
            return format!("delete {} on the server", self.email_id);
        }
        let mut parts = Vec::new();
        if !self.add_keywords.is_empty() {
            parts.push(format!("add {}", self.add_keywords.join(" ")));
        }
        if !self.remove_keywords.is_empty() {
            parts.push(format!("remove {}", self.remove_keywords.join(" ")));
        }
        if let Some(dest) = &self.move_to_folder_id {
            parts.push(format!("move to folder {dest}"));
        }
        format!("{}: {}", self.email_id, parts.join(", "))
    }
}

/// Leap-24: a VacationResponse update queued for the next
/// JMAP sync cycle (GUI dialog or agent verb while offline,
/// or before the cycle runs). Coalesced per account: the
/// latest queued value wins. It is only ever reported
/// applied after the server accepts `VacationResponse/set`;
/// until then the cached server value stays authoritative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingVacation {
    pub account_id: AccountId,
    pub vacation: JmapVacation,
    pub queued_unix: i64,
    pub attempts: u32,
    pub last_error: Option<String>,
}

/// Remote JMAP Email id from a message's `jmap:` sync
/// label, when present and well-formed.
pub fn jmap_email_id_from_labels(labels: &[String]) -> Option<&str> {
    labels.iter().find_map(|l| {
        l.strip_prefix("jmap:")
            .filter(|id| !id.is_empty() && id.len() <= 255 && !id.chars().any(|c| c.is_control()))
    })
}

/// Parse an `imap:` sync label into (remote folder, UIDVALIDITY,
/// UID): `imap:<validity>:<uid>` is the Inbox, and
/// `imap:<folder>:<validity>:<uid>` names its folder
/// (lowercased when written). `None` for non-IMAP labels and
/// malformed shapes, so a hostile store cannot smuggle a
/// folder name with controls into a SELECT.
pub fn parse_imap_label_identity(label: &str) -> Option<(String, Option<u64>, u64)> {
    let rest = label.strip_prefix("imap:")?;
    let (head, uid) = rest.rsplit_once(':')?;
    let uid: u64 = uid.parse().ok()?;
    if uid == 0 {
        return None;
    }
    // Inbox shape: the head is the validity alone.
    if head.is_empty() || head.bytes().all(|b| b.is_ascii_digit()) {
        return Some(("INBOX".to_string(), head.parse::<u64>().ok(), uid));
    }
    let (folder, validity) = head.rsplit_once(':')?;
    if folder.is_empty()
        || folder.chars().any(|c| c.is_control())
        || (!validity.is_empty() && !validity.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some((folder.to_string(), validity.parse::<u64>().ok(), uid))
}

/// Largest attachment body kept in the local store. Bigger
/// attachments keep their metadata only locally; when the
/// message came from IMAP they can be re-fetched on demand as a
/// single MIME part (see `protocol::refetch_attachment_with_client`)
/// and saved without ever entering the local store.
pub const MAX_STORED_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
/// Largest *claimed* attachment size accepted at ingest from
/// untrusted metadata (JMAP `size`, store-file JSON, TNEF
/// `PR_ATTACH_SIZE`). This matches the largest message this
/// client handles on any path (`interop::MAX_IMPORT_BYTES`,
/// `outbox_planner::MAX_OUTBOX_MESSAGE_BYTES`, both 256 MiB;
/// fetched/refetched mail is capped far lower at 64 MiB), so a
/// larger claim cannot describe an attachment this client
/// could ever import, fetch, or save: it is hostile or corrupt
/// metadata. Such claims are clamped, not refused, matching
/// the store loader's existing style (invalid MIME sections
/// dropped, oversized bodies demoted to metadata-only, content
/// types truncated): the message still loads, but the stored
/// size that display, audit, retention, quota, search, and
/// sieve decisions read is bounded. Sizes measured from bytes
/// actually in hand (MIME decode, re-fetch) are not claims and
/// are not clamped here. Downstream totals still saturate as
/// defense in depth against directly constructed values.
pub const MAX_CLAIMED_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;

/// Clamp an untrusted claimed attachment size to
/// [`MAX_CLAIMED_ATTACHMENT_BYTES`]; normal sizes pass through
/// untouched.
pub fn cap_claimed_attachment_bytes(claimed: u64) -> u64 {
    claimed.min(MAX_CLAIMED_ATTACHMENT_BYTES)
}
/// Leap-2 hostile-input bounds. A single imported/synced message
/// must never be able to force unbounded allocation, however it
/// is nested or however many parts/headers it claims.
pub const MAX_MIME_HEADERS: usize = 512;
pub const MAX_MIME_HEADER_BYTES: usize = 256 * 1024;
pub const MAX_MIME_PARTS: usize = 256;
pub const MAX_MIME_ATTACHMENTS: usize = 64;
pub const MAX_MIME_DEPTH: usize = 8;
pub const MAX_BODY_TEXT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOTAL_STORED_ATTACHMENT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_ADDRESSES_PER_FIELD: usize = 256;
pub const MAX_REFERENCES: usize = 64;
pub const MAX_SEARCH_TOKENS: usize = 16;
pub const MAX_RULES_PER_MESSAGE_LOG: usize = 256;

/// Strip controls and bidi/zero-width format characters from a
/// sender-supplied display string (subject, display name,
/// filename). These have no legitimate use there and are the
/// classic spoofing toolkit (e.g. U+202E reversing a filename
/// extension, U+200B hiding a lookalike sender). Ordinary
/// whitespace collapses to single spaces; length is capped by
/// characters, never splitting a scalar.
/// Invisible / bidi / tag format characters (extended set
/// parity with the other Crabby parsers).
fn is_invisible_format(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
        | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

pub fn sanitize_display_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(
        raw.len()
            .min(max_chars.saturating_mul(4).saturating_add(max_chars)),
    );
    let mut kept = 0usize;
    let mut last_space = true; // also trims leading space
    for c in raw.chars() {
        if is_invisible_format(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
            continue;
        }
        if kept >= max_chars {
            break;
        }
        out.push(c);
        kept += 1;
        last_space = false;
        if kept >= max_chars {
            // The cap is reached: anything left could only
            // add a trailing space (trimmed below) or break
            // on the next kept character, so a hostile tail
            // of invisible/space characters is never scanned.
            break;
        }
    }
    let end = out.trim_end().len();
    out.truncate(end);
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: u64,
    /// Decoded body when it fit the local-store cap; empty for
    /// metadata-only attachments (demo data, oversized parts).
    pub data: Vec<u8>,
    /// IMAP MIME section of this part (`2`, `2.1`, or `TEXT` for
    /// a single-part message), recorded at import so a
    /// metadata-only body can later be re-fetched with
    /// `BODY.PEEK[<section>]` alone. `None` for local/demo
    /// attachments and for mail imported before sections were
    /// recorded (those are discovered by one full-message fetch
    /// at re-fetch time, then backfilled here).
    pub mime_section: Option<String>,
    /// Normalized `Content-Transfer-Encoding` of the part
    /// (`base64`, `quoted-printable`, `7bit`, ...), needed to
    /// decode a re-fetched section body, which arrives without
    /// its part headers. `None` when unknown/local.
    pub transfer_encoding: Option<String>,
}

/// True for a section string safe to interpolate into
/// `BODY.PEEK[<section>]`: `TEXT`, or dot-separated non-zero
/// part numbers (`2`, `2.1.3`). Anything else (brackets,
/// whitespace, controls, empty components) is rejected, so a
/// hostile store file cannot inject IMAP syntax.
pub fn valid_mime_section(section: &str) -> bool {
    if section == "TEXT" {
        return true;
    }
    !section.is_empty()
        && section.len() <= 32
        && section.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 6
                && part.bytes().all(|b| b.is_ascii_digit())
                && part.bytes().next() != Some(b'0')
        })
}

impl Attachment {
    pub fn metadata(filename: &str, content_type: &str, size_bytes: u64) -> Attachment {
        Attachment {
            filename: filename.to_string(),
            content_type: content_type.to_string(),
            size_bytes,
            data: Vec::new(),
            mime_section: None,
            transfer_encoding: None,
        }
    }

    pub fn with_data(filename: &str, content_type: &str, data: Vec<u8>) -> Attachment {
        let size_bytes = data.len() as u64;
        let data = if data.len() <= MAX_STORED_ATTACHMENT_BYTES {
            data
        } else {
            Vec::new()
        };
        Attachment {
            filename: filename.to_string(),
            content_type: content_type.to_string(),
            size_bytes,
            data,
            mime_section: None,
            transfer_encoding: None,
        }
    }

    /// Record where this part lives on the IMAP server so its
    /// body can be re-fetched on demand when it is not stored
    /// locally. Invalid sections are dropped, never stored.
    pub fn with_remote_part(
        mut self,
        section: &str,
        transfer_encoding: Option<&str>,
    ) -> Attachment {
        if valid_mime_section(section) {
            self.mime_section = Some(section.to_string());
        }
        self.transfer_encoding = transfer_encoding
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty() && e.len() <= 32 && e.bytes().all(|b| b.is_ascii_graphic()));
        self
    }

    pub fn has_data(&self) -> bool {
        !self.data.is_empty() || self.size_bytes == 0
    }

    pub fn size_label(&self) -> String {
        human_bytes(self.size_bytes)
    }
}

/// Make a sender-supplied attachment name safe to write into a
/// downloads folder: no path separators, no leading dots, no
/// control or shell-hostile characters, bounded length. Never
/// returns an empty name.
pub fn sanitize_attachment_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned = sanitize_display_text(base, 240);
    let mut out: String = cleaned
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    out = out
        .trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' '])
        .trim()
        .to_string();
    if out.is_empty() {
        return "attachment".into();
    }
    // Windows reserved device names, with or without extension.
    let stem_raw = out.split('.').next().unwrap_or("");
    // Windows strips trailing spaces/dots from a stem and treats
    // superscript digits as digits for device names.
    let stem: String = stem_raw
        .trim_end_matches([' ', '.'])
        .chars()
        .map(|c| match c {
            '\u{b9}' => '1',
            '\u{b2}' => '2',
            '\u{b3}' => '3',
            c => c.to_ascii_uppercase(),
        })
        .collect();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) || (stem.len() == 4
        && (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.as_bytes()[3].is_ascii_digit())
    {
        out = format!("_{out}");
    }
    if out.chars().count() > 120 {
        // Truncate the stem, keep a short extension visible so
        // the file type is never disguised by the cap.
        let (stem, ext) = match out.rsplit_once('.') {
            Some((stem, ext)) if !ext.is_empty() && ext.chars().count() <= 16 => {
                (stem.to_string(), format!(".{ext}"))
            }
            _ => (out.clone(), String::new()),
        };
        let keep = 120usize.saturating_sub(ext.chars().count());
        out = format!("{}{}", stem.chars().take(keep).collect::<String>(), ext);
        out = out.trim_end_matches(['.', ' ']).to_string();
        if out.is_empty() {
            return "attachment".into();
        }
    }
    out
}

/// Best-effort content type from a filename extension, for
/// files the user attaches from disk.
pub fn guess_content_type(filename: &str) -> &'static str {
    match filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "txt" | "md" | "log" => "text/plain",
        "html" | "htm" => "text/html",
        "csv" => "text/csv",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "zip" => "application/zip",
        "ics" => "text/calendar",
        "mp3" => "audio/mpeg",
        "mp4" => "video/mp4",
        _ => "application/octet-stream",
    }
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// RFC 3834 `Auto-Submitted` value on an incoming message
/// (Leap-6). `no` means a human submitted it; every other
/// value marks automated mail that must never receive an
/// automatic reply (vacation or otherwise). Unknown extension
/// values are kept (bounded, token-only) and treated as
/// automated, per RFC 3834 section 5: a responder that does
/// not recognise the value must still not reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutoSubmitted {
    No,
    AutoGenerated,
    AutoReplied,
    AutoNotified,
    Other(String),
}

impl AutoSubmitted {
    /// Parse a header value: `auto-replied`,
    /// `auto-generated; owner-token=...`, comments and folding
    /// whitespace tolerated. `None` when no usable token.
    pub fn parse(value: &str) -> Option<AutoSubmitted> {
        // Strip RFC 5322 comments (nested, backslash-escaped).
        let mut cleaned = String::new();
        let mut depth = 0usize;
        let mut chars = value.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' if depth > 0 => {
                    chars.next();
                }
                '(' => depth = depth.saturating_add(1).min(16),
                ')' => depth = depth.saturating_sub(1),
                c if depth == 0 => cleaned.push(c),
                _ => {}
            }
            if cleaned.len() > 1024 {
                break;
            }
        }
        let token = cleaned.split(';').next()?.trim().to_ascii_lowercase();
        if token.is_empty()
            || token.len() > 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        Some(match token.as_str() {
            "no" => AutoSubmitted::No,
            "auto-generated" => AutoSubmitted::AutoGenerated,
            "auto-replied" => AutoSubmitted::AutoReplied,
            "auto-notified" => AutoSubmitted::AutoNotified,
            _ => AutoSubmitted::Other(token),
        })
    }
    /// Wire token for persistence / display.
    pub fn as_str(&self) -> &str {
        match self {
            AutoSubmitted::No => "no",
            AutoSubmitted::AutoGenerated => "auto-generated",
            AutoSubmitted::AutoReplied => "auto-replied",
            AutoSubmitted::AutoNotified => "auto-notified",
            AutoSubmitted::Other(t) => t,
        }
    }
    /// True when an automatic reply must be suppressed.
    pub fn is_automated(&self) -> bool {
        !matches!(self, AutoSubmitted::No)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Message {
    pub id: MessageId,
    pub account_id: AccountId,
    pub folder_id: FolderId,
    /// RFC 5322 `Message-ID` header value, without angle brackets.
    pub message_id_header: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub from: Address,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub bcc: Vec<Address>,
    pub subject: String,
    pub date_unix: i64,
    pub body_text: String,
    /// Original HTML part, when present. The reading pane never
    /// renders it as HTML; HTML-only mail shows
    /// [`html_to_safe_text`] output instead.
    pub body_html: Option<String>,
    pub flags: Flags,
    pub attachments: Vec<Attachment>,
    pub labels: Vec<String>,
    /// CONDSTORE per-message modseq last seen from the server
    /// (RFC 7162), when known. Drives conditional
    /// `UID STORE (UNCHANGEDSINCE m)` flag pushes so another
    /// client's edit is reported as a conflict instead of
    /// being silently overwritten. `None` for local mail and
    /// servers/folders without permanent modseqs.
    pub modseq: Option<u64>,
    /// Raw `List-Unsubscribe` header value (RFC 2369), kept so
    /// the reading pane can offer unsubscribe without the
    /// original headers. Never fetched automatically.
    pub list_unsubscribe: Option<String>,
    /// `List-Unsubscribe-Post: List-Unsubscribe=One-Click`
    /// (RFC 8058) was present.
    pub list_unsubscribe_post: bool,
    /// Raw `List-Id` header value (RFC 2919), when present.
    pub list_id: Option<String>,
    /// RFC 3834 `Auto-Submitted` on the incoming message
    /// (Leap-6); `None` when the header was absent/unusable.
    pub auto_submitted: Option<AutoSubmitted>,
    /// Sender authentication verdict recorded at import time
    /// (Leap-8, see [`authentication`]): SPF/DKIM/DMARC as the
    /// receiving server recorded them. `None` when the message
    /// carried no auth headers (local/demo/older-store mail),
    /// which is not a failure and never banners.
    pub authentication: Option<SenderAuthentication>,
    /// Raw `Autocrypt:` header value (Leap-16), kept verbatim
    /// (bounded) so peer-key harvesting can run on receipt and
    /// be re-run later without the original headers. `None`
    /// when absent; presence alone is not trust — harvesting
    /// validates addr==From and imports unverified.
    pub autocrypt: Option<String>,
    /// Raw `Autocrypt-Gossip:` header values (bounded count),
    /// for Cc'd peers' keys on encrypted mail.
    pub autocrypt_gossip: Vec<String>,
    /// Leap-26: raw ARC header lines (`ARC-Seal: ...` etc.),
    /// bounded, kept so the reading pane can validate the
    /// chain structure later. Presence is not trust: no
    /// cryptographic verification is claimed.
    pub arc_headers: Vec<String>,
    /// Leap-26: machine-readable report part
    /// (`message/delivery-status` or
    /// `message/disposition-notification`), bounded, when
    /// the message carried one.
    pub report_body: Option<String>,
    /// Leap-28: one-line TNEF (winmail.dat) decode summary
    /// when the message carried an `application/ms-tnef`
    /// part that was expanded into real attachments/body.
    pub tnef_summary: Option<String>,
    /// Leap-28: one-line S/MIME assessment summary when the
    /// message carried a CMS part. Signature verification
    /// only; chain trust is never claimed.
    pub smime_summary: Option<String>,
    /// Leap-30: raw RFC 2369 `List-Post` / `List-Help` /
    /// `List-Subscribe` header values, bounded. Targets are
    /// parsed and assessed in `leap30`; nothing is ever
    /// fetched or followed automatically.
    pub list_post: Option<String>,
    pub list_help: Option<String>,
    pub list_subscribe: Option<String>,
}

impl Message {
    /// Automated mail (RFC 3834): never auto-reply to it.
    pub fn is_automated(&self) -> bool {
        self.auto_submitted
            .as_ref()
            .is_some_and(|a| a.is_automated())
    }
    pub fn is_unread(&self) -> bool {
        !self.flags.read
    }
    pub fn has_attachment(&self) -> bool {
        !self.attachments.is_empty()
    }
    /// True when there is no usable plain-text part but an HTML
    /// part exists (shown as safe extracted text).
    pub fn is_html_only(&self) -> bool {
        self.body_text.trim().is_empty()
            && self
                .body_html
                .as_deref()
                .is_some_and(|h| !h.trim().is_empty())
    }

    /// Body for display: the plain-text part when present,
    /// otherwise safe text extracted from the HTML part.
    pub fn display_body(&self) -> String {
        if !self.body_text.trim().is_empty() {
            return self.body_text.clone();
        }
        match &self.body_html {
            Some(html) => html_to_safe_text(html),
            None => String::new(),
        }
    }

    /// One-line preview: body whitespace collapsed, truncated.
    pub fn snippet(&self, max_chars: usize) -> String {
        let flat: String = self
            .display_body()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        if flat.chars().count() <= max_chars {
            flat
        } else {
            let cut: String = flat.chars().take(max_chars.saturating_sub(1)).collect();
            format!("{}…", cut.trim_end())
        }
    }
    pub fn subject_display(&self) -> &str {
        if self.subject.trim().is_empty() {
            "(no subject)"
        } else {
            &self.subject
        }
    }
}

/// Convert an HTML mail body to safe plain text for display.
///
/// This is deliberately not a renderer: `script`/`style`/`head`
/// content is dropped, every tag is stripped, links keep only
/// their visible text (hrefs are never followed or shown as
/// actionable), images contribute nothing, and entities are
/// decoded. Block elements become line breaks and list items
/// get a "- " prefix, so structure survives without any remote
/// content loading. Output is capped so a hostile body cannot
/// blow up the reading pane.
pub fn html_to_safe_text(html: &str) -> String {
    const MAX_OUT: usize = 200_000;
    let lower = html.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0usize;
    let bytes = html.as_bytes();
    while i < bytes.len() && out.len() < MAX_OUT {
        if bytes[i] == b'<' {
            // Comment: drop through -->.
            if lower[i..].starts_with("<!--") {
                match lower[i + 4..].find("-->") {
                    Some(end) => {
                        i += 4 + end + 3;
                        continue;
                    }
                    None => break,
                }
            }
            let Some(gt) = html[i..].find('>') else {
                break;
            };
            let tag_inner = html[i + 1..i + gt].trim();
            let closing = tag_inner.starts_with('/');
            let name: String = tag_inner
                .trim_start_matches('/')
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_ascii_lowercase();
            i += gt + 1;
            match name.as_str() {
                // Drop element content entirely.
                "script" | "style" | "head" | "title" if !closing => {
                    let close = format!("</{name}");
                    match lower[i..].find(&close) {
                        Some(end) => {
                            i += end;
                            if let Some(gt2) = html[i..].find('>') {
                                i += gt2 + 1;
                            } else {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                "br" => out.push('\n'),
                "li" if !closing => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("- ");
                }
                "p" | "div" | "tr" | "table" | "ul" | "ol" | "blockquote" | "h1" | "h2" | "h3"
                | "h4" | "h5" | "h6" | "pre" | "section" | "article" => {
                    if !out.is_empty() && !out.ends_with("\n\n") {
                        out.push_str("\n\n");
                    }
                }
                "td" | "th" if closing => out.push_str("  "),
                _ => {}
            }
        } else if bytes[i] == b'&' {
            // Entity: &name; / &#123; / &#x1f600;
            let rest = &html[i..];
            // Search only the entity window: an unbounded
            // find(';') rescanned the whole remaining body
            // for every '&' with no ';' after it (quadratic
            // on a body of bare ampersands). Search bytes,
            // not a &str slice: byte 13 can fall inside a
            // multibyte char (`&a` + six `é` + `;`), and
            // slicing there panicked.
            let window = &rest.as_bytes()[..rest.len().min(13)];
            let semi = window.iter().position(|&b| b == b';');
            match semi {
                Some(n) => {
                    let entity = &rest[1..n];
                    let decoded: Option<String> = match entity {
                        "amp" => Some("&".into()),
                        "lt" => Some("<".into()),
                        "gt" => Some(">".into()),
                        "quot" => Some("\"".into()),
                        "apos" => Some("'".into()),
                        "nbsp" => Some(" ".into()),
                        "mdash" => Some("-".into()),
                        "ndash" => Some("-".into()),
                        "hellip" => Some("...".into()),
                        "copy" => Some("(c)".into()),
                        _ => entity
                            .strip_prefix("#x")
                            .or_else(|| entity.strip_prefix("#X"))
                            .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                            .or_else(|| {
                                entity
                                    .strip_prefix('#')
                                    .and_then(|dec| dec.parse::<u32>().ok())
                            })
                            .and_then(char::from_u32)
                            .map(|c| c.to_string()),
                    };
                    match decoded {
                        Some(text) => {
                            out.push_str(&text);
                            i += n + 1;
                        }
                        None => {
                            out.push('&');
                            i += 1;
                        }
                    }
                }
                None => {
                    out.push('&');
                    i += 1;
                }
            }
        } else {
            // Copy one UTF-8 char.
            let ch_len = utf8_len(bytes[i]);
            let end = (i + ch_len).min(bytes.len());
            out.push_str(&String::from_utf8_lossy(&bytes[i..end]));
            i = end;
        }
    }
    // Normalize: trim each line, collapse 3+ blank lines.
    let mut lines: Vec<String> = Vec::new();
    for line in out.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            if lines.last().is_some_and(|l: &String| !l.is_empty()) {
                lines.push(String::new());
            }
        } else {
            lines.push(line);
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

fn utf8_len(first: u8) -> usize {
    foundation::text::utf8_len(first)
}

/// Strip `Re:` / `Fwd:` / `Fw:` prefixes and `[list]` tags,
/// repeatedly, for thread grouping.
pub fn normalize_subject(subject: &str) -> String {
    let mut s = subject.trim().to_string();
    loop {
        let lower = s.to_ascii_lowercase();
        let mut stripped = None;
        for prefix in ["re:", "fwd:", "fw:"] {
            if lower.starts_with(prefix) {
                stripped = Some(s[prefix.len()..].trim_start().to_string());
                break;
            }
        }
        if stripped.is_none() && s.starts_with('[') {
            if let Some(end) = s.find(']') {
                stripped = Some(s[end + 1..].trim_start().to_string());
            }
        }
        match stripped {
            Some(next) if next != s => s = next,
            _ => break,
        }
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn is_reply_subject(subject: &str) -> bool {
    let lower = subject.trim().to_ascii_lowercase();
    lower.starts_with("re:") || lower.starts_with("fwd:") || lower.starts_with("fw:")
}

// ---------- the store ----------

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MailStore {
    pub accounts: Vec<Account>,
    pub folders: Vec<Folder>,
    pub messages: Vec<Message>,
    pub drafts: Vec<ComposeDraft>,
    pub rules: Vec<Rule>,
    /// Persistent offline outbox (envelope + raw message, never
    /// credentials). Drained by `protocol::send_queued`.
    pub outbox_queue: Vec<QueuedMessage>,
    /// Incremental-sync state per remote folder (CONDSTORE
    /// modseq, UIDVALIDITY, last UID).
    pub folder_sync: Vec<FolderSyncState>,
    /// Sent mail awaiting APPEND to the server Sent folder.
    pub pending_appends: Vec<PendingAppend>,
    /// Local flag edits on server mail awaiting `UID STORE`.
    pub pending_flag_changes: Vec<PendingFlagChange>,
    /// Permanent local deletions awaiting `UID EXPUNGE`.
    pub pending_expunges: Vec<PendingExpunge>,
    /// Leap-24: local flag/move/delete edits on JMAP mail
    /// awaiting `Email/set` push.
    pub pending_jmap_edits: Vec<PendingJmapEdit>,
    /// Leap-24: VacationResponse updates awaiting the next
    /// JMAP sync cycle, one per account.
    pub pending_vacation: Vec<PendingVacation>,
    /// Locally snoozed messages (hidden until their deadline).
    pub snoozed: SnoozeQueue,
    /// Leap-3: drafts scheduled for later send (still drafts
    /// until the deadline drains them to the Outbox).
    pub scheduled_sends: ScheduledSendQueue,
    /// Leap-3: sent mail watched for a reply (follow-up nudge).
    pub follow_ups: FollowUpQueue,
    /// Leap-3: sender allow/block list (local verdicts only;
    /// blocking never deletes or reports mail by itself).
    pub sender_list: SenderList,
    /// Leap-6: vacation-reply suppression ledger (per-sender
    /// last-reply times for the RFC 5230 `:days` window).
    pub vacation_replies: crate::sieve::VacationLedger,
    /// Leap-7: stored vacation auto-reply configuration
    /// (disabled by default; trigger queues Outbox drafts).
    pub vacation: crate::sieve::VacationConfig,
    /// Leap-15: last server-reported IMAP quota per account/root
    /// (RFC 2087/9208), refreshed best-effort by the sync cycle.
    /// Absent in older stores: quota unknown, never assumed ok.
    pub quota: crate::quota::QuotaBook,
    /// Account shown on launch (multi-account switching).
    /// `None` in older stores: the GUI falls back to the first
    /// configured account, then the first account.
    pub active_account_id: Option<AccountId>,
    /// Leap-25 user-saved searches (smart folders beyond
    /// the builtins). Absent in older stores: none saved.
    pub saved_searches: Vec<SavedSearch>,
    /// Leap-26 contacts (persisted as vCard text) and the
    /// CardDAV account config/state (never the password).
    pub address_book: AddressBook,
    pub carddav: Option<crate::carddav_sync::CardDavConfig>,
    /// Leap-29 conversation-view preference (enabled +
    /// collapsed thread roots), serialized by
    /// [`ConversationViewState`]. Absent in older stores:
    /// flat list.
    pub conversation_view: ConversationViewState,
    /// Leap-31 S/MIME public-certificate store (private keys
    /// are never imported or stored; keychain handles only).
    pub cert_store: CertStore,
    /// Leap-31 canned-response template library.
    pub template_library: TemplateLibrary,
    /// Leap-32 smart-folder book (pinned/editable/JSON over
    /// operator queries; Leap-25 saved searches remain).
    pub smart_folders: SmartFolderBook,
    /// Leap-33 per-folder retention policies + legal holds.
    pub folder_policies: FolderPolicyBook,
    /// Leap-33 identities/signatures (no private keys).
    pub identities: IdentityBook,
    next_id: u64,
}

impl MailStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn fresh_id(&mut self, prefix: &str) -> String {
        self.next_id += 1;
        format!("{prefix}-{}", self.next_id)
    }

    /// Add an account and its seven system folders.
    pub fn add_account(&mut self, display_name: &str, email: &str) -> AccountId {
        let id = self.fresh_id("account");
        self.accounts.push(Account {
            id: id.clone(),
            display_name: display_name.to_string(),
            email: email.to_string(),
            imap: None,
            smtp: None,
            pop3: None,
            jmap: None,
            sync_state: SyncState::NotConfigured,
            auth_method: AuthMethod::Password,
        });
        if self.active_account_id.is_none() {
            self.active_account_id = Some(id.clone());
        }
        for kind in FolderKind::SYSTEM {
            self.folders.push(Folder {
                id: format!("{id}-{}", kind.as_str()),
                account_id: id.clone(),
                name: kind.label().to_string(),
                kind,
                parent_id: None,
                remote_status: None,
                remote_id: None,
            });
        }
        id
    }

    /// The account to show first: the persisted active account
    /// when it still exists.
    pub fn active_account(&self) -> Option<&Account> {
        self.active_account_id
            .as_deref()
            .and_then(|id| self.account(id))
    }

    pub fn set_active_account(&mut self, id: &str) -> bool {
        if self.account(id).is_some() {
            self.active_account_id = Some(id.to_string());
            true
        } else {
            false
        }
    }

    pub fn account(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    pub fn folder(&self, id: &str) -> Option<&Folder> {
        self.folders.iter().find(|f| f.id == id)
    }

    pub fn system_folder(&self, account_id: &str, kind: FolderKind) -> Option<&Folder> {
        self.folders
            .iter()
            .find(|f| f.account_id == account_id && f.kind == kind)
    }

    pub fn account_folders(&self, account_id: &str) -> Vec<&Folder> {
        self.folders
            .iter()
            .filter(|f| f.account_id == account_id)
            .collect()
    }

    pub fn add_custom_folder(
        &mut self,
        account_id: &str,
        name: &str,
        parent_id: Option<&str>,
    ) -> Result<FolderId, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("folder name is empty".into());
        }
        if self.account(account_id).is_none() {
            return Err(format!("unknown account {account_id}"));
        }
        if let Some(pid) = parent_id {
            if self.folder(pid).is_none() {
                return Err(format!("unknown parent folder {pid}"));
            }
        }
        let dup = self.folders.iter().any(|f| {
            f.account_id == account_id
                && f.parent_id.as_deref() == parent_id
                && f.name.eq_ignore_ascii_case(name)
        });
        if dup {
            return Err(format!("a folder named {name:?} already exists here"));
        }
        let id = self.fresh_id("folder");
        self.folders.push(Folder {
            id: id.clone(),
            account_id: account_id.to_string(),
            name: name.to_string(),
            kind: FolderKind::Custom,
            parent_id: parent_id.map(str::to_string),
            remote_status: None,
            remote_id: None,
        });
        Ok(id)
    }

    /// Insert a message; assigns an id when `msg.id` is empty.
    /// Returns the stored id.
    pub fn add_message(&mut self, mut msg: Message) -> MessageId {
        if msg.id.is_empty() {
            msg.id = self.fresh_id("msg");
        }
        let id = msg.id.clone();
        self.messages.push(msg);
        id
    }

    pub fn message(&self, id: &str) -> Option<&Message> {
        self.messages.iter().find(|m| m.id == id)
    }

    pub fn message_mut(&mut self, id: &str) -> Option<&mut Message> {
        self.messages.iter_mut().find(|m| m.id == id)
    }

    /// Messages in a folder, newest first.
    pub fn folder_messages(&self, folder_id: &str) -> Vec<&Message> {
        let mut out: Vec<&Message> = self
            .messages
            .iter()
            .filter(|m| m.folder_id == folder_id)
            .collect();
        out.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| b.id.cmp(&a.id)));
        out
    }

    pub fn unread_count(&self, folder_id: &str) -> usize {
        self.messages
            .iter()
            .filter(|m| m.folder_id == folder_id && m.is_unread())
            .count()
    }

    /// Unread count excluding messages snoozed past `now_unix`
    /// (they are hidden until they wake).
    pub fn unread_count_at(&self, folder_id: &str, now_unix: i64) -> usize {
        self.messages
            .iter()
            .filter(|m| {
                m.folder_id == folder_id
                    && m.is_unread()
                    && !self.snoozed.is_snoozed(&m.id, now_unix)
            })
            .count()
    }

    pub fn is_snoozed(&self, id: &str, now_unix: i64) -> bool {
        self.snoozed.is_snoozed(id, now_unix)
    }

    /// Wake every snoozed message whose deadline passed.
    /// Returns the woken ids (they reappear in their folders).
    pub fn wake_snoozed(&mut self, now_unix: i64) -> Vec<MessageId> {
        self.snoozed.wake_due(now_unix)
    }

    /// Record a flag delta for the next sync when the message
    /// has a server copy (`imap:` label). Local/demo mail is
    /// never queued. Deltas coalesce per message and cancel
    /// out when the user toggles back before syncing.
    fn enqueue_flag_delta(&mut self, id: &str, add: Flags, remove: Flags) {
        let Some(msg) = self.message(id) else { return };
        if !msg
            .labels
            .iter()
            .any(|l| parse_imap_label_identity(l).is_some())
        {
            // Leap-24: JMAP mail queues a keyword delta for
            // the next Email/set push instead.
            self.enqueue_jmap_keyword_delta(id, add, remove);
            return;
        }
        let account_id = msg.account_id.clone();
        // \Deleted travels as a PendingExpunge, never a flag delta.
        let add = Flags {
            deleted: false,
            ..add
        };
        let remove = Flags {
            deleted: false,
            ..remove
        };
        match self
            .pending_flag_changes
            .iter_mut()
            .find(|c| c.account_id == account_id && c.message_id == id)
        {
            Some(existing) => existing.absorb(add, remove),
            None => self.pending_flag_changes.push(PendingFlagChange {
                account_id,
                message_id: id.to_string(),
                add,
                remove,
            }),
        }
        self.pending_flag_changes
            .retain(|c| !(c.add.is_empty() && c.remove.is_empty()));
    }

    pub fn mark_read(&mut self, id: &str, read: bool) -> bool {
        let Some(m) = self.message_mut(id) else {
            return false;
        };
        if m.flags.read == read {
            return true;
        }
        m.flags.read = read;
        let seen = Flags {
            read: true,
            ..Flags::default()
        };
        if read {
            self.enqueue_flag_delta(id, seen, Flags::default());
        } else {
            self.enqueue_flag_delta(id, Flags::default(), seen);
        }
        true
    }

    pub fn set_flagged(&mut self, id: &str, flagged: bool) -> bool {
        let Some(m) = self.message_mut(id) else {
            return false;
        };
        if m.flags.flagged == flagged {
            return true;
        }
        m.flags.flagged = flagged;
        let flag = Flags {
            flagged: true,
            ..Flags::default()
        };
        if flagged {
            self.enqueue_flag_delta(id, flag, Flags::default());
        } else {
            self.enqueue_flag_delta(id, Flags::default(), flag);
        }
        true
    }

    /// Toggle the flag/star. Returns the new state.
    pub fn toggle_flag(&mut self, id: &str) -> Option<bool> {
        let next = !self.message(id)?.flags.flagged;
        self.set_flagged(id, next).then_some(next)
    }

    /// Re-apply still-pending local flag deltas on top of the
    /// server flags a sync/IDLE refresh just wrote, so an
    /// unpushed edit stays visible (and queued) instead of
    /// appearing reverted until the next successful push.
    pub fn reapply_pending_flag_changes(&mut self) {
        for change in self.pending_flag_changes.clone() {
            if let Some(msg) = self
                .messages
                .iter_mut()
                .find(|m| m.id == change.message_id && m.account_id == change.account_id)
            {
                msg.flags.apply_delta(change.add, change.remove);
            }
        }
    }

    /// Leap-24: queue a keyword delta for JMAP mail.
    /// `\\Deleted` never travels here (permanent deletion is
    /// a destroy edit). Local/demo mail is never queued.
    fn enqueue_jmap_keyword_delta(&mut self, id: &str, add: Flags, remove: Flags) {
        let Some(msg) = self.message(id) else { return };
        let Some(email_id) = jmap_email_id_from_labels(&msg.labels).map(str::to_string) else {
            return;
        };
        let account_id = msg.account_id.clone();
        let add_kw = crate::jmap::keywords_from_flags(Flags {
            deleted: false,
            ..add
        });
        let remove_kw = crate::jmap::keywords_from_flags(Flags {
            deleted: false,
            ..remove
        });
        if add_kw.is_empty() && remove_kw.is_empty() {
            return;
        }
        let now = crate::now_unix();
        match self
            .pending_jmap_edits
            .iter_mut()
            .find(|e| e.account_id == account_id && e.email_id == email_id)
        {
            Some(existing) => {
                if existing.destroy {
                    return;
                }
                existing.message_id = Some(id.to_string());
                existing.absorb_keywords(&add_kw, &remove_kw);
            }
            None => {
                let mut edit = PendingJmapEdit::new(&account_id, &email_id, Some(id), now);
                edit.absorb_keywords(&add_kw, &remove_kw);
                self.pending_jmap_edits.push(edit);
            }
        }
        self.pending_jmap_edits.retain(|e| !e.is_empty());
    }

    /// Leap-24: pending JMAP edits for one account, in
    /// queue order.
    pub fn pending_jmap_edits_for(&self, account_id: &str) -> Vec<&PendingJmapEdit> {
        self.pending_jmap_edits
            .iter()
            .filter(|e| e.account_id == account_id)
            .collect()
    }

    /// Leap-24: re-apply still-pending JMAP edits on top of
    /// the server state a sync pull just wrote, so an
    /// unpushed flag/move stays visible (and queued) instead
    /// of appearing reverted. Destroy edits have no local
    /// copy to re-apply; the pull guard in `jmap_sync`
    /// keeps a pending-destroy email from resurrecting.
    pub fn reapply_pending_jmap_edits(&mut self) {
        if !self.pending_jmap_edits.iter().any(|e| !e.destroy) {
            return;
        }
        // First message per (account, JMAP email id), indexed
        // once: scanning every message (and re-parsing its
        // labels) per pending edit was edits x messages, and
        // the whole queue was cloned to do it. Edits mutate
        // only flags/folder, never account/labels, so the
        // index stays valid; duplicate identities still
        // resolve to the first message, and edits for one
        // message still apply in queue order.
        let mut first_by_identity: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        for (i, m) in self.messages.iter().enumerate() {
            if let Some(email_id) = jmap_email_id_from_labels(&m.labels) {
                first_by_identity
                    .entry((m.account_id.clone(), email_id.to_string()))
                    .or_insert(i);
            }
        }
        for edit_idx in 0..self.pending_jmap_edits.len() {
            let (msg_idx, add, remove, dest) = {
                let edit = &self.pending_jmap_edits[edit_idx];
                if edit.destroy {
                    continue;
                }
                let Some(&msg_idx) =
                    first_by_identity.get(&(edit.account_id.clone(), edit.email_id.clone()))
                else {
                    continue;
                };
                let (add, _) = crate::jmap::flags_from_keywords(&edit.add_keywords);
                let (remove, _) = crate::jmap::flags_from_keywords(&edit.remove_keywords);
                (msg_idx, add, remove, edit.move_to_folder_id.clone())
            };
            let msg = &mut self.messages[msg_idx];
            msg.flags.apply_delta(add, remove);
            if let Some(dest) = dest {
                msg.folder_id = dest;
            }
        }
    }

    /// Leap-24: queue a VacationResponse update for the
    /// next JMAP sync cycle (latest wins per account).
    /// Returns the replaced queued value, if any, so an
    /// agent undo can restore it.
    pub fn queue_vacation_response(
        &mut self,
        account_id: &str,
        vacation: JmapVacation,
        now_unix: i64,
    ) -> Option<PendingVacation> {
        let pending = PendingVacation {
            account_id: account_id.to_string(),
            vacation,
            queued_unix: now_unix,
            attempts: 0,
            last_error: None,
        };
        match self
            .pending_vacation
            .iter_mut()
            .find(|p| p.account_id == account_id)
        {
            Some(existing) => Some(std::mem::replace(existing, pending)),
            None => {
                self.pending_vacation.push(pending);
                None
            }
        }
    }

    /// Leap-24: drop a queued VacationResponse update
    /// (agent undo / user cancel). Returns what was dropped.
    pub fn cancel_pending_vacation(&mut self, account_id: &str) -> Option<PendingVacation> {
        let index = self
            .pending_vacation
            .iter()
            .position(|p| p.account_id == account_id)?;
        Some(self.pending_vacation.remove(index))
    }

    /// Host half of the local vacation reply (the GUI surface
    /// Leap-7 left owed): run the stored [`VacationConfig`]
    /// over one account's Inbox after a sync cycle lands new
    /// mail. Queued replies materialize exactly like a GUI
    /// send — a persistent [`QueuedMessage`] in
    /// `outbox_queue` plus its Outbox message — and are never
    /// sent here; the next sync cycle drains them. The
    /// suppression ledger is updated by the trigger itself,
    /// so re-running over the same Inbox queues nothing twice.
    /// A queueing failure is named in the report's suppressed
    /// list (the ledger entry stands, conservatively: no
    /// duplicate auto-reply) and the draft is kept in Drafts
    /// so the user can send it by hand. Inactive configs
    /// (disabled/window/invalid) change nothing.
    pub fn run_local_vacation_trigger(
        &mut self,
        account_id: &str,
        now_unix: i64,
    ) -> crate::sieve::VacationTriggerReport {
        let inbox_ids: std::collections::HashSet<&str> = self
            .folders
            .iter()
            .filter(|f| f.account_id == account_id && f.kind == FolderKind::Inbox)
            .map(|f| f.id.as_str())
            .collect();
        // Newest first, so the bounded batch spends itself on
        // fresh arrivals rather than old Inbox backlog.
        let mut messages: Vec<Message> = self
            .messages
            .iter()
            .filter(|m| m.account_id == account_id && inbox_ids.contains(m.folder_id.as_str()))
            .cloned()
            .collect();
        messages.sort_by(|a, b| b.date_unix.cmp(&a.date_unix));
        let own: Vec<String> = self.accounts.iter().map(|a| a.email.clone()).collect();
        let own_refs: Vec<&str> = own.iter().map(|e| e.as_str()).collect();
        let config = self.vacation.clone();
        let mut ledger = std::mem::take(&mut self.vacation_replies);
        let mut next = 0usize;
        let existing: std::collections::HashSet<&str> = self
            .drafts
            .iter()
            .map(|d| d.id.as_str())
            .chain(self.outbox_queue.iter().map(|q| q.draft_id.as_str()))
            .collect();
        let (drafts, mut report) = crate::sieve::run_vacation_trigger(
            &config,
            &messages,
            &own_refs,
            &mut ledger,
            account_id,
            now_unix,
            || loop {
                next += 1;
                let id = format!("vacation-{now_unix}-{next}");
                if !existing.contains(id.as_str()) {
                    break id;
                }
            },
        );
        self.vacation_replies = ledger;
        if report.inactive.is_some() {
            return report;
        }
        let from = match self.account(account_id) {
            Some(a) => Address::new(Some(&a.display_name), &a.email),
            None => Address::new(Some("Demo User"), "demo@crabby.local"),
        };
        let outbox_id = self
            .system_folder(account_id, FolderKind::Outbox)
            .map(|f| f.id.clone());
        for draft in drafts {
            let recipient = draft.to.first().cloned().unwrap_or_default();
            let outgoing = OutgoingMessage::from_draft(&draft, from.clone(), now_unix);
            let queued = draft
                .parsed_send_options()
                .map_err(crate::MailError::InvalidInput)
                .and_then(|options| {
                    QueuedMessage::new_with_options(
                        &format!("queue-{}", draft.id),
                        account_id,
                        &draft.id,
                        &outgoing,
                        now_unix,
                        options,
                    )
                });
            match queued {
                Ok(queued) => {
                    self.outbox_queue.retain(|q| q.id != queued.id);
                    self.outbox_queue.push(queued);
                    if let Some(outbox) = &outbox_id {
                        let mut msg = draft.to_message(outbox, from.clone(), now_unix);
                        msg.id = format!("outbox-{}", draft.id);
                        msg.flags.draft = false;
                        self.messages.retain(|m| m.id != msg.id);
                        self.messages.push(msg);
                    }
                }
                Err(e) => {
                    report.queued.retain(|(_, to)| to != &recipient);
                    report
                        .suppressed
                        .push((draft.id.clone(), format!("queue failed: {e}")));
                    self.drafts.push(draft);
                }
            }
        }
        report
    }

    pub fn move_message(&mut self, id: &str, folder_id: &str) -> bool {
        let Some(dest) = self.folder(folder_id).cloned() else {
            return false;
        };
        let Some(msg) = self.message(id).cloned() else {
            return false;
        };
        if msg.folder_id == folder_id {
            return true;
        }
        let source_folder_id = msg.folder_id.clone();
        match self.message_mut(id) {
            Some(m) => m.folder_id = folder_id.to_string(),
            None => return false,
        }
        // Leap-24: filing JMAP mail queues a mailbox move
        // for the next Email/set push. The local-only Outbox
        // is never pushed (like IMAP pending moves), and a
        // cross-account filing is a local copy move, not a
        // server move.
        if dest.kind != FolderKind::Outbox && dest.account_id == msg.account_id {
            if let Some(email_id) = jmap_email_id_from_labels(&msg.labels).map(str::to_string) {
                let now = crate::now_unix();
                match self
                    .pending_jmap_edits
                    .iter_mut()
                    .find(|e| e.account_id == msg.account_id && e.email_id == email_id)
                {
                    Some(existing) => {
                        if !existing.destroy {
                            if existing.move_to_folder_id.is_none() {
                                existing.move_from_folder_id = Some(source_folder_id);
                            }
                            existing.move_to_folder_id = Some(folder_id.to_string());
                            existing.message_id = Some(id.to_string());
                        }
                    }
                    None => {
                        let mut edit =
                            PendingJmapEdit::new(&msg.account_id, &email_id, Some(id), now);
                        edit.move_from_folder_id = Some(source_folder_id);
                        edit.move_to_folder_id = Some(folder_id.to_string());
                        self.pending_jmap_edits.push(edit);
                    }
                }
            }
        }
        true
    }

    /// Move to the owning account's Trash. Already in Trash means
    /// the caller should offer permanent deletion instead.
    pub fn trash_message(&mut self, id: &str) -> bool {
        let Some(account_id) = self.message(id).map(|m| m.account_id.clone()) else {
            return false;
        };
        let Some(trash) = self
            .system_folder(&account_id, FolderKind::Trash)
            .map(|f| f.id.clone())
        else {
            return false;
        };
        if self.message(id).map(|m| m.folder_id.as_str()) == Some(trash.as_str()) {
            return false;
        }
        self.move_message(id, &trash)
    }

    /// Delete locally for good. Server mail also queues a
    /// [`PendingExpunge`] (capturing its remote identity
    /// before the message goes) so the next sync removes the
    /// server copy instead of re-importing it; any pending
    /// flag delta for the message is dropped as moot.
    pub fn delete_permanently(&mut self, id: &str) -> bool {
        let Some(msg) = self.message(id).cloned() else {
            return false;
        };
        if let Some((remote_folder, uid_validity, uid)) =
            msg.labels.iter().find_map(|l| parse_imap_label_identity(l))
        {
            let pending = PendingExpunge {
                account_id: msg.account_id.clone(),
                remote_folder,
                uid_validity,
                uid,
            };
            if !self.pending_expunges.contains(&pending) {
                self.pending_expunges.push(pending);
            }
        }
        // Leap-24: JMAP mail queues a destroy edit capturing
        // the remote id before the local copy goes; it
        // supersedes any pending flag/move edit.
        if let Some(email_id) = jmap_email_id_from_labels(&msg.labels).map(str::to_string) {
            self.pending_jmap_edits
                .retain(|e| !(e.account_id == msg.account_id && e.email_id == email_id));
            let mut edit =
                PendingJmapEdit::new(&msg.account_id, &email_id, None, crate::now_unix());
            edit.destroy = true;
            self.pending_jmap_edits.push(edit);
        }
        self.pending_flag_changes.retain(|c| c.message_id != id);
        let before = self.messages.len();
        self.messages.retain(|m| m.id != id);
        self.messages.len() != before
    }

    pub fn search(&self, query: &SearchQuery) -> Vec<&Message> {
        // Bounded, Unicode-aware matching: at most
        // MAX_SEARCH_TOKENS tokens of bounded length, folded
        // with full Unicode lowercase (not ASCII-only, so
        // accented senders/subjects are findable).
        let tokens: Vec<String> = query
            .text
            .to_lowercase()
            .split_whitespace()
            .take(MAX_SEARCH_TOKENS)
            .map(|t| t.chars().take(128).collect())
            .collect();
        let from_needle = query
            .from_contains
            .as_ref()
            .map(|s| s.chars().take(256).collect::<String>().to_lowercase());
        let mut out: Vec<&Message> = self
            .messages
            .iter()
            .filter(|m| {
                if let Some(fid) = &query.folder_id {
                    if &m.folder_id != fid {
                        return false;
                    }
                }
                if query.unread_only && !m.is_unread() {
                    return false;
                }
                if query.flagged_only && !m.flags.flagged {
                    return false;
                }
                if query.has_attachment && !m.has_attachment() {
                    return false;
                }
                if let Some(after) = query.after_unix {
                    if m.date_unix < after {
                        return false;
                    }
                }
                if let Some(before) = query.before_unix {
                    if m.date_unix > before {
                        return false;
                    }
                }
                if let Some(needle) = &from_needle {
                    let hay = format!("{} {}", m.from.display(), m.from.email).to_lowercase();
                    if !hay.contains(needle.as_str()) {
                        return false;
                    }
                }
                if !tokens.is_empty() {
                    let mut hay = String::new();
                    hay.push_str(&m.subject.to_lowercase());
                    hay.push(' ');
                    hay.push_str(&m.from.display().to_lowercase());
                    hay.push(' ');
                    hay.push_str(&m.from.email.to_lowercase());
                    for a in m.to.iter().chain(m.cc.iter()) {
                        hay.push(' ');
                        hay.push_str(&a.display().to_lowercase());
                        hay.push(' ');
                        hay.push_str(&a.email.to_lowercase());
                    }
                    hay.push(' ');
                    // Scan at most the stored-body cap; bodies
                    // are already bounded at import, this keeps
                    // a hand-edited store from making search
                    // quadratic in a giant field.
                    let body_scan: String = m
                        .body_text
                        .chars()
                        .take(MAX_BODY_TEXT_BYTES / 4)
                        .collect::<String>()
                        .to_lowercase();
                    hay.push_str(&body_scan);
                    for att in &m.attachments {
                        hay.push(' ');
                        hay.push_str(&att.filename.to_lowercase());
                    }
                    for l in &m.labels {
                        hay.push(' ');
                        hay.push_str(&l.to_lowercase());
                    }
                    if !tokens.iter().all(|t| hay.contains(t.as_str())) {
                        return false;
                    }
                }
                true
            })
            .collect();
        out.sort_by(|a, b| b.date_unix.cmp(&a.date_unix).then_with(|| b.id.cmp(&a.id)));
        if query.offset > 0 {
            out = out.into_iter().skip(query.offset).collect();
        }
        if let Some(limit) = query.limit {
            out.truncate(limit);
        }
        out
    }

    pub fn threads_in_folder(&self, folder_id: &str) -> Vec<Thread> {
        group_threads(&self.folder_messages(folder_id))
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SearchQuery {
    /// Free text; every whitespace token must match somewhere in
    /// subject, participants, body or labels.
    pub text: String,
    pub folder_id: Option<FolderId>,
    pub unread_only: bool,
    pub flagged_only: bool,
    pub has_attachment: bool,
    pub from_contains: Option<String>,
    pub after_unix: Option<i64>,
    pub before_unix: Option<i64>,
    /// Page size cap applied after sorting; `None` = all hits
    /// (the GUI folder view). Agent/API callers set this so one
    /// query cannot materialize an unbounded result set.
    pub limit: Option<usize>,
    pub offset: usize,
}

// ---------- threading ----------

#[derive(Clone, Debug, PartialEq)]
pub struct Thread {
    /// Normalized subject of the thread (display subject).
    pub subject: String,
    /// Message ids, oldest first.
    pub message_ids: Vec<MessageId>,
    pub latest_unix: i64,
    pub unread_count: usize,
    /// Unique sender display names, in first-seen order.
    pub participants: Vec<String>,
}

impl Thread {
    pub fn count(&self) -> usize {
        self.message_ids.len()
    }
}

/// Group messages into threads. Primary linkage is the
/// References / In-Reply-To header graph; messages whose headers
/// are missing still join a thread when they share a normalized
/// subject and at least one of them is a `Re:`/`Fwd:` reply (so two
/// unrelated messages that happen to share a subject stay apart).
/// Threads come back newest-activity first.
pub fn group_threads(messages: &[&Message]) -> Vec<Thread> {
    let n = messages.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], i: usize) -> usize {
        foundation::checksum::union_find(parent, i)
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let (ra, rb) = (find(parent, a), find(parent, b));
        if ra != rb {
            parent[rb] = ra;
        }
    }

    let mut by_header: HashMap<&str, usize> = HashMap::new();
    for (i, m) in messages.iter().enumerate() {
        if let Some(h) = &m.message_id_header {
            by_header.insert(h.as_str(), i);
        }
    }
    for (i, m) in messages.iter().enumerate() {
        let mut linked: Vec<&str> = m.references.iter().map(String::as_str).collect();
        if let Some(irt) = &m.in_reply_to {
            linked.push(irt.as_str());
        }
        for h in linked {
            if let Some(&j) = by_header.get(h) {
                union(&mut parent, i, j);
            }
        }
    }
    // Normalized-subject fallback for reply chains without headers.
    let mut by_subject: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, m) in messages.iter().enumerate() {
        let key = normalize_subject(&m.subject).to_ascii_lowercase();
        if !key.is_empty() {
            by_subject.entry(key).or_default().push(i);
        }
    }
    for idxs in by_subject.values() {
        if idxs.len() > 1 && idxs.iter().any(|&i| is_reply_subject(&messages[i].subject)) {
            for &j in &idxs[1..] {
                union(&mut parent, idxs[0], j);
            }
        }
    }

    let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
    for i in 0..n {
        let r = find(&mut parent, i);
        groups.entry(r).or_default().push(i);
    }
    let mut threads: Vec<Thread> = groups
        .into_values()
        .map(|mut idxs| {
            idxs.sort_by(|&a, &b| {
                messages[a]
                    .date_unix
                    .cmp(&messages[b].date_unix)
                    .then_with(|| messages[a].id.cmp(&messages[b].id))
            });
            // First-appearance order in the Vec; mirror set
            // so a huge thread does not rescan participants
            // per message.
            let mut participants: Vec<String> = Vec::new();
            let mut seen_participants: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            for &i in &idxs {
                let name = messages[i].from.display();
                if seen_participants.insert(name.clone()) {
                    participants.push(name);
                }
            }
            Thread {
                subject: normalize_subject(&messages[idxs[0]].subject),
                message_ids: idxs.iter().map(|&i| messages[i].id.clone()).collect(),
                latest_unix: idxs
                    .iter()
                    .map(|&i| messages[i].date_unix)
                    .max()
                    .unwrap_or(0),
                unread_count: idxs.iter().filter(|&&i| messages[i].is_unread()).count(),
                participants,
            }
        })
        .collect();
    threads.sort_by(|a, b| {
        b.latest_unix
            .cmp(&a.latest_unix)
            .then_with(|| a.subject.cmp(&b.subject))
    });
    threads
}

// ---------- dates (no chrono: civil-date arithmetic) ----------

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// algorithm), valid for negative years too.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

/// Inverse of [`days_from_civil`]: (year, month, day).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    foundation::time::civil_from_days(z)
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Parse an RFC 2822 date such as
/// `Tue, 15 Dec 2026 16:33:57 -0500` (zone names GMT/UT/EST...
/// and obsolete two-digit years are handled) into Unix seconds.
pub fn parse_rfc2822_date(raw: &str) -> Option<i64> {
    // Strip RFC 5322 comments (nested, backslash-escaped)
    // wherever they appear; an unterminated comment refuses.
    let mut cleaned = String::with_capacity(raw.len());
    let mut depth = 0i32;
    let mut escaped = false;
    for c in raw.chars() {
        if depth > 0 {
            match c {
                '\\' if !escaped => escaped = true,
                '(' if !escaped => depth += 1,
                ')' if !escaped => depth -= 1,
                _ => escaped = false,
            }
            if c != '\\' {
                escaped = false;
            }
            continue;
        }
        match c {
            '(' => {
                depth = 1;
                cleaned.push(' ');
            }
            ')' => return None,
            c if c.is_control()
                || is_invisible_format(c)
                || (c.is_whitespace() && c != ' ' && c != '\t') =>
            {
                return None
            }
            c => cleaned.push(c),
        }
    }
    if depth != 0 {
        return None;
    }
    let toks: Vec<&str> = cleaned
        .split([' ', '\t'])
        .filter(|t| !t.is_empty())
        .collect();
    // Optional weekday: a real weekday name, and it must match
    // the date it labels (a mismatched weekday is two different
    // dates in one header).
    const WEEKDAY_NAMES: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    // A comma is grammar only directly after the weekday.
    let (weekday, toks): (Option<usize>, &[&str]) = match toks.first() {
        Some(t) => match t.strip_suffix(',') {
            Some(w) if WEEKDAY_NAMES.iter().any(|n| n.eq_ignore_ascii_case(w)) => (
                WEEKDAY_NAMES.iter().position(|n| n.eq_ignore_ascii_case(w)),
                &toks[1..],
            ),
            _ if t.contains(',') => return None,
            _ if WEEKDAY_NAMES.iter().any(|n| n.eq_ignore_ascii_case(t)) => return None,
            _ => (None, &toks[..]),
        },
        None => (None, &toks[..]),
    };
    if toks.iter().any(|t| t.contains(',')) {
        return None;
    }
    // Exactly: day month year time zone. Extra tokens are a
    // second date/zone another reader might honour.
    if toks.len() != 5 {
        return None;
    }
    let digits = |t: &str, min: usize, max: usize| -> Option<i64> {
        if t.len() < min || t.len() > max || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    let day = digits(toks[0], 1, 2)? as u32;
    let month = MONTHS
        .iter()
        .position(|m| m.eq_ignore_ascii_case(toks[1]))? as u32
        + 1;
    // Two-digit (obsolete) or four-digit year only.
    // Only the obsolete two-digit form is remapped; a
    // four-digit year is literal (0099 is not 1999) and
    // year 0000 is refused rather than remapped to 2000.
    let year = match toks[2].len() {
        2 => {
            let y = digits(toks[2], 2, 2)?;
            y + if y < 50 { 2000 } else { 1900 }
        }
        4 => match digits(toks[2], 4, 4)? {
            0 => return None,
            y => y,
        },
        _ => return None,
    };
    let time_parts: Vec<&str> = toks[3].split(':').collect();
    if !(2..=3).contains(&time_parts.len()) {
        return None;
    }
    let hh = digits(time_parts[0], 2, 2)?;
    let mm = digits(time_parts[1], 2, 2)?;
    let ss = if time_parts.len() == 3 {
        digits(time_parts[2], 2, 2)?
    } else {
        0
    };
    // Zone is required and must be known: an unknown zone is
    // not GMT, and -0000 explicitly means "unknown offset".
    let z = toks[4];
    let offset_secs: i64 = if (z.starts_with('+') || z.starts_with('-'))
        && z.len() == 5
        && z[1..].bytes().all(|b| b.is_ascii_digit())
    {
        if z == "-0000" {
            return None;
        }
        let sign = if z.starts_with('-') { -1 } else { 1 };
        let zh: i64 = z[1..3].parse().ok()?;
        let zm: i64 = z[3..5].parse().ok()?;
        if zh > 23 || zm > 59 {
            return None;
        }
        sign * (zh * 3600 + zm * 60)
    } else {
        match z.to_ascii_uppercase().as_str() {
            "UT" | "GMT" | "UTC" | "Z" => 0,
            "EST" => -5 * 3600,
            "EDT" => -4 * 3600,
            "CST" => -6 * 3600,
            "CDT" => -5 * 3600,
            "MST" => -7 * 3600,
            "MDT" => -6 * 3600,
            "PST" => -8 * 3600,
            "PDT" => -7 * 3600,
            _ => return None,
        }
    };
    // Full range validation: impossible days (31 Feb rolling
    // into March) are refused, not normalised into another date.
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > dim || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if let Some(want) = weekday {
        // 1970-01-01 (day 0) was a Thursday (index 3, Mon=0).
        let actual = (days + 3).rem_euclid(7) as usize;
        if actual != want {
            return None;
        }
    }
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss - offset_secs)
}

/// Short list label in UTC: `16:33` today, `Yesterday`, a weekday
/// within the last week, else `15 Dec` / `15 Dec 2025`.
/// (Local-timezone rendering is a platform-layer concern for the
/// GUI; the core keeps one honest, testable UTC label.)
pub fn format_date_label(unix: i64, now_unix: i64) -> String {
    let day = unix.div_euclid(86_400);
    let today = now_unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    if day == today {
        return format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60);
    }
    if day == today - 1 {
        return "Yesterday".into();
    }
    if today - day >= 2 && today - day < 7 {
        // 1970-01-01 was a Thursday; WEEKDAYS starts at Thu.
        return WEEKDAYS[day.rem_euclid(7) as usize].to_string();
    }
    let (y, m, d) = civil_from_days(day);
    let (now_y, _, _) = civil_from_days(today);
    if y == now_y {
        format!("{d} {}", MONTHS[(m - 1) as usize])
    } else {
        format!("{d} {} {y}", MONTHS[(m - 1) as usize])
    }
}

/// Full reading-pane label, UTC: `Tue 15 Dec 2026, 16:33 UTC`.
pub fn format_date_full(unix: i64) -> String {
    let day = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(day);
    format!(
        "{} {d} {} {y}, {:02}:{:02} UTC",
        WEEKDAYS[day.rem_euclid(7) as usize],
        MONTHS[(m - 1) as usize],
        secs / 3600,
        (secs % 3600) / 60
    )
}

// ---------- MIME parsing basics ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// The first `n` chars of `s` as a slice (never splitting
/// a scalar), without collecting into a new String.
fn take_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((index, _)) => &s[..index],
        None => s,
    }
}

/// Split a raw message/part into unfolded headers and body.
/// Continuation lines (starting with space/tab) fold into the
/// previous header. Header names are lowercased.
pub fn parse_headers(raw: &str) -> (Vec<Header>, &str) {
    let mut headers: Vec<Header> = Vec::new();
    let mut rest = raw;
    let mut header_bytes = 0usize;
    loop {
        // CRLF, LF, and bare CR all end a header line: a bare
        // CR left inside a value is a header-smuggling
        // disagreement with parsers that split on it.
        let (line, next) = match rest.find(['\r', '\n']) {
            Some(i) => {
                let nl = if rest[i..].starts_with("\r\n") { 2 } else { 1 };
                (&rest[..i], &rest[i + nl..])
            }
            None => (rest, ""),
        };
        if line.is_empty() {
            return (headers, next);
        }
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_MIME_HEADER_BYTES || headers.len() > MAX_MIME_HEADERS {
            // Hostile header block: stop trusting it as headers;
            // the remainder is body text, never more metadata.
            return (headers, rest);
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Folding whitespace with no previous header is
            // body text, never a header of its own.
            if headers.is_empty() {
                return (headers, rest);
            }
            let last = headers.last_mut().unwrap();
            if last.value.len() < 64 * 1024 {
                last.value.push(' ');
                let room = 64 * 1024 - last.value.len();
                last.value
                    .push_str(take_chars(line.trim_matches([' ', '\t']), room));
            }
        } else if let Some(colon) = line.find(':') {
            // No whitespace before the colon: `Subject : x`
            // is not a field another reader would agree on.
            let name = &line[..colon];
            // Header names are RFC 5322 field-name tokens:
            // printable ASCII except ':'. Anything else means
            // this is not a header line at all.
            if name.is_empty()
                || name.len() > 128
                || !name.bytes().all(|b| (33..=126).contains(&b) && b != b':')
            {
                return (headers, rest);
            }
            if headers.len() >= MAX_MIME_HEADERS {
                return (headers, rest);
            }
            headers.push(Header {
                name: name.to_ascii_lowercase(),
                value: take_chars(line[colon + 1..].trim_matches([' ', '\t']), 64 * 1024)
                    .to_string(),
            });
        } else {
            // Not a header line: treat the remainder as body.
            return (headers, rest);
        }
        if next.is_empty() {
            return (headers, "");
        }
        rest = next;
    }
}

/// Read a singleton header (`From`, `Reply-To`, `To`,
/// `Cc`, `Subject`, `Date`, `Message-ID`, `Content-Type`
/// and the other one-per-message/part fields every caller
/// asks for here; `name` is the lowercased form
/// [`parse_headers`] produces). A field that occurs more
/// than once is refused whole, never read first-wins:
/// RFC 5322 / MIME allow at most one copy, so two copies
/// name no value another reader would agree on, and
/// picking the first is the duplicate-header spoof (one
/// parser displays/authenticates the first `From`, another
/// acts on the second; likewise a second `To` list or
/// `Content-Type` another reader would honour). Neither
/// copy is trusted, in either order, even when they
/// agree; the raw copies stay in the header list as
/// evidence. Legitimately repeatable headers
/// (`Received`, `Authentication-Results`,
/// `DKIM-Signature`, `Autocrypt-Gossip`, ARC) must be
/// iterated directly, never read through here.
pub fn get_header<'a>(headers: &'a [Header], name: &str) -> Option<&'a str> {
    let mut found: Option<&'a str> = None;
    for header in headers.iter().filter(|h| h.name == name) {
        if found.is_some() {
            return None;
        }
        found = Some(header.value.as_str());
    }
    found
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_value(ch: char) -> Option<u8> {
    match ch {
        'A'..='Z' => Some(ch as u8 - b'A'),
        'a'..='z' => Some(ch as u8 - b'a' + 26),
        '0'..='9' => Some(ch as u8 - b'0' + 52),
        '+' => Some(62),
        '/' => Some(63),
        _ => None,
    }
}

pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    // Strict shape: padding only as a 1-2 char tail, total
    // length (sans whitespace) a multiple of 4 or an unpadded
    // 2/3-char tail, never a lone trailing char, and no data
    // after padding. Import callers fall back to raw bytes on
    // None; the strict re-fetch path surfaces it as an error.
    // Decoded streaming in 4-symbol groups: no intermediate
    // symbol vector (which reached 96 MiB on a maximal body)
    // and no linear alphabet scan per character. A late
    // refusal discards the partial output, as before.
    let mut out: Vec<u8> = Vec::new();
    let mut group = [0u8; 4];
    let mut group_len = 0usize;
    let mut symbols = 0usize;
    let mut padding = 0usize;
    let mut last_val = 0u8;
    for ch in input.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if ch == '=' {
            padding += 1;
            if padding > 2 {
                return None;
            }
            continue;
        }
        if padding > 0 {
            return None;
        }
        let v = base64_value(ch)?;
        symbols += 1;
        if symbols > 96 * 1024 * 1024 {
            return None;
        }
        last_val = v;
        group[group_len] = v;
        group_len += 1;
        if group_len == 4 {
            let n = group.iter().fold(0u32, |acc, &v| (acc << 6) | v as u32);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
            out.push(n as u8);
            group_len = 0;
        }
    }
    if symbols % 4 == 1 {
        return None;
    }
    if padding > 0 && (symbols + padding) % 4 != 0 {
        return None;
    }
    // Canonical trailing bits: the unused low bits of the last
    // symbol must be zero, else two encodings claim one payload.
    if symbols > 0 {
        let unused_mask = match symbols % 4 {
            2 => 0x0f,
            3 => 0x03,
            _ => 0,
        };
        if last_val & unused_mask != 0 {
            return None;
        }
    }
    if group_len > 0 {
        // 2 or 3 symbols (1 is refused above).
        let n = group[..group_len]
            .iter()
            .fold(0u32, |acc, &v| (acc << 6) | v as u32)
            << (6 * (4 - group_len));
        out.push((n >> 16) as u8);
        if group_len > 2 {
            out.push((n >> 8) as u8);
        }
    }
    Some(out)
}

/// Decoded size a base64 body claims, without decoding it:
/// used to record honest metadata for oversized attachments
/// instead of allocating the whole decoded body first.
pub fn base64_decoded_len(input: &str) -> Option<u64> {
    // Exact parity with base64_decode's shape rules, without
    // allocating: padding coherence and canonical trailing bits
    // included, so the claimed size never vouches for a body the
    // decoder would refuse.
    let mut chars = 0u64;
    let mut padding = 0u64;
    let mut last_val: Option<u8> = None;
    for ch in input.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            continue;
        }
        if ch == '=' {
            padding += 1;
            if padding > 2 {
                return None;
            }
            continue;
        }
        if padding > 0 {
            return None;
        }
        last_val = Some(base64_value(ch)?);
        chars += 1;
    }
    if chars % 4 == 1 || (padding > 0 && (chars + padding) % 4 != 0) {
        return None;
    }
    if let Some(last) = last_val {
        let unused_mask = match chars % 4 {
            2 => 0x0f,
            3 => 0x03,
            _ => 0,
        };
        if last & unused_mask != 0 {
            return None;
        }
    }
    Some((chars / 4) * 3 + [0, 0, 1, 2][(chars % 4) as usize])
}

pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Quoted-printable decode. `header_q` treats `_` as a space
/// (RFC 2047 Q-encoding); soft line breaks (`=\n`) are removed.
pub fn decode_quoted_printable(input: &str, header_q: bool) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // Transport padding (RFC 2045 rule 3): WSP before a
        // line break (or at end of input) is padding added in
        // transit, never body data; a meant space is `=20`.
        // Header Q-encoding has no line structure, so it keeps
        // its spaces.
        if !header_q && matches!(bytes[i], b' ' | b'\t') {
            let mut j = i;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j >= bytes.len() || bytes[j] == b'\n' || bytes[j] == b'\r' {
                i = j;
                continue;
            }
            // Not padding: the whole run is data. Emit it at
            // once instead of rescanning the run from every
            // space in it (quadratic on a long space run).
            out.extend_from_slice(&bytes[i..j]);
            i = j;
            continue;
        }
        match bytes[i] {
            b'=' => {
                // Soft break: `=` (+ transport padding) + CRLF
                // or LF. A bare CR or a following blank line is
                // data, eaten exactly one break.
                let mut j = i + 1;
                if !header_q {
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                }
                if j < bytes.len() && bytes[j] == b'\n' && (j == i + 1 || !header_q) {
                    i = j + 1;
                } else if j + 1 < bytes.len()
                    && bytes[j] == b'\r'
                    && bytes[j + 1] == b'\n'
                    && (j == i + 1 || !header_q)
                {
                    i = j + 2;
                } else if i + 2 < bytes.len() {
                    // Same acceptance as the previous
                    // `u8::from_str_radix` on the pair,
                    // including its optional leading `+`
                    // (`=+f` decodes to 0x0f), without the
                    // UTF-8/parse round-trip per escape.
                    let hex_val = |b: u8| match b {
                        b'0'..=b'9' => Some(b - b'0'),
                        b'a'..=b'f' => Some(b - b'a' + 10),
                        b'A'..=b'F' => Some(b - b'A' + 10),
                        _ => None,
                    };
                    let decoded = match (bytes[i + 1], bytes[i + 2]) {
                        (b'+', lo) => hex_val(lo),
                        (hi, lo) => match (hex_val(hi), hex_val(lo)) {
                            (Some(hi), Some(lo)) => Some(hi * 16 + lo),
                            _ => None,
                        },
                    };
                    if let Some(v) = decoded {
                        out.push(v);
                        i += 3;
                    } else {
                        out.push(b'=');
                        i += 1;
                    }
                } else {
                    out.push(b'=');
                    i += 1;
                }
            }
            b'_' if header_q => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

/// Quoted-printable encode a text body (RFC 2045): CRLF line
/// endings, soft breaks keep lines <= 75 chars, trailing
/// space/tab on a logical line is `=20`/`=09` so transport
/// padding rules cannot eat it. Non-ASCII bytes are encoded,
/// so the result is pure ASCII.
pub fn encode_quoted_printable(input: &str) -> String {
    let mut out = String::new();
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = normalized.split('\n').peekable();
    while let Some(line) = lines.next() {
        let bytes = line.as_bytes();
        let mut col = 0usize;
        for (idx, &b) in bytes.iter().enumerate() {
            let token: String = match b {
                b' ' | b'\t' if idx + 1 < bytes.len() => (b as char).to_string(),
                33..=60 | 62..=126 => (b as char).to_string(),
                _ => format!("={b:02X}"),
            };
            if col + token.len() > 72 && col > 0 {
                // Soft break; a literal space/tab must not be
                // left as the last char before it (padding).
                if out.ends_with(' ') || out.ends_with('\t') {
                    let pad = out.pop().unwrap();
                    out.push_str(if pad == ' ' { "=20" } else { "=09" });
                }
                out.push_str("=\r\n");
                col = 0;
            }
            col += token.len();
            out.push_str(&token);
        }
        if lines.peek().is_some() {
            out.push_str("\r\n");
        }
    }
    out
}

/// Whether a text body cannot go out as raw 8bit without
/// risking corruption: a line over the RFC 5322 998-octet
/// limit (900 leaves margin), trailing WSP a relay may strip
/// as transport padding, or control bytes other than tab.
pub(crate) fn text_body_needs_quoted_printable(body: &str) -> bool {
    body.split('\n').any(|line| {
        let line = line.strip_suffix('\r').unwrap_or(line);
        line.len() > 900
            || line.ends_with([' ', '\t'])
            || line.chars().any(|c| c.is_control() && c != '\t')
    })
}

/// RFC 2231 parameter value for a possibly non-ASCII filename:
/// ASCII stays a quoted string, non-ASCII becomes
/// `name*=utf-8''percent-encoded` (never raw UTF-8 in a
/// parameter, which strict parsers mangle).
pub(crate) fn mime_filename_param(name: &str, filename: &str) -> String {
    if filename.is_ascii() {
        let escaped = filename.replace('\\', "\\\\").replace('"', "\\\"");
        format!("{name}=\"{escaped}\"")
    } else {
        let mut encoded = String::new();
        for b in filename.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        format!("{name}*=utf-8''{encoded}")
    }
}

/// Leap-5 single-byte charsets beyond the original set:
/// ISO-8859-2 (Central European), -5 (Cyrillic), -7 (Greek),
/// -9 (Turkish), Windows-1250/-1251, and KOI8-R/-U. Tables
/// cover bytes 0x80..=0xFF; ASCII below that is identity.
/// Undefined slots map to U+FFFD, and the ISO C1 range
/// (0x80..=0x9F) is shown as U+FFFD rather than raw controls
/// in the reading pane, matching the Windows-1252 handling.
fn decode_single_byte(bytes: &[u8], high: &[u16; 128]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                let cp = u32::from(high[usize::from(b - 0x80)]);
                if (0x80..=0x9F).contains(&cp) {
                    '\u{fffd}'
                } else {
                    char::from_u32(cp).unwrap_or('\u{fffd}')
                }
            }
        })
        .collect()
}

const ISO_8859_2_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0104, 0x02D8, 0x0141,
    0x00A4, 0x013D, 0x015A, 0x00A7, 0x00A8, 0x0160, 0x015E, 0x0164, 0x0179, 0x00AD, 0x017D, 0x017B,
    0x00B0, 0x0105, 0x02DB, 0x0142, 0x00B4, 0x013E, 0x015B, 0x02C7, 0x00B8, 0x0161, 0x015F, 0x0165,
    0x017A, 0x02DD, 0x017E, 0x017C, 0x0154, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0139, 0x0106, 0x00C7,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E, 0x0110, 0x0143, 0x0147, 0x00D3,
    0x00D4, 0x0150, 0x00D6, 0x00D7, 0x0158, 0x016E, 0x00DA, 0x0170, 0x00DC, 0x00DD, 0x0162, 0x00DF,
    0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7, 0x010D, 0x00E9, 0x0119, 0x00EB,
    0x011B, 0x00ED, 0x00EE, 0x010F, 0x0111, 0x0144, 0x0148, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x00F7,
    0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9,
];
const ISO_8859_5_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0401, 0x0402, 0x0403,
    0x0404, 0x0405, 0x0406, 0x0407, 0x0408, 0x0409, 0x040A, 0x040B, 0x040C, 0x00AD, 0x040E, 0x040F,
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417, 0x0418, 0x0419, 0x041A, 0x041B,
    0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F, 0x0430, 0x0431, 0x0432, 0x0433,
    0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044A, 0x044B,
    0x044C, 0x044D, 0x044E, 0x044F, 0x2116, 0x0451, 0x0452, 0x0453, 0x0454, 0x0455, 0x0456, 0x0457,
    0x0458, 0x0459, 0x045A, 0x045B, 0x045C, 0x00A7, 0x045E, 0x045F,
];
const ISO_8859_7_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x2018, 0x2019, 0x00A3,
    0x20AC, 0x20AF, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x037A, 0x00AB, 0x00AC, 0x00AD, 0xFFFD, 0x2015,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x0384, 0x0385, 0x0386, 0x00B7, 0x0388, 0x0389, 0x038A, 0x00BB,
    0x038C, 0x00BD, 0x038E, 0x038F, 0x0390, 0x0391, 0x0392, 0x0393, 0x0394, 0x0395, 0x0396, 0x0397,
    0x0398, 0x0399, 0x039A, 0x039B, 0x039C, 0x039D, 0x039E, 0x039F, 0x03A0, 0x03A1, 0xFFFD, 0x03A3,
    0x03A4, 0x03A5, 0x03A6, 0x03A7, 0x03A8, 0x03A9, 0x03AA, 0x03AB, 0x03AC, 0x03AD, 0x03AE, 0x03AF,
    0x03B0, 0x03B1, 0x03B2, 0x03B3, 0x03B4, 0x03B5, 0x03B6, 0x03B7, 0x03B8, 0x03B9, 0x03BA, 0x03BB,
    0x03BC, 0x03BD, 0x03BE, 0x03BF, 0x03C0, 0x03C1, 0x03C2, 0x03C3, 0x03C4, 0x03C5, 0x03C6, 0x03C7,
    0x03C8, 0x03C9, 0x03CA, 0x03CB, 0x03CC, 0x03CD, 0x03CE, 0xFFFD,
];
const ISO_8859_9_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x00A1, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x011E, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0130, 0x015E, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x011F, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0131, 0x015F, 0x00FF,
];
const WINDOWS_1250_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0xFFFD, 0x201E, 0x2026, 0x2020, 0x2021, 0xFFFD, 0x2030, 0x0160, 0x2039,
    0x015A, 0x0164, 0x017D, 0x0179, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0xFFFD, 0x2122, 0x0161, 0x203A, 0x015B, 0x0165, 0x017E, 0x017A, 0x00A0, 0x02C7, 0x02D8, 0x0141,
    0x00A4, 0x0104, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x015E, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x017B,
    0x00B0, 0x00B1, 0x02DB, 0x0142, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x0105, 0x015F, 0x00BB,
    0x013D, 0x02DD, 0x013E, 0x017C, 0x0154, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0139, 0x0106, 0x00C7,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x011A, 0x00CD, 0x00CE, 0x010E, 0x0110, 0x0143, 0x0147, 0x00D3,
    0x00D4, 0x0150, 0x00D6, 0x00D7, 0x0158, 0x016E, 0x00DA, 0x0170, 0x00DC, 0x00DD, 0x0162, 0x00DF,
    0x0155, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x013A, 0x0107, 0x00E7, 0x010D, 0x00E9, 0x0119, 0x00EB,
    0x011B, 0x00ED, 0x00EE, 0x010F, 0x0111, 0x0144, 0x0148, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x00F7,
    0x0159, 0x016F, 0x00FA, 0x0171, 0x00FC, 0x00FD, 0x0163, 0x02D9,
];
const WINDOWS_1251_HIGH: [u16; 128] = [
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021, 0x20AC, 0x2030, 0x0409, 0x2039,
    0x040A, 0x040C, 0x040B, 0x040F, 0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0xFFFD, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F, 0x00A0, 0x040E, 0x045E, 0x0408,
    0x00A4, 0x0490, 0x00A6, 0x00A7, 0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7, 0x0451, 0x2116, 0x0454, 0x00BB,
    0x0458, 0x0405, 0x0455, 0x0457, 0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417,
    0x0418, 0x0419, 0x041A, 0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423,
    0x0424, 0x0425, 0x0426, 0x0427, 0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F,
    0x0430, 0x0431, 0x0432, 0x0433, 0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B,
    0x043C, 0x043D, 0x043E, 0x043F, 0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447,
    0x0448, 0x0449, 0x044A, 0x044B, 0x044C, 0x044D, 0x044E, 0x044F,
];
const KOI8_R_HIGH: [u16; 128] = [
    0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C, 0x2524, 0x252C, 0x2534, 0x253C, 0x2580,
    0x2584, 0x2588, 0x258C, 0x2590, 0x2591, 0x2592, 0x2593, 0x2320, 0x25A0, 0x2219, 0x221A, 0x2248,
    0x2264, 0x2265, 0x00A0, 0x2321, 0x00B0, 0x00B2, 0x00B7, 0x00F7, 0x2550, 0x2551, 0x2552, 0x0451,
    0x2553, 0x2554, 0x2555, 0x2556, 0x2557, 0x2558, 0x2559, 0x255A, 0x255B, 0x255C, 0x255D, 0x255E,
    0x255F, 0x2560, 0x2561, 0x0401, 0x2562, 0x2563, 0x2564, 0x2565, 0x2566, 0x2567, 0x2568, 0x2569,
    0x256A, 0x256B, 0x256C, 0x00A9, 0x044E, 0x0430, 0x0431, 0x0446, 0x0434, 0x0435, 0x0444, 0x0433,
    0x0445, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F, 0x044F, 0x0440, 0x0441,
    0x0442, 0x0443, 0x0436, 0x0432, 0x044C, 0x044B, 0x0437, 0x0448, 0x044D, 0x0449, 0x0447, 0x044A,
    0x042E, 0x0410, 0x0411, 0x0426, 0x0414, 0x0415, 0x0424, 0x0413, 0x0425, 0x0418, 0x0419, 0x041A,
    0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x042F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0416, 0x0412,
    0x042C, 0x042B, 0x0417, 0x0428, 0x042D, 0x0429, 0x0427, 0x042A,
];
const KOI8_U_HIGH: [u16; 128] = [
    0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C, 0x2524, 0x252C, 0x2534, 0x253C, 0x2580,
    0x2584, 0x2588, 0x258C, 0x2590, 0x2591, 0x2592, 0x2593, 0x2320, 0x25A0, 0x2219, 0x221A, 0x2248,
    0x2264, 0x2265, 0x00A0, 0x2321, 0x00B0, 0x00B2, 0x00B7, 0x00F7, 0x2550, 0x2551, 0x2552, 0x0451,
    0x0454, 0x2554, 0x0456, 0x0457, 0x2557, 0x2558, 0x2559, 0x255A, 0x255B, 0x0491, 0x255D, 0x255E,
    0x255F, 0x2560, 0x2561, 0x0401, 0x0404, 0x2563, 0x0406, 0x0407, 0x2566, 0x2567, 0x2568, 0x2569,
    0x256A, 0x0490, 0x256C, 0x00A9, 0x044E, 0x0430, 0x0431, 0x0446, 0x0434, 0x0435, 0x0444, 0x0433,
    0x0445, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F, 0x044F, 0x0440, 0x0441,
    0x0442, 0x0443, 0x0436, 0x0432, 0x044C, 0x044B, 0x0437, 0x0448, 0x044D, 0x0449, 0x0447, 0x044A,
    0x042E, 0x0410, 0x0411, 0x0426, 0x0414, 0x0415, 0x0424, 0x0413, 0x0425, 0x0418, 0x0419, 0x041A,
    0x041B, 0x041C, 0x041D, 0x041E, 0x041F, 0x042F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0416, 0x0412,
    0x042C, 0x042B, 0x0417, 0x0428, 0x042D, 0x0429, 0x0427, 0x042A,
];

/// Remaining single-byte charsets (2026-12-22): the rest of
/// the ISO-8859 family (-3/-4/-6/-8/-10/-11/-13/-14/-16),
/// Windows-874 and -1253..-1258, IBM866, MacRoman, and
/// TIS-620, so no registered single-byte MIME charset falls
/// back to lossy UTF-8 any more. Tables enumerated byte by
/// byte against a reference codec; undefined slots are
/// U+FFFD and the ISO C1 range stays U+FFFD via
/// `decode_single_byte`. Windows-874 differs from TIS-620
/// in the 0x80..=0xA0 range (euro/quotes/NBSP) and
/// ISO-8859-11 differs from TIS-620 only at 0xA0 (NBSP), so
/// all three keep separate tables rather than aliasing.
const ISO_8859_3_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0126, 0x02D8, 0x00A3,
    0x00A4, 0xFFFD, 0x0124, 0x00A7, 0x00A8, 0x0130, 0x015E, 0x011E, 0x0134, 0x00AD, 0xFFFD, 0x017B,
    0x00B0, 0x0127, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x0125, 0x00B7, 0x00B8, 0x0131, 0x015F, 0x011F,
    0x0135, 0x00BD, 0xFFFD, 0x017C, 0x00C0, 0x00C1, 0x00C2, 0xFFFD, 0x00C4, 0x010A, 0x0108, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0xFFFD, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x0120, 0x00D6, 0x00D7, 0x011C, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x016C, 0x015C, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0xFFFD, 0x00E4, 0x010B, 0x0109, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0xFFFD, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x0121, 0x00F6, 0x00F7,
    0x011D, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x016D, 0x015D, 0x02D9,
];
const ISO_8859_4_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0104, 0x0138, 0x0156,
    0x00A4, 0x0128, 0x013B, 0x00A7, 0x00A8, 0x0160, 0x0112, 0x0122, 0x0166, 0x00AD, 0x017D, 0x00AF,
    0x00B0, 0x0105, 0x02DB, 0x0157, 0x00B4, 0x0129, 0x013C, 0x02C7, 0x00B8, 0x0161, 0x0113, 0x0123,
    0x0167, 0x014A, 0x017E, 0x014B, 0x0100, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x012E,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x012A, 0x0110, 0x0145, 0x014C, 0x0136,
    0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x0172, 0x00DA, 0x00DB, 0x00DC, 0x0168, 0x016A, 0x00DF,
    0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F, 0x010D, 0x00E9, 0x0119, 0x00EB,
    0x0117, 0x00ED, 0x00EE, 0x012B, 0x0111, 0x0146, 0x014D, 0x0137, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x0169, 0x016B, 0x02D9,
];
const ISO_8859_6_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0xFFFD, 0xFFFD, 0xFFFD,
    0x00A4, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x060C, 0x00AD, 0xFFFD, 0xFFFD,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x061B,
    0xFFFD, 0xFFFD, 0xFFFD, 0x061F, 0xFFFD, 0x0621, 0x0622, 0x0623, 0x0624, 0x0625, 0x0626, 0x0627,
    0x0628, 0x0629, 0x062A, 0x062B, 0x062C, 0x062D, 0x062E, 0x062F, 0x0630, 0x0631, 0x0632, 0x0633,
    0x0634, 0x0635, 0x0636, 0x0637, 0x0638, 0x0639, 0x063A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0x0640, 0x0641, 0x0642, 0x0643, 0x0644, 0x0645, 0x0646, 0x0647, 0x0648, 0x0649, 0x064A, 0x064B,
    0x064C, 0x064D, 0x064E, 0x064F, 0x0650, 0x0651, 0x0652, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
];
const ISO_8859_8_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0xFFFD, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00D7, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00F7, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2017,
    0x05D0, 0x05D1, 0x05D2, 0x05D3, 0x05D4, 0x05D5, 0x05D6, 0x05D7, 0x05D8, 0x05D9, 0x05DA, 0x05DB,
    0x05DC, 0x05DD, 0x05DE, 0x05DF, 0x05E0, 0x05E1, 0x05E2, 0x05E3, 0x05E4, 0x05E5, 0x05E6, 0x05E7,
    0x05E8, 0x05E9, 0x05EA, 0xFFFD, 0xFFFD, 0x200E, 0x200F, 0xFFFD,
];
const ISO_8859_10_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0104, 0x0112, 0x0122,
    0x012A, 0x0128, 0x0136, 0x00A7, 0x013B, 0x0110, 0x0160, 0x0166, 0x017D, 0x00AD, 0x016A, 0x014A,
    0x00B0, 0x0105, 0x0113, 0x0123, 0x012B, 0x0129, 0x0137, 0x00B7, 0x013C, 0x0111, 0x0161, 0x0167,
    0x017E, 0x2015, 0x016B, 0x014B, 0x0100, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x012E,
    0x010C, 0x00C9, 0x0118, 0x00CB, 0x0116, 0x00CD, 0x00CE, 0x00CF, 0x00D0, 0x0145, 0x014C, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x0168, 0x00D8, 0x0172, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x00DE, 0x00DF,
    0x0101, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x012F, 0x010D, 0x00E9, 0x0119, 0x00EB,
    0x0117, 0x00ED, 0x00EE, 0x00EF, 0x00F0, 0x0146, 0x014D, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x0169,
    0x00F8, 0x0173, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x00FE, 0x0138,
];
const ISO_8859_11_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0E01, 0x0E02, 0x0E03,
    0x0E04, 0x0E05, 0x0E06, 0x0E07, 0x0E08, 0x0E09, 0x0E0A, 0x0E0B, 0x0E0C, 0x0E0D, 0x0E0E, 0x0E0F,
    0x0E10, 0x0E11, 0x0E12, 0x0E13, 0x0E14, 0x0E15, 0x0E16, 0x0E17, 0x0E18, 0x0E19, 0x0E1A, 0x0E1B,
    0x0E1C, 0x0E1D, 0x0E1E, 0x0E1F, 0x0E20, 0x0E21, 0x0E22, 0x0E23, 0x0E24, 0x0E25, 0x0E26, 0x0E27,
    0x0E28, 0x0E29, 0x0E2A, 0x0E2B, 0x0E2C, 0x0E2D, 0x0E2E, 0x0E2F, 0x0E30, 0x0E31, 0x0E32, 0x0E33,
    0x0E34, 0x0E35, 0x0E36, 0x0E37, 0x0E38, 0x0E39, 0x0E3A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x0E3F,
    0x0E40, 0x0E41, 0x0E42, 0x0E43, 0x0E44, 0x0E45, 0x0E46, 0x0E47, 0x0E48, 0x0E49, 0x0E4A, 0x0E4B,
    0x0E4C, 0x0E4D, 0x0E4E, 0x0E4F, 0x0E50, 0x0E51, 0x0E52, 0x0E53, 0x0E54, 0x0E55, 0x0E56, 0x0E57,
    0x0E58, 0x0E59, 0x0E5A, 0x0E5B, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
];
const ISO_8859_13_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x201D, 0x00A2, 0x00A3,
    0x00A4, 0x201E, 0x00A6, 0x00A7, 0x00D8, 0x00A9, 0x0156, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00C6,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x201C, 0x00B5, 0x00B6, 0x00B7, 0x00F8, 0x00B9, 0x0157, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00E6, 0x0104, 0x012E, 0x0100, 0x0106, 0x00C4, 0x00C5, 0x0118, 0x0112,
    0x010C, 0x00C9, 0x0179, 0x0116, 0x0122, 0x0136, 0x012A, 0x013B, 0x0160, 0x0143, 0x0145, 0x00D3,
    0x014C, 0x00D5, 0x00D6, 0x00D7, 0x0172, 0x0141, 0x015A, 0x016A, 0x00DC, 0x017B, 0x017D, 0x00DF,
    0x0105, 0x012F, 0x0101, 0x0107, 0x00E4, 0x00E5, 0x0119, 0x0113, 0x010D, 0x00E9, 0x017A, 0x0117,
    0x0123, 0x0137, 0x012B, 0x013C, 0x0161, 0x0144, 0x0146, 0x00F3, 0x014D, 0x00F5, 0x00F6, 0x00F7,
    0x0173, 0x0142, 0x015B, 0x016B, 0x00FC, 0x017C, 0x017E, 0x2019,
];
const ISO_8859_14_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x1E02, 0x1E03, 0x00A3,
    0x010A, 0x010B, 0x1E0A, 0x00A7, 0x1E80, 0x00A9, 0x1E82, 0x1E0B, 0x1EF2, 0x00AD, 0x00AE, 0x0178,
    0x1E1E, 0x1E1F, 0x0120, 0x0121, 0x1E40, 0x1E41, 0x00B6, 0x1E56, 0x1E81, 0x1E57, 0x1E83, 0x1E60,
    0x1EF3, 0x1E84, 0x1E85, 0x1E61, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x0174, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x1E6A, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x00DD, 0x0176, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x0175, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x1E6B,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x00FD, 0x0177, 0x00FF,
];
const ISO_8859_16_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0x00A0, 0x0104, 0x0105, 0x0141,
    0x20AC, 0x201E, 0x0160, 0x00A7, 0x0161, 0x00A9, 0x0218, 0x00AB, 0x0179, 0x00AD, 0x017A, 0x017B,
    0x00B0, 0x00B1, 0x010C, 0x0142, 0x017D, 0x201D, 0x00B6, 0x00B7, 0x017E, 0x010D, 0x0219, 0x00BB,
    0x0152, 0x0153, 0x0178, 0x017C, 0x00C0, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x0106, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x0110, 0x0143, 0x00D2, 0x00D3,
    0x00D4, 0x0150, 0x00D6, 0x015A, 0x0170, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0118, 0x021A, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x0107, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x0111, 0x0144, 0x00F2, 0x00F3, 0x00F4, 0x0151, 0x00F6, 0x015B,
    0x0171, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0119, 0x021B, 0x00FF,
];
const WINDOWS_874_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2026, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x00A0, 0x0E01, 0x0E02, 0x0E03,
    0x0E04, 0x0E05, 0x0E06, 0x0E07, 0x0E08, 0x0E09, 0x0E0A, 0x0E0B, 0x0E0C, 0x0E0D, 0x0E0E, 0x0E0F,
    0x0E10, 0x0E11, 0x0E12, 0x0E13, 0x0E14, 0x0E15, 0x0E16, 0x0E17, 0x0E18, 0x0E19, 0x0E1A, 0x0E1B,
    0x0E1C, 0x0E1D, 0x0E1E, 0x0E1F, 0x0E20, 0x0E21, 0x0E22, 0x0E23, 0x0E24, 0x0E25, 0x0E26, 0x0E27,
    0x0E28, 0x0E29, 0x0E2A, 0x0E2B, 0x0E2C, 0x0E2D, 0x0E2E, 0x0E2F, 0x0E30, 0x0E31, 0x0E32, 0x0E33,
    0x0E34, 0x0E35, 0x0E36, 0x0E37, 0x0E38, 0x0E39, 0x0E3A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x0E3F,
    0x0E40, 0x0E41, 0x0E42, 0x0E43, 0x0E44, 0x0E45, 0x0E46, 0x0E47, 0x0E48, 0x0E49, 0x0E4A, 0x0E4B,
    0x0E4C, 0x0E4D, 0x0E4E, 0x0E4F, 0x0E50, 0x0E51, 0x0E52, 0x0E53, 0x0E54, 0x0E55, 0x0E56, 0x0E57,
    0x0E58, 0x0E59, 0x0E5A, 0x0E5B, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
];
const WINDOWS_1253_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0xFFFD, 0x2030, 0xFFFD, 0x2039,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0xFFFD, 0x2122, 0xFFFD, 0x203A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x00A0, 0x0385, 0x0386, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0xFFFD, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x2015,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x0384, 0x00B5, 0x00B6, 0x00B7, 0x0388, 0x0389, 0x038A, 0x00BB,
    0x038C, 0x00BD, 0x038E, 0x038F, 0x0390, 0x0391, 0x0392, 0x0393, 0x0394, 0x0395, 0x0396, 0x0397,
    0x0398, 0x0399, 0x039A, 0x039B, 0x039C, 0x039D, 0x039E, 0x039F, 0x03A0, 0x03A1, 0xFFFD, 0x03A3,
    0x03A4, 0x03A5, 0x03A6, 0x03A7, 0x03A8, 0x03A9, 0x03AA, 0x03AB, 0x03AC, 0x03AD, 0x03AE, 0x03AF,
    0x03B0, 0x03B1, 0x03B2, 0x03B3, 0x03B4, 0x03B5, 0x03B6, 0x03B7, 0x03B8, 0x03B9, 0x03BA, 0x03BB,
    0x03BC, 0x03BD, 0x03BE, 0x03BF, 0x03C0, 0x03C1, 0x03C2, 0x03C3, 0x03C4, 0x03C5, 0x03C6, 0x03C7,
    0x03C8, 0x03C9, 0x03CA, 0x03CB, 0x03CC, 0x03CD, 0x03CE, 0xFFFD,
];
const WINDOWS_1254_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0xFFFD, 0x0178, 0x00A0, 0x00A1, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x00C3, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x00CC, 0x00CD, 0x00CE, 0x00CF, 0x011E, 0x00D1, 0x00D2, 0x00D3,
    0x00D4, 0x00D5, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x0130, 0x015E, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x00E3, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x00EC, 0x00ED, 0x00EE, 0x00EF, 0x011F, 0x00F1, 0x00F2, 0x00F3, 0x00F4, 0x00F5, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x0131, 0x015F, 0x00FF,
];
const WINDOWS_1255_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0xFFFD, 0x2039,
    0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0xFFFD, 0x203A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x00A0, 0x00A1, 0x00A2, 0x00A3,
    0x20AA, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00D7, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00F7, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x05B0, 0x05B1, 0x05B2, 0x05B3, 0x05B4, 0x05B5, 0x05B6, 0x05B7,
    0x05B8, 0x05B9, 0xFFFD, 0x05BB, 0x05BC, 0x05BD, 0x05BE, 0x05BF, 0x05C0, 0x05C1, 0x05C2, 0x05C3,
    0x05F0, 0x05F1, 0x05F2, 0x05F3, 0x05F4, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
    0x05D0, 0x05D1, 0x05D2, 0x05D3, 0x05D4, 0x05D5, 0x05D6, 0x05D7, 0x05D8, 0x05D9, 0x05DA, 0x05DB,
    0x05DC, 0x05DD, 0x05DE, 0x05DF, 0x05E0, 0x05E1, 0x05E2, 0x05E3, 0x05E4, 0x05E5, 0x05E6, 0x05E7,
    0x05E8, 0x05E9, 0x05EA, 0xFFFD, 0xFFFD, 0x200E, 0x200F, 0xFFFD,
];
const WINDOWS_1256_HIGH: [u16; 128] = [
    0x20AC, 0x067E, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0679, 0x2039,
    0x0152, 0x0686, 0x0698, 0x0688, 0x06AF, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x06A9, 0x2122, 0x0691, 0x203A, 0x0153, 0x200C, 0x200D, 0x06BA, 0x00A0, 0x060C, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x06BE, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x061B, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x061F, 0x06C1, 0x0621, 0x0622, 0x0623, 0x0624, 0x0625, 0x0626, 0x0627,
    0x0628, 0x0629, 0x062A, 0x062B, 0x062C, 0x062D, 0x062E, 0x062F, 0x0630, 0x0631, 0x0632, 0x0633,
    0x0634, 0x0635, 0x0636, 0x00D7, 0x0637, 0x0638, 0x0639, 0x063A, 0x0640, 0x0641, 0x0642, 0x0643,
    0x00E0, 0x0644, 0x00E2, 0x0645, 0x0646, 0x0647, 0x0648, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x0649, 0x064A, 0x00EE, 0x00EF, 0x064B, 0x064C, 0x064D, 0x064E, 0x00F4, 0x064F, 0x0650, 0x00F7,
    0x0651, 0x00F9, 0x0652, 0x00FB, 0x00FC, 0x200E, 0x200F, 0x06D2,
];
const WINDOWS_1257_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0xFFFD, 0x201E, 0x2026, 0x2020, 0x2021, 0xFFFD, 0x2030, 0xFFFD, 0x2039,
    0xFFFD, 0x00A8, 0x02C7, 0x00B8, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0xFFFD, 0x2122, 0xFFFD, 0x203A, 0xFFFD, 0x00AF, 0x02DB, 0xFFFD, 0x00A0, 0xFFFD, 0x00A2, 0x00A3,
    0x00A4, 0xFFFD, 0x00A6, 0x00A7, 0x00D8, 0x00A9, 0x0156, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00C6,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00F8, 0x00B9, 0x0157, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00E6, 0x0104, 0x012E, 0x0100, 0x0106, 0x00C4, 0x00C5, 0x0118, 0x0112,
    0x010C, 0x00C9, 0x0179, 0x0116, 0x0122, 0x0136, 0x012A, 0x013B, 0x0160, 0x0143, 0x0145, 0x00D3,
    0x014C, 0x00D5, 0x00D6, 0x00D7, 0x0172, 0x0141, 0x015A, 0x016A, 0x00DC, 0x017B, 0x017D, 0x00DF,
    0x0105, 0x012F, 0x0101, 0x0107, 0x00E4, 0x00E5, 0x0119, 0x0113, 0x010D, 0x00E9, 0x017A, 0x0117,
    0x0123, 0x0137, 0x012B, 0x013C, 0x0161, 0x0144, 0x0146, 0x00F3, 0x014D, 0x00F5, 0x00F6, 0x00F7,
    0x0173, 0x0142, 0x015B, 0x016B, 0x00FC, 0x017C, 0x017E, 0x02D9,
];
const WINDOWS_1258_HIGH: [u16; 128] = [
    0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0xFFFD, 0x2039,
    0x0152, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0xFFFD, 0x203A, 0x0153, 0xFFFD, 0xFFFD, 0x0178, 0x00A0, 0x00A1, 0x00A2, 0x00A3,
    0x00A4, 0x00A5, 0x00A6, 0x00A7, 0x00A8, 0x00A9, 0x00AA, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x00AF,
    0x00B0, 0x00B1, 0x00B2, 0x00B3, 0x00B4, 0x00B5, 0x00B6, 0x00B7, 0x00B8, 0x00B9, 0x00BA, 0x00BB,
    0x00BC, 0x00BD, 0x00BE, 0x00BF, 0x00C0, 0x00C1, 0x00C2, 0x0102, 0x00C4, 0x00C5, 0x00C6, 0x00C7,
    0x00C8, 0x00C9, 0x00CA, 0x00CB, 0x0300, 0x00CD, 0x00CE, 0x00CF, 0x0110, 0x00D1, 0x0309, 0x00D3,
    0x00D4, 0x01A0, 0x00D6, 0x00D7, 0x00D8, 0x00D9, 0x00DA, 0x00DB, 0x00DC, 0x01AF, 0x0303, 0x00DF,
    0x00E0, 0x00E1, 0x00E2, 0x0103, 0x00E4, 0x00E5, 0x00E6, 0x00E7, 0x00E8, 0x00E9, 0x00EA, 0x00EB,
    0x0301, 0x00ED, 0x00EE, 0x00EF, 0x0111, 0x00F1, 0x0323, 0x00F3, 0x00F4, 0x01A1, 0x00F6, 0x00F7,
    0x00F8, 0x00F9, 0x00FA, 0x00FB, 0x00FC, 0x01B0, 0x20AB, 0x00FF,
];
const IBM866_HIGH: [u16; 128] = [
    0x0410, 0x0411, 0x0412, 0x0413, 0x0414, 0x0415, 0x0416, 0x0417, 0x0418, 0x0419, 0x041A, 0x041B,
    0x041C, 0x041D, 0x041E, 0x041F, 0x0420, 0x0421, 0x0422, 0x0423, 0x0424, 0x0425, 0x0426, 0x0427,
    0x0428, 0x0429, 0x042A, 0x042B, 0x042C, 0x042D, 0x042E, 0x042F, 0x0430, 0x0431, 0x0432, 0x0433,
    0x0434, 0x0435, 0x0436, 0x0437, 0x0438, 0x0439, 0x043A, 0x043B, 0x043C, 0x043D, 0x043E, 0x043F,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556, 0x2555, 0x2563, 0x2551, 0x2557,
    0x255D, 0x255C, 0x255B, 0x2510, 0x2514, 0x2534, 0x252C, 0x251C, 0x2500, 0x253C, 0x255E, 0x255F,
    0x255A, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256C, 0x2567, 0x2568, 0x2564, 0x2565, 0x2559,
    0x2558, 0x2552, 0x2553, 0x256B, 0x256A, 0x2518, 0x250C, 0x2588, 0x2584, 0x258C, 0x2590, 0x2580,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0444, 0x0445, 0x0446, 0x0447, 0x0448, 0x0449, 0x044A, 0x044B,
    0x044C, 0x044D, 0x044E, 0x044F, 0x0401, 0x0451, 0x0404, 0x0454, 0x0407, 0x0457, 0x040E, 0x045E,
    0x00B0, 0x2219, 0x00B7, 0x221A, 0x2116, 0x00A4, 0x25A0, 0x00A0,
];
const MAC_ROMAN_HIGH: [u16; 128] = [
    0x00C4, 0x00C5, 0x00C7, 0x00C9, 0x00D1, 0x00D6, 0x00DC, 0x00E1, 0x00E0, 0x00E2, 0x00E4, 0x00E3,
    0x00E5, 0x00E7, 0x00E9, 0x00E8, 0x00EA, 0x00EB, 0x00ED, 0x00EC, 0x00EE, 0x00EF, 0x00F1, 0x00F3,
    0x00F2, 0x00F4, 0x00F6, 0x00F5, 0x00FA, 0x00F9, 0x00FB, 0x00FC, 0x2020, 0x00B0, 0x00A2, 0x00A3,
    0x00A7, 0x2022, 0x00B6, 0x00DF, 0x00AE, 0x00A9, 0x2122, 0x00B4, 0x00A8, 0x2260, 0x00C6, 0x00D8,
    0x221E, 0x00B1, 0x2264, 0x2265, 0x00A5, 0x00B5, 0x2202, 0x2211, 0x220F, 0x03C0, 0x222B, 0x00AA,
    0x00BA, 0x03A9, 0x00E6, 0x00F8, 0x00BF, 0x00A1, 0x00AC, 0x221A, 0x0192, 0x2248, 0x2206, 0x00AB,
    0x00BB, 0x2026, 0x00A0, 0x00C0, 0x00C3, 0x00D5, 0x0152, 0x0153, 0x2013, 0x2014, 0x201C, 0x201D,
    0x2018, 0x2019, 0x00F7, 0x25CA, 0x00FF, 0x0178, 0x2044, 0x20AC, 0x2039, 0x203A, 0xFB01, 0xFB02,
    0x2021, 0x00B7, 0x201A, 0x201E, 0x2030, 0x00C2, 0x00CA, 0x00C1, 0x00CB, 0x00C8, 0x00CD, 0x00CE,
    0x00CF, 0x00CC, 0x00D3, 0x00D4, 0xF8FF, 0x00D2, 0x00DA, 0x00DB, 0x00D9, 0x0131, 0x02C6, 0x02DC,
    0x00AF, 0x02D8, 0x02D9, 0x02DA, 0x00B8, 0x02DD, 0x02DB, 0x02C7,
];
const TIS_620_HIGH: [u16; 128] = [
    0x0080, 0x0081, 0x0082, 0x0083, 0x0084, 0x0085, 0x0086, 0x0087, 0x0088, 0x0089, 0x008A, 0x008B,
    0x008C, 0x008D, 0x008E, 0x008F, 0x0090, 0x0091, 0x0092, 0x0093, 0x0094, 0x0095, 0x0096, 0x0097,
    0x0098, 0x0099, 0x009A, 0x009B, 0x009C, 0x009D, 0x009E, 0x009F, 0xFFFD, 0x0E01, 0x0E02, 0x0E03,
    0x0E04, 0x0E05, 0x0E06, 0x0E07, 0x0E08, 0x0E09, 0x0E0A, 0x0E0B, 0x0E0C, 0x0E0D, 0x0E0E, 0x0E0F,
    0x0E10, 0x0E11, 0x0E12, 0x0E13, 0x0E14, 0x0E15, 0x0E16, 0x0E17, 0x0E18, 0x0E19, 0x0E1A, 0x0E1B,
    0x0E1C, 0x0E1D, 0x0E1E, 0x0E1F, 0x0E20, 0x0E21, 0x0E22, 0x0E23, 0x0E24, 0x0E25, 0x0E26, 0x0E27,
    0x0E28, 0x0E29, 0x0E2A, 0x0E2B, 0x0E2C, 0x0E2D, 0x0E2E, 0x0E2F, 0x0E30, 0x0E31, 0x0E32, 0x0E33,
    0x0E34, 0x0E35, 0x0E36, 0x0E37, 0x0E38, 0x0E39, 0x0E3A, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD, 0x0E3F,
    0x0E40, 0x0E41, 0x0E42, 0x0E43, 0x0E44, 0x0E45, 0x0E46, 0x0E47, 0x0E48, 0x0E49, 0x0E4A, 0x0E4B,
    0x0E4C, 0x0E4D, 0x0E4E, 0x0E4F, 0x0E50, 0x0E51, 0x0E52, 0x0E53, 0x0E54, 0x0E55, 0x0E56, 0x0E57,
    0x0E58, 0x0E59, 0x0E5A, 0x0E5B, 0xFFFD, 0xFFFD, 0xFFFD, 0xFFFD,
];

/// Decode bytes in a MIME charset to text. UTF-8, US-ASCII,
/// the full ISO-8859 family (-1..-11, -13..-16),
/// Windows-874/-1250..-1258, KOI8-R/-U, IBM866, MacRoman,
/// TIS-620, UTF-16LE/BE and UTF-32LE/BE (BOM or declared)
/// are exact, as are the multi-byte encodings in
/// [`charset_mb`] (Shift_JIS/Windows-31J, EUC-JP,
/// ISO-2022-JP, GBK/GB2312, GB18030 incl. its four-byte
/// plane, Big5-HKSCS, EUC-KR/Windows-949, ISO-2022-KR);
/// anything else falls back to lossy UTF-8 rather than
/// failing the whole message.
pub fn decode_charset(bytes: &[u8], charset: &str) -> String {
    // Normalize: strip quotes, RFC 2047 language tag
    // (`utf-8*en`), and common alias spellings.
    let cs = charset
        .trim()
        .trim_matches('"')
        .split('*')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('_', "-");
    // `iso-8859-1:1987` carries a version suffix, not a
    // different charset.
    let cs = cs.split(':').next().unwrap_or("").trim().to_string();
    let cs =
        match cs.as_str() {
            "utf8" | "x-utf-8" | "unicode-1-1-utf-8" | "utf-8-mac" => "utf-8".to_string(),
            "ascii" | "us-ascii" | "iso-ir-6" | "ansi-x3.4-1968" => "us-ascii".to_string(),
            "latin1" | "latin-1" | "iso8859-1" | "iso88591" | "iso-8859" | "cp819" | "ibm819"
            | "csisolatin1" | "iso-ir-100" | "l1" => "iso-8859-1".to_string(),
            "latin9" | "iso8859-15" => "iso-8859-15".to_string(),
            "cp1252" | "x-cp1252" | "windows1252" | "ms1252" => "windows-1252".to_string(),
            "latin2" | "latin-2" | "iso8859-2" | "iso88592" | "csisolatin2" | "iso-ir-101" => {
                "iso-8859-2".to_string()
            }
            "cyrillic" | "iso8859-5" | "iso88595" | "csisolatincyrillic" | "iso-ir-144" => {
                "iso-8859-5".to_string()
            }
            "greek" | "iso8859-7" | "iso88597" | "ecma-118" | "csisolatingreek" | "iso-ir-126" => {
                "iso-8859-7".to_string()
            }
            "latin5" | "latin-5" | "turkish" | "iso8859-9" | "iso88599" | "csisolatin5"
            | "iso-ir-148" => "iso-8859-9".to_string(),
            "cp1250" | "x-cp1250" | "windows1250" => "windows-1250".to_string(),
            "cp1251" | "x-cp1251" | "windows1251" => "windows-1251".to_string(),
            "koi8" | "cskoi8r" => "koi8-r".to_string(),
            "latin3" | "latin-3" | "iso8859-3" | "iso88593" | "csisolatin3" | "iso-ir-109"
            | "l3" => "iso-8859-3".to_string(),
            "latin4" | "latin-4" | "iso8859-4" | "iso88594" | "csisolatin4" | "iso-ir-110"
            | "l4" => "iso-8859-4".to_string(),
            "arabic" | "iso8859-6" | "iso88596" | "csisolatinarabic" | "iso-ir-127"
            | "ecma-114" | "asmo-708" => "iso-8859-6".to_string(),
            "hebrew" | "iso8859-8" | "iso88598" | "csisolatinhebrew" | "iso-ir-138"
            | "iso-8859-8-e" | "iso-8859-8-i" => "iso-8859-8".to_string(),
            "latin6" | "latin-6" | "iso8859-10" | "iso885910" | "csisolatin6" | "iso-ir-157"
            | "l6" => "iso-8859-10".to_string(),
            "iso8859-11" | "iso885911" => "iso-8859-11".to_string(),
            "latin7" | "latin-7" | "iso8859-13" | "iso885913" | "l7" => "iso-8859-13".to_string(),
            "latin8" | "latin-8" | "iso8859-14" | "iso885914" | "csisolatin8" | "iso-ir-199"
            | "iso-celtic" | "l8" => "iso-8859-14".to_string(),
            "latin10" | "latin-10" | "iso8859-16" | "iso885916" | "csisolatin10" | "iso-ir-226"
            | "l10" => "iso-8859-16".to_string(),
            "cp874" | "x-cp874" | "windows874" => "windows-874".to_string(),
            "cp1253" | "x-cp1253" | "windows1253" => "windows-1253".to_string(),
            "cp1254" | "x-cp1254" | "windows1254" => "windows-1254".to_string(),
            "cp1255" | "x-cp1255" | "windows1255" => "windows-1255".to_string(),
            "cp1256" | "x-cp1256" | "windows1256" => "windows-1256".to_string(),
            "cp1257" | "x-cp1257" | "windows1257" => "windows-1257".to_string(),
            "cp1258" | "x-cp1258" | "windows1258" => "windows-1258".to_string(),
            "cp866" | "csibm866" | "866" => "ibm866".to_string(),
            "macintosh" | "macroman" | "mac-roman" | "csmacintosh" | "x-mac-roman" => {
                "macintosh".to_string()
            }
            "tis620" | "tis-620-2533" => "tis-620".to_string(),
            other => other.to_string(),
        };
    if let Some(text) = charset_mb::decode_multi_byte(bytes, &cs) {
        return text;
    }
    match cs.as_str() {
        // A UTF-8 BOM is framing, not body text.
        "utf-8" => {
            String::from_utf8_lossy(bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes))
                .into_owned()
        }
        "us-ascii" => bytes
            .iter()
            .map(|&b| if b < 0x80 { b as char } else { '\u{fffd}' })
            .collect(),
        "iso-8859-1" | "latin1" | "iso8859-1" | "iso88591" => {
            bytes.iter().map(|&b| b as char).collect()
        }
        "iso-8859-15" | "latin9" | "iso8859-15" => bytes
            .iter()
            .map(|&b| match b {
                0xA4 => '\u{20AC}',
                0xA6 => '\u{0160}',
                0xA8 => '\u{0161}',
                0xB4 => '\u{017D}',
                0xB8 => '\u{017E}',
                0xBC => '\u{0152}',
                0xBD => '\u{0153}',
                0xBE => '\u{0178}',
                _ => b as char,
            })
            .collect(),
        "windows-1252" | "cp1252" | "x-cp1252" => bytes
            .iter()
            .map(|&b| match b {
                0x80 => '\u{20AC}',
                0x82 => '\u{201A}',
                0x83 => '\u{0192}',
                0x84 => '\u{201E}',
                0x85 => '\u{2026}',
                0x86 => '\u{2020}',
                0x87 => '\u{2021}',
                0x88 => '\u{02C6}',
                0x89 => '\u{2030}',
                0x8A => '\u{0160}',
                0x8B => '\u{2039}',
                0x8C => '\u{0152}',
                0x8E => '\u{017D}',
                0x91 => '\u{2018}',
                0x92 => '\u{2019}',
                0x93 => '\u{201C}',
                0x94 => '\u{201D}',
                0x95 => '\u{2022}',
                0x96 => '\u{2013}',
                0x97 => '\u{2014}',
                0x98 => '\u{02DC}',
                0x99 => '\u{2122}',
                0x9A => '\u{0161}',
                0x9B => '\u{203A}',
                0x9C => '\u{0153}',
                0x9E => '\u{017E}',
                0x9F => '\u{0178}',
                // Undefined in Windows-1252: replacement, not
                // a raw C1 control in the reading pane.
                0x81 | 0x8D | 0x8F | 0x90 | 0x9D => '\u{fffd}',
                _ => b as char,
            })
            .collect(),
        "iso-8859-2" => decode_single_byte(bytes, &ISO_8859_2_HIGH),
        "iso-8859-5" => decode_single_byte(bytes, &ISO_8859_5_HIGH),
        "iso-8859-7" => decode_single_byte(bytes, &ISO_8859_7_HIGH),
        "iso-8859-9" => decode_single_byte(bytes, &ISO_8859_9_HIGH),
        "windows-1250" => decode_single_byte(bytes, &WINDOWS_1250_HIGH),
        "windows-1251" => decode_single_byte(bytes, &WINDOWS_1251_HIGH),
        "koi8-r" => decode_single_byte(bytes, &KOI8_R_HIGH),
        "koi8-u" => decode_single_byte(bytes, &KOI8_U_HIGH),
        "iso-8859-3" => decode_single_byte(bytes, &ISO_8859_3_HIGH),
        "iso-8859-4" => decode_single_byte(bytes, &ISO_8859_4_HIGH),
        "iso-8859-6" => decode_single_byte(bytes, &ISO_8859_6_HIGH),
        "iso-8859-8" => decode_single_byte(bytes, &ISO_8859_8_HIGH),
        "iso-8859-10" => decode_single_byte(bytes, &ISO_8859_10_HIGH),
        "iso-8859-11" => decode_single_byte(bytes, &ISO_8859_11_HIGH),
        "iso-8859-13" => decode_single_byte(bytes, &ISO_8859_13_HIGH),
        "iso-8859-14" => decode_single_byte(bytes, &ISO_8859_14_HIGH),
        "iso-8859-16" => decode_single_byte(bytes, &ISO_8859_16_HIGH),
        "windows-874" => decode_single_byte(bytes, &WINDOWS_874_HIGH),
        "windows-1253" => decode_single_byte(bytes, &WINDOWS_1253_HIGH),
        "windows-1254" => decode_single_byte(bytes, &WINDOWS_1254_HIGH),
        "windows-1255" => decode_single_byte(bytes, &WINDOWS_1255_HIGH),
        "windows-1256" => decode_single_byte(bytes, &WINDOWS_1256_HIGH),
        "windows-1257" => decode_single_byte(bytes, &WINDOWS_1257_HIGH),
        "windows-1258" => decode_single_byte(bytes, &WINDOWS_1258_HIGH),
        "ibm866" => decode_single_byte(bytes, &IBM866_HIGH),
        "macintosh" => decode_single_byte(bytes, &MAC_ROMAN_HIGH),
        "tis-620" => decode_single_byte(bytes, &TIS_620_HIGH),
        "utf-16" | "utf-16le" | "utf-16be" => {
            let (big_endian, body) = if bytes.starts_with(&[0xFE, 0xFF]) {
                (true, &bytes[2..])
            } else if bytes.starts_with(&[0xFF, 0xFE]) {
                (false, &bytes[2..])
            } else {
                (cs == "utf-16be", bytes)
            };
            let units: Vec<u16> = body
                .chunks_exact(2)
                .map(|c| {
                    if big_endian {
                        u16::from_be_bytes([c[0], c[1]])
                    } else {
                        u16::from_le_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        "utf-32" | "utf-32le" | "utf-32be" => {
            let (big_endian, body) = if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
                (true, &bytes[4..])
            } else if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
                (false, &bytes[4..])
            } else {
                (cs == "utf-32be", bytes)
            };
            body.chunks_exact(4)
                .map(|c| {
                    let v = if big_endian {
                        u32::from_be_bytes([c[0], c[1], c[2], c[3]])
                    } else {
                        u32::from_le_bytes([c[0], c[1], c[2], c[3]])
                    };
                    char::from_u32(v).unwrap_or('\u{fffd}')
                })
                .collect()
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// Decode RFC 2047 encoded-words (`=?UTF-8?B?...?=`,
/// `=?ISO-8859-1?Q?...?=`) in a header value. Unknown charsets
/// fall back to lossy UTF-8 / Latin-1 mapping; adjacent encoded
/// words separated only by whitespace join without the space.
pub fn decode_header_value(value: &str) -> String {
    if !value.contains("=?") {
        return take_chars(value, 64 * 1024).to_string();
    }
    let mut out = String::with_capacity(value.len().min(64 * 1024));
    let mut rest = value;
    let mut last_was_encoded = false;
    let mut encoded_words = 0usize;
    loop {
        let Some(start) = rest.find("=?") else {
            out.push_str(rest);
            break;
        };
        let between = &rest[..start];
        if !(last_was_encoded
            && !between.is_empty()
            && between
                .chars()
                .all(|c| matches!(c, ' ' | '\t' | '\r' | '\n')))
        {
            out.push_str(between);
        }
        let after = &rest[start + 2..];
        let parsed = (|| -> Option<(String, usize)> {
            // Bounded searches: a charset over 64 bytes, an
            // encoding other than one byte, or a payload over
            // 4096 bytes is refused below anyway, so scanning
            // past those bounds for the delimiter only lets a
            // value full of unterminated `=?a?B?` prefixes
            // rescan the whole tail per prefix (quadratic).
            let q1 = after.as_bytes()[..after.len().min(65)]
                .iter()
                .position(|&b| b == b'?')?;
            let charset = &after[..q1];
            let after = &after[q1 + 1..];
            if after.as_bytes().get(1) != Some(&b'?') {
                return None;
            }
            let q2 = 1usize;
            let encoding = &after[..q2];
            let after = &after[q2 + 1..];
            let end = after
                .as_bytes()
                .windows(2)
                .take(4097)
                .position(|w| w == b"?=")?;
            let payload = &after[..end];
            // RFC 2047: charset is a token (optional *language),
            // encoding one letter, payload has no spaces and an
            // encoded-word is at most 75 chars. Oversized or
            // malformed words stay literal text, never decoded
            // into unbounded output.
            if charset.is_empty()
                || payload.is_empty()
                || charset.len() > 64
                || !charset
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*'))
                || encoding.len() != 1
                || payload.len() > 4096
                || payload.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return None;
            }
            let bytes = match encoding.to_ascii_uppercase().as_str() {
                "B" => base64_decode(payload)?,
                "Q" => {
                    // Q payload: no raw '?', and every '=' is a
                    // two-hex-digit escape. Anything else stays
                    // literal instead of decoding around junk.
                    let b = payload.as_bytes();
                    let mut i = 0;
                    let mut ok = true;
                    while i < b.len() {
                        match b[i] {
                            b'?' => {
                                ok = false;
                                break;
                            }
                            b'=' => {
                                if i + 2 >= b.len()
                                    || !b[i + 1].is_ascii_hexdigit()
                                    || !b[i + 2].is_ascii_hexdigit()
                                {
                                    ok = false;
                                    break;
                                }
                                i += 3;
                            }
                            _ => i += 1,
                        }
                    }
                    if !ok {
                        return None;
                    }
                    decode_quoted_printable(payload, true)
                }
                _ => return None,
            };
            let text = decode_charset(&bytes, charset);
            // Bytes consumed from `rest`: "=?" + charset?enc?payload?=
            Some((text, 2 + q1 + 1 + q2 + 1 + end + 2))
        })();
        match parsed {
            Some((text, consumed)) if encoded_words < 64 => {
                encoded_words += 1;
                out.push_str(&text);
                rest = &rest[start + consumed..];
                last_was_encoded = true;
            }
            _ => {
                out.push_str("=?");
                rest = &rest[start + 2..];
                last_was_encoded = false;
            }
        }
        if out.len() > 64 * 1024 {
            break;
        }
    }
    let end = take_chars(&out, 64 * 1024).len();
    out.truncate(end);
    out
}

fn strip_angle_id(raw: &str) -> Option<String> {
    strip_angle_id_ref(raw).map(str::to_string)
}

fn strip_angle_id_ref(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    // Message-IDs can appear amid comments / extra text; take
    // the first <...> when present.
    let inner = match (raw.find('<'), raw.find('>')) {
        (Some(lt), Some(gt)) if gt > lt + 1 => &raw[lt + 1..gt],
        _ => raw,
    };
    let inner = inner.trim();
    if inner.is_empty()
        || inner.len() > 998
        || inner.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        None
    } else {
        Some(inner)
    }
}

fn parse_id_list(raw: &str) -> Vec<String> {
    // References can be long; keep the most recent
    // MAX_REFERENCES (the tail is the nearest ancestors,
    // which threading needs most).
    // Keep only the tail in a bounded ring of slices:
    // a hostile References value naming thousands of ids
    // allocates only for the MAX_REFERENCES kept.
    let mut kept: std::collections::VecDeque<&str> =
        std::collections::VecDeque::with_capacity(MAX_REFERENCES);
    for token in raw.split_whitespace() {
        if let Some(id) = strip_angle_id_ref(token) {
            if kept.len() == MAX_REFERENCES {
                kept.pop_front();
            }
            kept.push_back(id);
        }
    }
    kept.into_iter().map(str::to_string).collect()
}

/// `text/plain; charset="utf-8"; boundary=abc` ->
/// ("text/plain", [("charset","utf-8"), ("boundary","abc")]).
/// Quoted values may contain `;`/`=` and backslash escapes.
/// RFC 2231 forms are folded in: `filename*=utf-8''%E2%82%AC.txt`
/// and continuations `filename*0*=...; filename*1*=...` both
/// surface as plain `filename`. At most 32 params, first wins.
/// Strip RFC 2045 comments outside quoted strings (a comment
/// may sit anywhere CFWS may: `text/plain (note); charset=x`,
/// `boundary=(note)"BB"`). Replaced by one space; an
/// unterminated comment drops the rest of the value.
fn strip_mime_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_quotes = false;
    let mut escaped = false;
    let mut comment_depth = 0i32;
    for ch in raw.chars() {
        if comment_depth > 0 {
            match ch {
                '\\' if !escaped => escaped = true,
                '(' if !escaped => comment_depth += 1,
                ')' if !escaped => {
                    comment_depth -= 1;
                    if comment_depth == 0 {
                        out.push(' ');
                    }
                }
                // Quoted-pair: the escaped char is data, not
                // syntax, so `\\` does not leave the closing
                // paren escaped (same rule as the address
                // scanners; issue #912).
                _ => escaped = false,
            }
            if ch != '\\' {
                escaped = false;
            }
            continue;
        }
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                out.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                out.push(ch);
            }
            '(' if !in_quotes => comment_depth = 1,
            _ => out.push(ch),
        }
    }
    out
}

fn parse_content_type(raw: &str) -> (String, Vec<(String, String)>) {
    let raw = strip_mime_comments(take_chars(raw, 16 * 1024));
    let raw = raw.as_str();
    // Split on ';' outside quotes.
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw.chars().take(16 * 1024) {
        match ch {
            '\\' if in_quotes && !escaped => {
                escaped = true;
                cur.push(ch);
            }
            '"' if !escaped => {
                in_quotes = !in_quotes;
                cur.push(ch);
                escaped = false;
            }
            ';' if !in_quotes => {
                segments.push(std::mem::take(&mut cur));
                escaped = false;
            }
            _ => {
                cur.push(ch);
                escaped = false;
            }
        }
    }
    segments.push(cur);
    // `multipart / mixed` is the same type with CFWS around
    // the slash; anything that is not a token/token pair is
    // not a type another reader would agree on, so it reads
    // as the RFC 2045 default text/plain. (Disposition values
    // parsed through here ignore the main value.)
    let main = segments
        .first()
        .and_then(|v| {
            let (t, sub) = v.split_once('/')?;
            let (t, sub) = (
                t.trim().to_ascii_lowercase(),
                sub.trim().to_ascii_lowercase(),
            );
            let token = |x: &str| {
                !x.is_empty()
                    && x.len() <= 64
                    && x.chars().all(|c| {
                        c.is_ascii_alphanumeric()
                            || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-')
                    })
            };
            (token(&t) && token(&sub)).then(|| format!("{t}/{sub}"))
        })
        .unwrap_or_else(|| "text/plain".to_string());
    let mut raw_params: Vec<(String, String)> = Vec::new();
    for seg in segments.iter().skip(1).take(64) {
        let Some(eq) = seg.find('=') else { continue };
        let key = seg[..eq].trim().to_ascii_lowercase();
        if key.is_empty() || key.len() > 64 {
            continue;
        }
        let mut value = seg[eq + 1..].trim().to_string();
        if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            let inner = &value[1..value.len() - 1];
            let mut unescaped = String::new();
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        unescaped.push(next);
                    }
                } else {
                    unescaped.push(c);
                }
            }
            value = unescaped;
        }
        raw_params.push((key, value.chars().take(4096).collect()));
    }
    // RFC 2231 folding, with duplicate parameters refused
    // whole, never read first-wins (the same policy as
    // duplicate singleton headers in `get_header`):
    // `boundary=AAA; boundary=BBB` names no value another
    // reader would agree on, and a reader that takes the
    // last copy splits/decodes/names differently — how an
    // attachment hides from one reader and appears in
    // another. The one legitimate pairing is plain + RFC
    // 2231 extended/continuation fallback, where the
    // extended form wins in either order. Two extended
    // forms, or a repeated continuation segment, conflict
    // and are refused even when the copies agree.
    // Classify each raw key: (base, form, segment) with
    // form 0 = plain, 1 = single extended `base*`,
    // 2 = continuation segment `base*N[*]`. Anything else
    // with a '*' is not a parameter form we honour.
    let classify = |key: &str| -> Option<(String, u8, Option<usize>)> {
        match key.split_once('*') {
            None => Some((key.to_string(), 0, None)),
            Some((base, rest)) if !base.is_empty() => {
                if rest.is_empty() {
                    Some((base.to_string(), 1, None))
                } else {
                    let digits = rest.strip_suffix('*').unwrap_or(rest);
                    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                        digits
                            .parse::<usize>()
                            .ok()
                            .map(|n| (base.to_string(), 2, Some(n)))
                    } else {
                        None
                    }
                }
            }
            _ => None,
        }
    };
    let mut seen: Vec<(String, u8, Option<usize>)> = Vec::new();
    let mut poisoned: Vec<String> = Vec::new();
    for (key, _) in &raw_params {
        let Some(class) = classify(key) else { continue };
        // A repeated form (plain, extended, or one
        // continuation segment in either encoding) poisons
        // the whole parameter name.
        if seen.contains(&class) && !poisoned.contains(&class.0) {
            poisoned.push(class.0.clone());
        }
        seen.push(class);
    }
    // Single-extended beside a continuation is two extended
    // forms claiming one name: poisoned too.
    for (base, form, _) in &seen {
        if *form == 1
            && seen.iter().any(|(b, f, _)| b == base && *f == 2)
            && !poisoned.contains(base)
        {
            poisoned.push(base.clone());
        }
    }
    let mut params: Vec<(String, String)> = Vec::new();
    for (key, value) in &raw_params {
        let Some((base, form, _)) = classify(key) else {
            continue;
        };
        if poisoned.contains(&base) || params.len() >= 32 || params.iter().any(|(k, _)| *k == base)
        {
            continue;
        }
        // Only the winning form emits; a plain copy beside an
        // extended form is fallback data, not the value.
        let winning = if seen.iter().any(|(b, f, _)| *b == base && *f == 2) {
            2
        } else if seen.iter().any(|(b, f, _)| *b == base && *f == 1) {
            1
        } else {
            0
        };
        if form != winning {
            continue;
        }
        let value = match form {
            0 => value.clone(),
            1 => decode_rfc2231_value(value),
            _ => {
                // Continuations: base*0[*], base*1[*], ... in
                // order, stopping at the first gap.
                let mut joined = String::new();
                let mut charset = "utf-8".to_string();
                for i in 0..16 {
                    let plain = format!("{base}*{i}");
                    let encoded = format!("{base}*{i}*");
                    if let Some((_, v)) = raw_params.iter().find(|(k, _)| *k == encoded) {
                        if i == 0 {
                            // charset'lang'percent-encoded
                            let mut split = v.splitn(3, '\'');
                            if let (Some(cs), Some(_lang), Some(rest)) =
                                (split.next(), split.next(), split.next())
                            {
                                charset = cs.to_string();
                                joined.push_str(&percent_decode_bytes(rest));
                                continue;
                            }
                        }
                        joined.push_str(&percent_decode_bytes(v));
                    } else if let Some((_, v)) = raw_params.iter().find(|(k, _)| *k == plain) {
                        joined.push_str(v);
                    } else {
                        break;
                    }
                }
                if joined.is_empty() {
                    continue;
                }
                // `joined` may hold raw bytes smuggled as
                // chars 0-255 from percent decoding;
                // reinterpret them.
                let bytes: Vec<u8> = joined.chars().map(|c| (c as u32).min(255) as u8).collect();
                decode_charset(&bytes, &charset)
            }
        };
        params.push((base, value));
    }
    (main, params)
}

fn percent_decode_bytes(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            // get(): "%a\u{e9}" would split a multibyte char.
            if let Some(v) = value
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
            {
                out.push(v as char);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn decode_rfc2231_value(value: &str) -> String {
    let mut split = value.splitn(3, '\'');
    if let (Some(cs), Some(_lang), Some(rest)) = (split.next(), split.next(), split.next()) {
        if !cs.is_empty() && cs.len() <= 64 {
            let raw = percent_decode_bytes(rest);
            let bytes: Vec<u8> = raw.chars().map(|c| (c as u32).min(255) as u8).collect();
            return decode_charset(&bytes, cs);
        }
    }
    value.to_string()
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// A MIME boundary is 1-70 chars from the RFC 2046 bchars set
/// and does not end in space. Anything else is not trusted as
/// a delimiter (the part is then treated as a leaf).
fn valid_boundary(boundary: &str) -> bool {
    !boundary.is_empty()
        && boundary.len() <= 70
        && !boundary.ends_with(' ')
        && boundary.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '\'' | '(' | ')' | '+' | '_' | ',' | '-' | '.' | '/' | ':' | '=' | '?' | ' '
                )
        })
}

/// Split a multipart body on line-anchored boundary delimiters.
/// `--boundary` only counts at the start of a line and only
/// when followed by `--`, transport padding, or end-of-line,
/// so `--boundaryXYZ` inside content never splits a part.
/// Returns part bodies in order (preamble/epilogue dropped);
/// part numbering counts every part, empty ones included.
fn split_multipart<'a>(body: &'a str, boundary: &str) -> Vec<&'a str> {
    let marker = format!("--{boundary}");
    let mut parts: Vec<&str> = Vec::new();
    let mut current: Option<usize> = None; // byte offset of part start
    let mut pos = 0usize;
    // Lines end CRLF, LF, or bare CR (the same agreement as
    // the header block, so a delimiter cannot hide from one
    // reader and split for another).
    // Stream lines instead of pre-collecting them: a body
    // of bare newlines made the line vector ~16x the body
    // size before MAX_MIME_PARTS was ever consulted.
    let mut rest = body;
    loop {
        if rest.is_empty() {
            break;
        }
        let line = match rest.find(['\r', '\n']) {
            Some(i) => {
                let nl = if rest[i..].starts_with("\r\n") { 2 } else { 1 };
                let (line, tail) = rest.split_at(i + nl);
                rest = tail;
                line
            }
            None => {
                let line = rest;
                rest = "";
                line
            }
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some(rest) = trimmed.strip_prefix(&marker) {
            let rest_trim = rest.trim_end_matches([' ', '\t']);
            if rest_trim.is_empty() || rest_trim == "--" {
                if let Some(start) = current.take() {
                    // Part content ends before the CRLF that
                    // precedes this delimiter line.
                    let mut end = pos;
                    if body[..end].ends_with("\r\n") {
                        end -= 2;
                    } else if body[..end].ends_with(['\r', '\n']) {
                        end -= 1;
                    }
                    parts.push(&body[start..end.max(start)]);
                }
                if rest_trim == "--" {
                    return parts;
                }
                current = Some(pos + line.len());
                if parts.len() >= MAX_MIME_PARTS {
                    return parts;
                }
                pos += line.len();
                continue;
            }
        }
        pos += line.len();
    }
    if let Some(start) = current {
        parts.push(&body[start..]);
    }
    parts
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ParsedMessage {
    pub from: Option<Address>,
    pub to: Vec<Address>,
    pub cc: Vec<Address>,
    pub subject: String,
    pub date_unix: Option<i64>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub content_type: String,
    pub body_text: String,
    pub body_html: Option<String>,
    pub attachments: Vec<Attachment>,
    pub headers: Vec<Header>,
    pub list_unsubscribe: Option<String>,
    pub list_unsubscribe_post: bool,
    pub list_id: Option<String>,
    pub auto_submitted: Option<AutoSubmitted>,
    pub authentication: Option<SenderAuthentication>,
    pub autocrypt: Option<String>,
    pub autocrypt_gossip: Vec<String>,
    /// Leap-26: raw ARC header lines (`ARC-Seal: ...` etc.),
    /// bounded, kept so the reading pane can validate the
    /// chain structure later. Presence is not trust: no
    /// cryptographic verification is claimed.
    pub arc_headers: Vec<String>,
    /// Leap-26: machine-readable report part
    /// (`message/delivery-status` or
    /// `message/disposition-notification`), bounded, when
    /// the message carried one.
    pub report_body: Option<String>,
    /// Leap-28: one-line TNEF (winmail.dat) decode summary
    /// when the message carried an `application/ms-tnef`
    /// part that was expanded into real attachments/body.
    pub tnef_summary: Option<String>,
    /// Leap-28: one-line S/MIME assessment summary when the
    /// message carried a CMS part. Signature verification
    /// only; chain trust is never claimed.
    pub smime_summary: Option<String>,
    pub list_post: Option<String>,
    pub list_help: Option<String>,
    pub list_subscribe: Option<String>,
}

/// `Base64 (generated by X)`, `quoted-printable;`: the
/// encoding is one token; comments/CFWS around it are not
/// part of its name.
fn normalize_transfer_encoding(encoding: Option<&str>) -> String {
    let raw = strip_mime_comments(encoding.unwrap_or("7bit"));
    // A stripped leading comment leaves CFWS spaces behind;
    // the encoding is the first non-empty token.
    raw.split([';', ' ', '\t'])
        .find(|token| !token.is_empty())
        .unwrap_or("")
        .trim_matches('"')
        .to_ascii_lowercase()
}

/// The RFC 2045 mechanisms this parser can decode (an
/// absent header is the 7bit default). Anything else --
/// an `x-` extension, a misspelling like `7-bit`, or a
/// present-but-empty value -- is unrecognized: RFC 2045
/// section 6.4 says such an entity is treated as
/// `application/octet-stream` whatever its declared
/// type, never rendered from its raw encoded bytes.
fn transfer_encoding_recognized(encoding: Option<&str>) -> bool {
    matches!(
        normalize_transfer_encoding(encoding).as_str(),
        "7bit" | "8bit" | "binary" | "quoted-printable" | "base64"
    )
}

fn decode_transfer(body: &str, encoding: Option<&str>) -> Vec<u8> {
    match normalize_transfer_encoding(encoding).as_str() {
        "base64" => base64_decode(body).unwrap_or_else(|| body.as_bytes().to_vec()),
        "quoted-printable" => decode_quoted_printable(body, false),
        _ => body.as_bytes().to_vec(),
    }
}

/// Decode at most `cap` bytes, reporting the full decoded
/// size. Oversized base64 is sized from its encoded length
/// without allocating the decoded body; other encodings are
/// decoded then truncated (their encoded form is already in
/// memory as part of the raw message).
fn decode_transfer_capped(body: &str, encoding: Option<&str>, cap: usize) -> (Vec<u8>, u64) {
    let enc = normalize_transfer_encoding(encoding);
    if enc == "base64" {
        if let Some(total) = base64_decoded_len(body) {
            if total > cap as u64 {
                return (Vec::new(), total);
            }
        }
    }
    let bytes = decode_transfer(body, encoding);
    let total = bytes.len() as u64;
    if bytes.len() > cap {
        (bytes[..cap].to_vec(), total)
    } else {
        (bytes, total)
    }
}

/// Strict transfer decoding for a re-fetched IMAP section body:
/// unlike import (where a malformed part must not lose the whole
/// message), a failed decode here is an error the caller
/// surfaces instead of saving encoded garbage as the file.
/// `8bit`/`binary` bodies pass through byte-exact.
pub fn decode_transfer_bytes(body: &[u8], encoding: Option<&str>) -> Result<Vec<u8>, String> {
    match normalize_transfer_encoding(encoding).as_str() {
        "base64" => base64_decode(&String::from_utf8_lossy(body))
            .ok_or_else(|| "server returned invalid base64 for this part".to_string()),
        "quoted-printable" => Ok(decode_quoted_printable(
            &String::from_utf8_lossy(body),
            false,
        )),
        "7bit" | "8bit" | "binary" | "" => Ok(body.to_vec()),
        other => Err(format!(
            "unsupported Content-Transfer-Encoding {other:?} for this part"
        )),
    }
}

/// Shared hostile-input budget for one message walk.
#[derive(Default)]
struct MimeBudget {
    parts: usize,
    stored_attachment_bytes: usize,
    /// Leap-28 summaries collected during the walk (TNEF
    /// expansion / S/MIME assessment), surfaced on
    /// `ParsedMessage`.
    tnef_summary: Option<String>,
    tnef_body_text: Option<String>,
    smime_summary: Option<String>,
    smime_body_text: Option<String>,
}

/// `section` is this part's IMAP section (`""` for a multipart
/// root, whose children are `1`, `2`, ...; `2` for a nested
/// multipart, whose children are `2.1`, ...; `TEXT` for a
/// single-part message). Recorded on attachments so an
/// oversized, metadata-only body can be re-fetched alone with
/// `BODY.PEEK[<section>]`.
#[allow(clippy::too_many_arguments)]
fn collect_parts(
    headers: &[Header],
    body: &str,
    text: &mut Option<String>,
    html: &mut Option<String>,
    report: &mut Option<String>,
    attachments: &mut Vec<Attachment>,
    depth: usize,
    section: &str,
    budget: &mut MimeBudget,
    default_ctype: &str,
) {
    budget.parts += 1;
    if budget.parts > MAX_MIME_PARTS {
        return;
    }
    let (ctype, params) =
        parse_content_type(get_header(headers, "content-type").unwrap_or(default_ctype));
    let disposition = get_header(headers, "content-disposition").unwrap_or("");
    // Content-Disposition filename is authoritative; the
    // Content-Type name parameter is the fallback.
    let filename = {
        let (_, dparams) = parse_content_type(disposition);
        param(&dparams, "filename")
            .map(str::to_string)
            .or_else(|| param(&params, "name").map(str::to_string))
    }
    .map(|f| sanitize_attachment_filename(&decode_header_value(&f)));
    let encoding = get_header(headers, "content-transfer-encoding");
    // A duplicated part-defining singleton
    // (Content-Disposition, Content-Type, or
    // Content-Transfer-Encoding) is refused whole by
    // get_header (neither copy read), but that refusal
    // must not fabricate the default reading: falling
    // back to "" / the default type / no decoding
    // would render, walk, expand, or silently drop a
    // part one copy called an attachment, a multipart,
    // or an encoded body another reader would decode
    // differently. Quarantine it as an attachment
    // instead -- bytes preserved raw as a file, under
    // no duplicated copy's filename or type -- in
    // either order and even when the copies agree.
    // Absent headers keep their defaults above; only
    // duplication quarantines. An unrecognized
    // Content-Transfer-Encoding quarantines the same
    // way (RFC 2045 section 6.4: treat the entity as
    // application/octet-stream regardless of its
    // declared type) -- decoding it as raw bytes
    // would render/walk/expand a part another reader
    // keeps as an opaque file.
    let duplicated = |name: &str| headers.iter().filter(|h| h.name == name).count() > 1;
    let content_type_duplicated = duplicated("content-type");
    let unknown_encoding = !transfer_encoding_recognized(encoding);
    let quarantined = content_type_duplicated
        || duplicated("content-disposition")
        || duplicated("content-transfer-encoding")
        || unknown_encoding;
    let disposition_attachment = quarantined
        || disposition
            .trim()
            .to_ascii_lowercase()
            .starts_with("attachment");

    if ctype.starts_with("multipart/") && depth < MAX_MIME_DEPTH && !disposition_attachment {
        if let Some(boundary) = param(&params, "boundary").filter(|b| valid_boundary(b)) {
            for (i, chunk) in split_multipart(body, boundary).into_iter().enumerate() {
                if budget.parts > MAX_MIME_PARTS {
                    break;
                }
                let index = i + 1;
                if chunk.trim().is_empty() {
                    continue;
                }
                let child = if section.is_empty() {
                    index.to_string()
                } else {
                    format!("{section}.{index}")
                };
                let (ph, pbody) = parse_headers(chunk);
                // RFC 2046: multipart/digest parts default to
                // message/rfc822, every other multipart to
                // text/plain.
                let child_default = if ctype == "multipart/digest" {
                    "message/rfc822"
                } else {
                    "text/plain"
                };
                collect_parts(
                    &ph,
                    pbody,
                    text,
                    html,
                    report,
                    attachments,
                    depth + 1,
                    &child,
                    budget,
                    child_default,
                );
            }
            return;
        }
    }

    // Nested message (forwarded mail): walk into it bounded by
    // the same depth/part budget, unless it was explicitly
    // attached as a file.
    if (ctype == "message/rfc822" || ctype == "message/global")
        && depth < MAX_MIME_DEPTH
        && !disposition_attachment
        && filename.is_none()
    {
        let decoded = decode_transfer_capped(body, encoding, MAX_BODY_TEXT_BYTES * 4).0;
        let inner = String::from_utf8_lossy(&decoded).into_owned();
        let (ph, pbody) = parse_headers(&inner);
        // The inner message's own headers are not the outer
        // message's; only its body parts are collected. Leak
        // is avoided by recursing on owned copies via a
        // synthetic single-part walk:
        collect_parts_owned(
            ph,
            pbody.to_string(),
            text,
            html,
            report,
            attachments,
            depth + 1,
            section,
            budget,
        );
        return;
    }

    // Leap-26: delivery/disposition report parts are kept
    // verbatim (bounded) for the delivery center instead of
    // being flattened into body text or an attachment.
    if (ctype == "message/delivery-status" || ctype == "message/disposition-notification")
        && report.is_none()
        && !quarantined
    {
        let (bytes, _) = decode_transfer_capped(body, encoding, crate::dsn::MAX_DSN_BYTES);
        *report = Some(String::from_utf8_lossy(&bytes).trim().to_string());
        return;
    }
    // Leap-28: TNEF (winmail.dat) expands into the real
    // attachments and body Outlook hid inside it. On decode
    // failure the part falls through as a plain attachment
    // with the failure named in the summary, never silently.
    let is_tnef_part = !quarantined
        && (ctype == "application/ms-tnef"
            || filename
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case("winmail.dat")));
    if is_tnef_part {
        let (bytes, total) = decode_transfer_capped(body, encoding, crate::tnef::MAX_TNEF_BYTES);
        if total <= crate::tnef::MAX_TNEF_BYTES as u64 {
            match crate::tnef::decode_tnef(&bytes) {
                Ok(decoded) => {
                    if budget.tnef_body_text.is_none() {
                        budget.tnef_body_text = decoded.body_text.clone();
                    }
                    if html.is_none() {
                        *html = decoded.body_html.clone();
                    }
                    let tnef_summary = decoded.summary();
                    for att in decoded.attachments {
                        if attachments.len() >= MAX_MIME_ATTACHMENTS {
                            break;
                        }
                        let name = sanitize_attachment_filename(&att.filename);
                        let remaining = MAX_TOTAL_STORED_ATTACHMENT_BYTES
                            .saturating_sub(budget.stored_attachment_bytes);
                        let stored = if att.data.len() <= remaining
                            && att.data.len() <= MAX_STORED_ATTACHMENT_BYTES
                        {
                            budget.stored_attachment_bytes += att.data.len();
                            Attachment::with_data(&name, &att.content_type, att.data)
                        } else {
                            // declared_size may be a bare
                            // PR_ATTACH_SIZE claim with no data
                            // behind it: cap it at ingest like
                            // other claimed sizes.
                            Attachment::metadata(
                                &name,
                                &att.content_type,
                                cap_claimed_attachment_bytes(
                                    att.declared_size.max(att.data.len() as u64),
                                ),
                            )
                        };
                        attachments.push(stored);
                    }
                    budget.tnef_summary = Some(tnef_summary);
                    return;
                }
                Err(e) => {
                    budget.tnef_summary = Some(format!("Outlook TNEF part not decoded: {e}"));
                }
            }
        } else {
            budget.tnef_summary = Some("Outlook TNEF part exceeds the decode size cap".into());
        }
    }
    // Leap-28: S/MIME CMS parts are assessed (and opaque
    // signed content recovered as the body when no text part
    // exists); the part itself stays as an attachment so the
    // original bytes are never lost. Chain trust is never
    // claimed in the summary.
    if !quarantined && crate::smime::is_smime_content_type(&ctype) {
        let (bytes, total) = decode_transfer_capped(body, encoding, crate::smime::MAX_SMIME_BYTES);
        if total <= crate::smime::MAX_SMIME_BYTES as u64 {
            match crate::smime::assess_smime(&bytes, None, 0) {
                Ok(report) => {
                    if budget.smime_body_text.is_none() {
                        if let Some(content) = &report.encapsulated_content {
                            let text = String::from_utf8_lossy(content)
                                .replace("\r\n", "\n")
                                .trim()
                                .to_string();
                            if !text.is_empty() {
                                budget.smime_body_text = Some(text);
                            }
                        }
                    }
                    budget.smime_summary = Some(report.summary.clone());
                }
                Err(e) => {
                    budget.smime_summary = Some(format!("S/MIME part not assessed: {e}"));
                }
            }
        }
    }
    // Calendar invites keep their bytes as an attachment so
    // the reading pane can parse the VEVENT and build an RSVP
    // reply; as plain text the invite would be flattened and
    // the UID/organizer lost.
    let is_calendar = ctype.starts_with("text/calendar") || ctype.starts_with("application/ics");
    let is_attachment = is_calendar || disposition_attachment || filename.is_some();
    if is_attachment {
        if attachments.len() >= MAX_MIME_ATTACHMENTS {
            return;
        }
        let remaining =
            MAX_TOTAL_STORED_ATTACHMENT_BYTES.saturating_sub(budget.stored_attachment_bytes);
        let cap = MAX_STORED_ATTACHMENT_BYTES.min(remaining);
        let (bytes, total) = decode_transfer_capped(body, encoding, cap);
        let part_section = if section.is_empty() { "TEXT" } else { section };
        let name = filename.unwrap_or_else(|| {
            if is_calendar {
                "invite.ics".into()
            } else {
                "attachment".into()
            }
        });
        // A duplicated Content-Type establishes no type,
        // and an unrecognized transfer encoding demotes
        // the entity to octet-stream (RFC 2045 section
        // 6.4): label the quarantined file unknown
        // rather than a type no reader agreed on.
        let attachment_ctype = if content_type_duplicated || unknown_encoding {
            "application/octet-stream"
        } else {
            ctype.as_str()
        };
        let att = if total > cap as u64 {
            // Metadata only, honest size, re-fetchable by section.
            Attachment::metadata(&name, attachment_ctype, total)
        } else {
            budget.stored_attachment_bytes += bytes.len();
            Attachment::with_data(&name, attachment_ctype, bytes)
        };
        attachments.push(att.with_remote_part(part_section, encoding));
        return;
    }
    let charset = param(&params, "charset").unwrap_or("utf-8");
    match ctype.as_str() {
        "text/html" => {
            if html.is_none() {
                let (bytes, _) = decode_transfer_capped(body, encoding, MAX_BODY_TEXT_BYTES);
                *html = Some(decode_charset(&bytes, charset).trim().to_string());
            }
        }
        _ => {
            // text/plain and anything else textual: first wins.
            if text.is_none() {
                let (bytes, _) = decode_transfer_capped(body, encoding, MAX_BODY_TEXT_BYTES);
                *text = Some(
                    decode_charset(&bytes, charset)
                        .replace("\r\n", "\n")
                        .trim()
                        .to_string(),
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_parts_owned(
    headers: Vec<Header>,
    body: String,
    text: &mut Option<String>,
    html: &mut Option<String>,
    report: &mut Option<String>,
    attachments: &mut Vec<Attachment>,
    depth: usize,
    section: &str,
    budget: &mut MimeBudget,
) {
    collect_parts(
        &headers,
        &body,
        text,
        html,
        report,
        attachments,
        depth,
        section,
        budget,
        "text/plain",
    );
}

/// Parse a raw RFC 5322 / MIME message into the fields Crabby
/// Mail stores. Charsets: see [`decode_charset`].
pub fn parse_mime_message(raw: &str) -> ParsedMessage {
    let (headers, body) = parse_headers(raw);
    let decoded = |name: &str| get_header(&headers, name).map(decode_header_value);
    // A duplicated top-level Content-Type is unknown,
    // not the absent-header text/plain default: neither
    // copy is read (collect_parts quarantines the body
    // as an attachment the same way). An unrecognized
    // top-level transfer encoding demotes the message
    // to octet-stream the same way (RFC 2045 section
    // 6.4).
    let (content_type, _) = if headers.iter().filter(|h| h.name == "content-type").count() > 1
        || !transfer_encoding_recognized(get_header(&headers, "content-transfer-encoding"))
    {
        ("application/octet-stream".to_string(), Vec::new())
    } else {
        parse_content_type(get_header(&headers, "content-type").unwrap_or("text/plain"))
    };
    let mut text = None;
    let mut html = None;
    let mut report = None;
    let mut attachments = Vec::new();
    let mut budget = MimeBudget::default();
    collect_parts(
        &headers,
        body,
        &mut text,
        &mut html,
        &mut report,
        &mut attachments,
        0,
        "",
        &mut budget,
        "text/plain",
    );
    // Address headers are parsed raw, never decoded first:
    // RFC 2047 decoding the whole value would turn decoded
    // specials in a display name into list syntax (issue
    // #912). `Address::parse` decodes encoded-words in the
    // display name after the address syntax is settled.
    let from = get_header(&headers, "from").and_then(Address::parse);
    let reply_to = get_header(&headers, "reply-to").and_then(Address::parse);
    let header_values = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|h| h.name == name)
            .map(|h| h.value.clone())
            .collect()
    };
    let authentication = from.as_ref().and_then(|from| {
        evaluate_sender_authentication(
            from,
            reply_to.as_ref(),
            &header_values("authentication-results"),
            get_header(&headers, "received-spf"),
            &header_values("dkim-signature"),
        )
    });
    ParsedMessage {
        from,
        to: get_header(&headers, "to")
            .map(parse_address_list)
            .unwrap_or_default(),
        cc: get_header(&headers, "cc")
            .map(parse_address_list)
            .unwrap_or_default(),
        subject: sanitize_display_text(&decoded("subject").unwrap_or_default(), 998),
        date_unix: get_header(&headers, "date").and_then(parse_rfc2822_date),
        message_id: get_header(&headers, "message-id").and_then(strip_angle_id),
        in_reply_to: get_header(&headers, "in-reply-to").and_then(strip_angle_id),
        references: get_header(&headers, "references")
            .map(parse_id_list)
            .unwrap_or_default(),
        content_type,
        body_text: text
            .or_else(|| budget.tnef_body_text.clone())
            .or_else(|| budget.smime_body_text.clone())
            .unwrap_or_default(),
        body_html: html,
        attachments,
        list_unsubscribe: get_header(&headers, "list-unsubscribe")
            .map(|v| v.trim().chars().take(4096).collect()),
        list_unsubscribe_post: get_header(&headers, "list-unsubscribe-post")
            .is_some_and(|v| v.to_ascii_lowercase().contains("one-click")),
        list_id: get_header(&headers, "list-id").map(|v| v.trim().chars().take(1024).collect()),
        list_post: get_header(&headers, "list-post").map(|v| v.trim().chars().take(4096).collect()),
        list_help: get_header(&headers, "list-help").map(|v| v.trim().chars().take(4096).collect()),
        list_subscribe: get_header(&headers, "list-subscribe")
            .map(|v| v.trim().chars().take(4096).collect()),
        auto_submitted: get_header(&headers, "auto-submitted").and_then(AutoSubmitted::parse),
        authentication,
        // Leap-16: keep the raw Autocrypt header (bounded:
        // keydata for a normal key is ~1-2 KiB; 16 KiB cap
        // refuses header-flood abuse) for peer harvesting.
        autocrypt: get_header(&headers, "autocrypt")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.len() <= 16_384),
        autocrypt_gossip: header_values("autocrypt-gossip")
            .into_iter()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty() && v.len() <= 16_384)
            .take(8)
            .collect(),
        arc_headers: headers
            .iter()
            .filter(|h| {
                matches!(
                    h.name.as_str(),
                    "arc-seal" | "arc-message-signature" | "arc-authentication-results"
                )
            })
            .take(crate::arc::MAX_ARC_HEADERS)
            .map(|h| {
                let name = match h.name.as_str() {
                    "arc-seal" => "ARC-Seal",
                    "arc-message-signature" => "ARC-Message-Signature",
                    _ => "ARC-Authentication-Results",
                };
                format!("{name}: {}", h.value.trim())
            })
            .filter(|line| line.len() <= crate::arc::MAX_ARC_HEADER_BYTES)
            .collect(),
        report_body: report,
        tnef_summary: budget.tnef_summary.clone(),
        smime_summary: budget.smime_summary.clone(),
        headers,
    }
}

impl ParsedMessage {
    /// Convert into a stored [`Message`] in the given folder.
    pub fn into_message(
        self,
        account_id: &str,
        folder_id: &str,
        fallback_date_unix: i64,
    ) -> Message {
        Message {
            id: String::new(),
            account_id: account_id.to_string(),
            folder_id: folder_id.to_string(),
            message_id_header: self.message_id,
            in_reply_to: self.in_reply_to,
            references: self.references,
            from: self
                .from
                .unwrap_or_else(|| Address::new(Some("Unknown sender"), "unknown@invalid")),
            to: self.to,
            cc: self.cc,
            bcc: Vec::new(),
            subject: self.subject,
            date_unix: self.date_unix.unwrap_or(fallback_date_unix),
            body_text: self.body_text,
            body_html: self.body_html,
            flags: Flags::default(),
            attachments: self.attachments,
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: self.list_unsubscribe,
            list_unsubscribe_post: self.list_unsubscribe_post,
            list_id: self.list_id,
            auto_submitted: self.auto_submitted,
            authentication: self.authentication,
            autocrypt: self.autocrypt,
            autocrypt_gossip: self.autocrypt_gossip,
            arc_headers: self.arc_headers,
            report_body: self.report_body,
            tnef_summary: self.tnef_summary,
            smime_summary: self.smime_summary,
            list_post: self.list_post,
            list_help: self.list_help,
            list_subscribe: self.list_subscribe,
        }
    }
}

// ---------- compose drafts + autosave ----------

#[derive(Clone, Debug, PartialEq)]
pub struct ComposeDraft {
    pub id: String,
    pub account_id: AccountId,
    /// Raw recipient entries as typed; validated on queue.
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub body: String,
    pub in_reply_to: Option<String>,
    /// `References` chain (bare ids, no angle brackets),
    /// Leap-6: vacation/RSVP replies thread properly.
    pub references: Vec<String>,
    /// Extra headers to emit verbatim on send (Leap-6, e.g.
    /// `Auto-Submitted: auto-replied` on a vacation reply).
    /// Validated against a reserved-name denylist at build
    /// time in `protocol::OutgoingMessage::build_raw`.
    pub extra_headers: Vec<(String, String)>,
    /// Legacy name-only attachments (kept for store compat);
    /// new attaches carry their bytes in `attachments`.
    pub attachment_names: Vec<String>,
    pub attachments: Vec<Attachment>,
    pub created_unix: i64,
    pub updated_unix: i64,
    /// Bumps on every edit; the autosave writer stores the
    /// revision it persisted so stale writes are detectable.
    pub revision: u64,
    pub dirty: bool,
    pub last_saved_unix: Option<i64>,
    /// Server Drafts copy: UID + UIDVALIDITY from APPENDUID and
    /// the local revision that was uploaded, so an edited draft
    /// replaces (APPEND new + UID EXPUNGE old) instead of
    /// piling up copies. `None` until first uploaded.
    pub remote_uid: Option<u64>,
    pub remote_uid_validity: Option<u64>,
    pub uploaded_revision: Option<u64>,
    /// Leap-16 PGP/MIME: when set, `body` is a prebuilt
    /// RFC 3156 multipart body and this is its Content-Type
    /// header value. Attachments are already inside the
    /// (possibly encrypted) inner part; the outgoing builder
    /// must not wrap it again. `None` for ordinary drafts.
    pub pgp_mime_content_type: Option<String>,
    /// Leap-30 compose crypto state (serialized
    /// `leap30::DraftCryptoState`): mode, subject-protection
    /// choice and the recipients the user explicitly
    /// confirmed a plaintext downgrade for. No key material,
    /// no passphrase, ever.
    pub crypto_state: Option<String>,
    /// Compose delivery options (serialized
    /// `SmtpSendOptions`: DSN / REQUIRETLS / FUTURERELEASE /
    /// DELIVERBY / MT-PRIORITY). `None` = plain submission.
    /// Persisted with the draft and carried into the queued
    /// message at queue time; never silently dropped.
    pub send_options: Option<String>,
}

impl ComposeDraft {
    pub fn new(id: &str, account_id: &str, now_unix: i64) -> Self {
        Self {
            id: id.to_string(),
            account_id: account_id.to_string(),
            to: Vec::new(),
            cc: Vec::new(),
            bcc: Vec::new(),
            subject: String::new(),
            body: String::new(),
            in_reply_to: None,
            references: Vec::new(),
            extra_headers: Vec::new(),
            attachment_names: Vec::new(),
            attachments: Vec::new(),
            created_unix: now_unix,
            updated_unix: now_unix,
            revision: 0,
            dirty: false,
            last_saved_unix: None,
            remote_uid: None,
            remote_uid_validity: None,
            uploaded_revision: None,
            pgp_mime_content_type: None,
            crypto_state: None,
            send_options: None,
        }
    }

    fn touch(&mut self, now_unix: i64) {
        self.updated_unix = now_unix;
        self.revision += 1;
        self.dirty = true;
    }

    pub fn edit_subject(&mut self, subject: String, now_unix: i64) {
        self.subject = subject;
        self.touch(now_unix);
    }
    pub fn edit_body(&mut self, body: String, now_unix: i64) {
        self.body = body;
        self.touch(now_unix);
    }
    pub fn edit_recipients(&mut self, to: Vec<String>, now_unix: i64) {
        self.to = to;
        self.touch(now_unix);
    }

    /// Autosave when there are unsaved edits and the user has
    /// paused for at least `idle_secs`.
    pub fn should_autosave(&self, now_unix: i64, idle_secs: i64) -> bool {
        self.dirty && now_unix - self.updated_unix >= idle_secs
    }

    pub fn mark_saved(&mut self, now_unix: i64) {
        self.dirty = false;
        self.last_saved_unix = Some(now_unix);
    }

    pub fn autosave_label(&self) -> String {
        if self.dirty {
            "Unsaved changes".into()
        } else if let Some(t) = self.last_saved_unix {
            format!("Autosaved locally at {} UTC", format_date_label(t, t))
        } else {
            "Not saved yet".into()
        }
    }

    /// Parsed delivery options (`None` text = plain
    /// submission). A corrupt stored record is an error,
    /// never a silent downgrade to plain.
    pub fn parsed_send_options(&self) -> Result<SmtpSendOptions, String> {
        match &self.send_options {
            None => Ok(SmtpSendOptions::default()),
            Some(text) => SmtpSendOptions::parse(text).map_err(|e| e.to_string()),
        }
    }

    /// Set delivery options from the compose form; the
    /// default clears the field so plain drafts stay plain.
    pub fn set_send_options(&mut self, options: &SmtpSendOptions, now_unix: i64) {
        self.send_options = if options.is_default() {
            None
        } else {
            Some(options.serialize())
        };
        self.touch(now_unix);
    }

    /// Blocking problems that stop queueing to the Outbox.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let all: Vec<&String> = self.to.iter().chain(&self.cc).chain(&self.bcc).collect();
        if self.to.iter().all(|t| t.trim().is_empty()) {
            errors.push("add at least one recipient".into());
        }
        let mut recipient_count = 0usize;
        for entry in all {
            if entry.chars().any(|c| c.is_control()) {
                errors.push("recipient contains control characters".into());
                continue;
            }
            for addr in entry.split(',') {
                let addr = addr.trim();
                if !addr.is_empty() {
                    recipient_count += 1;
                    if Address::parse(addr).is_none() {
                        errors.push(format!("invalid address: {addr}"));
                    }
                }
            }
        }
        if recipient_count > MAX_ADDRESSES_PER_FIELD {
            errors.push(format!(
                "too many recipients ({recipient_count}, max {MAX_ADDRESSES_PER_FIELD})"
            ));
        }
        if self.subject.chars().any(|c| c.is_control()) {
            errors.push("subject contains control characters".into());
        }
        if self.subject.chars().count() > 998 {
            errors.push("subject is too long (max 998 characters)".into());
        }
        if self.body.len() > MAX_BODY_TEXT_BYTES {
            errors.push(format!(
                "message body is too large ({} bytes, max {MAX_BODY_TEXT_BYTES})",
                self.body.len()
            ));
        }
        if self.attachments.len() > MAX_MIME_ATTACHMENTS {
            errors.push(format!(
                "too many attachments ({}, max {MAX_MIME_ATTACHMENTS})",
                self.attachments.len()
            ));
        }
        let attachment_bytes: u64 = self
            .attachments
            .iter()
            .map(|a| a.size_bytes)
            .fold(0u64, u64::saturating_add);
        if attachment_bytes > MAX_TOTAL_STORED_ATTACHMENT_BYTES as u64 {
            errors.push(format!(
                "attachments total {attachment_bytes} bytes, over the {MAX_TOTAL_STORED_ATTACHMENT_BYTES} byte cap"
            ));
        }
        if let Err(e) = self.parsed_send_options() {
            errors.push(format!("delivery options are invalid: {e}"));
        }
        for att in &self.attachments {
            if att.data.is_empty() && att.size_bytes > 0 {
                errors.push(format!(
                    "attachment {:?} has no stored bytes and cannot be sent",
                    att.filename
                ));
            }
        }
        errors.truncate(32);
        errors
    }

    /// Non-blocking nudges shown before queueing.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.subject.trim().is_empty() {
            out.push("no subject".into());
        }
        if self.body.trim().is_empty() {
            out.push("empty body".into());
        }
        // Duplicate envelope recipients (case-insensitive).
        let mut seen: Vec<String> = Vec::new();
        let mut dup = false;
        for list in [&self.to, &self.cc, &self.bcc] {
            for entry in list {
                for addr in parse_address_list(entry) {
                    let key = addr.email.to_ascii_lowercase();
                    if seen.contains(&key) {
                        dup = true;
                    } else {
                        seen.push(key);
                    }
                }
            }
        }
        if dup {
            out.push("duplicate recipient".into());
        }
        if !self.attachment_names.is_empty() && self.attachments.is_empty() {
            out.push("attachment names without file data will not be sent".into());
        }
        out
    }

    pub fn recipient_addresses(&self) -> Vec<Address> {
        self.to.iter().flat_map(|t| parse_address_list(t)).collect()
    }

    /// Materialize as a Drafts-folder message.
    pub fn to_message(&self, folder_id: &str, from: Address, now_unix: i64) -> Message {
        Message {
            id: format!("draft-msg-{}", self.id),
            account_id: self.account_id.clone(),
            folder_id: folder_id.to_string(),
            message_id_header: None,
            in_reply_to: self.in_reply_to.clone(),
            references: self.references.clone(),
            from,
            to: self.recipient_addresses(),
            cc: self.cc.iter().flat_map(|t| parse_address_list(t)).collect(),
            bcc: self
                .bcc
                .iter()
                .flat_map(|t| parse_address_list(t))
                .collect(),
            subject: self.subject.clone(),
            date_unix: now_unix,
            body_text: self.body.clone(),
            body_html: None,
            flags: Flags {
                read: true,
                draft: true,
                ..Flags::default()
            },
            attachments: self
                .attachments
                .iter()
                .cloned()
                .chain(
                    self.attachment_names
                        .iter()
                        .map(|n| Attachment::metadata(n, "application/octet-stream", 0)),
                )
                .collect(),
            labels: Vec::new(),
            modseq: None,
            list_unsubscribe: None,
            list_unsubscribe_post: false,
            list_id: None,
            auto_submitted: None,
            authentication: None,
            autocrypt: None,
            autocrypt_gossip: Vec::new(),
            arc_headers: Vec::new(),
            report_body: None,
            tnef_summary: None,
            smime_summary: None,
            list_post: None,
            list_help: None,
            list_subscribe: None,
        }
    }

    /// Queue for sending via the offline outbox. The UI must say
    /// "queued" until SMTP actually accepts the message.
    pub fn queue_outbox(&self, now_unix: i64) -> Result<OutboxEntry, Vec<String>> {
        let errors = self.validate();
        if !errors.is_empty() {
            return Err(errors);
        }
        Ok(OutboxEntry {
            draft_id: self.id.clone(),
            queued_unix: now_unix,
            state: OutboxState::QueuedOffline,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutboxState {
    QueuedOffline,
    Sending,
    FailedRetry,
    Sent,
}

impl OutboxState {
    pub fn label(self) -> &'static str {
        match self {
            OutboxState::QueuedOffline => "Queued in Outbox - will send when connected",
            OutboxState::Sending => "Sending...",
            OutboxState::FailedRetry => "Sending failed - kept in Outbox for retry",
            OutboxState::Sent => "Sent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    pub draft_id: String,
    pub queued_unix: i64,
    pub state: OutboxState,
}

// ---------- rules / filters ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Condition {
    FromContains(String),
    ToContains(String),
    SubjectContains(String),
    BodyContains(String),
    HasAttachment,
    IsUnread,
    /// Leap-2 additions. All string needles are bounded and an
    /// empty needle never matches (it used to match everything).
    FromDomain(String),
    LabelContains(String),
    AttachmentNameContains(String),
    IsFlagged,
    /// Message date strictly before this unix time.
    DateBefore(i64),
    /// Message date at/after this unix time.
    DateAfter(i64),
}

impl Condition {
    pub fn matches(&self, msg: &Message) -> bool {
        let contains = |hay: &str, needle: &str| {
            let needle = needle.trim();
            !needle.is_empty()
                && needle.chars().count() <= 256
                && filter_rules::fold_case(hay).contains(&filter_rules::fold_case(needle))
        };
        match self {
            Condition::FromContains(n) => {
                contains(&msg.from.display(), n) || contains(&msg.from.email, n)
            }
            Condition::ToContains(n) => msg
                .to
                .iter()
                .chain(&msg.cc)
                .chain(&msg.bcc)
                .any(|a| contains(&a.display(), n) || contains(&a.email, n)),
            Condition::SubjectContains(n) => contains(&msg.subject, n),
            Condition::BodyContains(n) => {
                let body: String = msg
                    .body_text
                    .chars()
                    .take(MAX_BODY_TEXT_BYTES / 4)
                    .collect();
                contains(&body, n)
            }
            Condition::HasAttachment => msg.has_attachment(),
            Condition::IsUnread => msg.is_unread(),
            Condition::FromDomain(n) => {
                filter_rules::sender_domain_matches(&msg.from.email, n, false)
            }
            Condition::LabelContains(n) => msg.labels.iter().any(|l| contains(l, n)),
            Condition::AttachmentNameContains(n) => {
                msg.attachments.iter().any(|a| contains(&a.filename, n))
            }
            Condition::IsFlagged => msg.flags.flagged,
            Condition::DateBefore(t) => msg.date_unix < *t,
            Condition::DateAfter(t) => msg.date_unix >= *t,
        }
    }
    pub fn describe(&self) -> String {
        match self {
            Condition::FromContains(n) => format!("from contains {n:?}"),
            Condition::ToContains(n) => format!("to contains {n:?}"),
            Condition::SubjectContains(n) => format!("subject contains {n:?}"),
            Condition::BodyContains(n) => format!("body contains {n:?}"),
            Condition::HasAttachment => "has attachment".into(),
            Condition::IsUnread => "is unread".into(),
            Condition::FromDomain(n) => format!("from domain {n:?}"),
            Condition::LabelContains(n) => format!("label contains {n:?}"),
            Condition::AttachmentNameContains(n) => {
                format!("attachment name contains {n:?}")
            }
            Condition::IsFlagged => "is flagged".into(),
            Condition::DateBefore(t) => format!("date before {t}"),
            Condition::DateAfter(t) => format!("date at/after {t}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleAction {
    MoveToFolder(FolderId),
    MarkRead,
    Flag,
    AddLabel(String),
    MoveToTrash,
    MarkUnread,
    Unflag,
    /// Move to the owning account's Archive system folder.
    MoveToArchive,
}

impl RuleAction {
    pub fn describe(&self) -> String {
        match self {
            RuleAction::MoveToFolder(f) => format!("move to folder {f}"),
            RuleAction::MarkRead => "mark read".into(),
            RuleAction::Flag => "flag".into(),
            RuleAction::AddLabel(l) => format!("add label {l:?}"),
            RuleAction::MoveToTrash => "move to trash".into(),
            RuleAction::MarkUnread => "mark unread".into(),
            RuleAction::Unflag => "unflag".into(),
            RuleAction::MoveToArchive => "move to archive".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchMode {
    All,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub mode: MatchMode,
    pub conditions: Vec<Condition>,
    pub actions: Vec<RuleAction>,
    pub stop_processing: bool,
}

impl Rule {
    pub fn matches(&self, msg: &Message) -> bool {
        if !self.enabled || self.conditions.is_empty() || self.conditions.len() > 32 {
            return false;
        }
        match self.mode {
            MatchMode::All => self.conditions.iter().all(|c| c.matches(msg)),
            MatchMode::Any => self.conditions.iter().any(|c| c.matches(msg)),
        }
    }

    /// Structural problems that keep a rule from being saved /
    /// trusted from a hand-edited store. Empty = usable.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.name.trim().is_empty() || self.name.chars().count() > 120 {
            errors.push("rule name is empty or too long".into());
        }
        if self.conditions.is_empty() {
            errors.push("rule has no conditions".into());
        }
        if self.conditions.len() > 32 {
            errors.push("rule has too many conditions (max 32)".into());
        }
        if self.actions.is_empty() {
            errors.push("rule has no actions".into());
        }
        if self.actions.len() > 16 {
            errors.push("rule has too many actions (max 16)".into());
        }
        for action in &self.actions {
            if let RuleAction::AddLabel(label) = action {
                if label.trim().is_empty()
                    || label.chars().count() > 64
                    || label.chars().any(|c| c.is_control())
                {
                    errors.push(format!("invalid rule label {label:?}"));
                }
            }
        }
        errors
    }
}

/// Run the store's rules over one message, in order. Returns a
/// human-readable log of what fired (empty = no rule matched).
pub fn apply_rules(store: &mut MailStore, message_id: &str) -> Vec<String> {
    let mut log = Vec::new();
    let rules = store.rules.clone();
    for rule in &rules {
        let Some(msg) = store.message(message_id).cloned() else {
            break;
        };
        if !rule.matches(&msg) {
            continue;
        }
        for action in &rule.actions {
            match action {
                RuleAction::MoveToFolder(fid) => {
                    if store.move_message(message_id, fid) {
                        log.push(format!("{}: {}", rule.name, action.describe()));
                    }
                }
                RuleAction::MoveToTrash => {
                    if store.trash_message(message_id) {
                        log.push(format!("{}: {}", rule.name, action.describe()));
                    }
                }
                RuleAction::MarkRead => {
                    store.mark_read(message_id, true);
                    log.push(format!("{}: {}", rule.name, action.describe()));
                }
                RuleAction::Flag => {
                    store.set_flagged(message_id, true);
                    log.push(format!("{}: {}", rule.name, action.describe()));
                }
                RuleAction::AddLabel(label) => {
                    let label = sanitize_display_text(label, 64);
                    if !label.is_empty() {
                        if let Some(m) = store.message_mut(message_id) {
                            if !m.labels.contains(&label) && m.labels.len() < 64 {
                                m.labels.push(label);
                            }
                        }
                        log.push(format!("{}: {}", rule.name, action.describe()));
                    }
                }
                RuleAction::MarkUnread => {
                    store.mark_read(message_id, false);
                    log.push(format!("{}: {}", rule.name, action.describe()));
                }
                RuleAction::Unflag => {
                    store.set_flagged(message_id, false);
                    log.push(format!("{}: {}", rule.name, action.describe()));
                }
                RuleAction::MoveToArchive => {
                    let archive = store
                        .message(message_id)
                        .map(|m| m.account_id.clone())
                        .and_then(|acc| {
                            store
                                .system_folder(&acc, FolderKind::Archive)
                                .map(|f| f.id.clone())
                        });
                    if let Some(fid) = archive {
                        if store.move_message(message_id, &fid) {
                            log.push(format!("{}: {}", rule.name, action.describe()));
                        }
                    }
                }
            }
        }
        if log.len() >= MAX_RULES_PER_MESSAGE_LOG {
            break;
        }
        if rule.stop_processing {
            break;
        }
    }
    log.truncate(MAX_RULES_PER_MESSAGE_LOG);
    log
}

/// Run enabled rules over every Inbox message of one account
/// (the manual "Run rules now" action; IMAP import applies the
/// same rules per newly imported message). Returns
/// (messages touched, action log lines).
pub fn run_rules_on_inbox(store: &mut MailStore, account_id: &str) -> (usize, Vec<String>) {
    let Some(inbox) = store
        .system_folder(account_id, FolderKind::Inbox)
        .map(|f| f.id.clone())
    else {
        return (0, Vec::new());
    };
    let ids: Vec<String> = store
        .messages
        .iter()
        .filter(|m| m.folder_id == inbox)
        .map(|m| m.id.clone())
        .collect();
    let mut touched = 0;
    let mut log = Vec::new();
    for id in ids {
        let lines = apply_rules(store, &id);
        if !lines.is_empty() {
            touched += 1;
            log.extend(lines);
            if log.len() >= 4096 {
                log.truncate(4096);
                break;
            }
        }
    }
    (touched, log)
}

// ---------- sync: implemented in protocol ----------

pub const IMAP_IMPLEMENTED: bool = true;
pub const SMTP_IMPLEMENTED: bool = true;

/// Back-compat alias: protocol errors are [`MailError`].
pub type SyncError = MailError;

// ---------- demo mailbox (clearly labeled sample data) ----------

fn demo_msg(
    account: &str,
    folder: &str,
    from: (&str, &str),
    to: &[(&str, &str)],
    subject: &str,
    date_unix: i64,
    body: &str,
    flags: Flags,
) -> Message {
    Message {
        id: String::new(),
        account_id: account.to_string(),
        folder_id: folder.to_string(),
        message_id_header: None,
        in_reply_to: None,
        references: Vec::new(),
        from: Address::new(Some(from.0), from.1),
        to: to.iter().map(|(n, e)| Address::new(Some(n), e)).collect(),
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: subject.to_string(),
        date_unix,
        body_text: body.to_string(),
        body_html: None,
        flags,
        attachments: Vec::new(),
        labels: Vec::new(),
        modseq: None,
        list_unsubscribe: None,
        list_unsubscribe_post: false,
        list_id: None,
        auto_submitted: None,
        authentication: None,
        autocrypt: None,
        autocrypt_gossip: Vec::new(),
        arc_headers: Vec::new(),
        report_body: None,
        tnef_summary: None,
        smime_summary: None,
        list_post: None,
        list_help: None,
        list_subscribe: None,
    }
}

/// The built-in sample mailbox shown until real accounts exist.
/// Every address is an example/local address and the account is
/// labeled demo; dates are relative to `now_unix` so Today /
/// Yesterday labels stay truthful whenever it is opened.
pub fn demo_mailbox(now_unix: i64) -> MailStore {
    let hour = 3600;
    let day = 86_400;
    let mut store = MailStore::new();
    let acc = store.add_account("Demo account", "demo@crabby.local");
    if let Some(a) = store.accounts.iter_mut().find(|a| a.id == acc) {
        a.sync_state = SyncState::DemoLocal;
    }
    let fid =
        |store: &MailStore, kind: FolderKind| store.system_folder(&acc, kind).unwrap().id.clone();
    let inbox = fid(&store, FolderKind::Inbox);
    let sent = fid(&store, FolderKind::Sent);
    let drafts_f = fid(&store, FolderKind::Drafts);
    let trash = fid(&store, FolderKind::Trash);
    let spam = fid(&store, FolderKind::Spam);
    let projects = store
        .add_custom_folder(&acc, "Projects", None)
        .expect("demo custom folder");
    let me = ("Demo User", "demo@crabby.local");

    // Thread: three messages linked by References headers.
    let mut root = demo_msg(
        &acc,
        &inbox,
        ("Maya Chen", "maya@example.com"),
        &[me],
        "Crabby suite design review",
        now_unix - 26 * hour,
        "Hi,\n\nI put together the first pass of the suite layout: a navy folder pane, a paper-white message list and a calm reading pane, so it feels familiar to Windows users without copying anyone's identity.\n\nCould you look at the spacing in the three-pane view before Friday? The attachment has the notes from today's session.\n\nThanks,\nMaya",
        Flags { read: true, ..Flags::default() },
    );
    root.message_id_header = Some("suite-review-1@example.com".into());
    root.attachments.push(Attachment::metadata(
        "design-notes.pdf",
        "application/pdf",
        248_120,
    ));
    store.add_message(root);

    let mut reply = demo_msg(
        &acc,
        &inbox,
        ("Alex Rivera", "alex@example.com"),
        &[me, ("Maya Chen", "maya@example.com")],
        "Re: Crabby suite design review",
        now_unix - 3 * hour,
        "The three-pane layout reads well. Two small things:\n\n1. The unread count pills need a touch more contrast on the navy pane.\n2. Glass should stay on the chrome only; the reading pane must stay opaque so long messages remain readable.\n\nOtherwise this is ready for the P1 screenshot pass.\n\nAlex",
        Flags::default(),
    );
    reply.message_id_header = Some("suite-review-2@example.com".into());
    reply.in_reply_to = Some("suite-review-1@example.com".into());
    reply.references = vec!["suite-review-1@example.com".into()];
    store.add_message(reply);

    let mut latest = demo_msg(
        &acc,
        &inbox,
        ("Maya Chen", "maya@example.com"),
        &[me],
        "Re: Crabby suite design review",
        now_unix - 1 * hour,
        "Agreed on both points. I have updated the layout notes and attached the revised spacing spec.\n\nSummary of what changed:\n- Folder pane keeps the deep navy identity in Light, Dark and Glass.\n- Message list and reading pane stay opaque paper surfaces.\n- Compose opens as an opaque dialog card, even in Glass.\n\nIf this looks right, I will lock the design tokens for the rest of the suite apps.\n\nMaya",
        Flags { flagged: true, ..Flags::default() },
    );
    latest.message_id_header = Some("suite-review-3@example.com".into());
    latest.in_reply_to = Some("suite-review-2@example.com".into());
    latest.references = vec![
        "suite-review-1@example.com".into(),
        "suite-review-2@example.com".into(),
    ];
    latest.attachments.push(Attachment::metadata(
        "spacing-spec.pdf",
        "application/pdf",
        96_400,
    ));
    latest.labels.push("Design".into());
    store.add_message(latest);

    let mut invoice = demo_msg(
        &acc,
        &inbox,
        ("Priya Nair", "priya@example.com"),
        &[me],
        "Invoice for December hosting",
        now_unix - 5 * hour,
        "Hello,\n\nAttached is the invoice for December hosting. Payment is due within 14 days; the PDF has the full breakdown.\n\nRegards,\nPriya",
        Flags::default(),
    );
    invoice.attachments.push(Attachment::metadata(
        "invoice-december.pdf",
        "application/pdf",
        58_210,
    ));
    store.add_message(invoice);

    store.add_message(demo_msg(
        &acc,
        &inbox,
        ("Crabby CI", "ci@crabby.local"),
        &[me],
        "Nightly build passed on Windows, Linux and macOS",
        now_unix - 30 * hour,
        "The nightly build is green on all three platforms, including the GUI smoke tests.\n\nThis is a demo message in the local sample mailbox; no real CI mail was received.",
        Flags { read: true, ..Flags::default() },
    ));
    store.add_message(demo_msg(
        &acc,
        &inbox,
        ("Sam Ortiz", "sam@example.com"),
        &[me],
        "Lunch on Friday?",
        now_unix - 3 * day,
        "Are you free for lunch on Friday around noon? There is a new place near the office I have been meaning to try.\n\nSam",
        Flags { read: true, ..Flags::default() },
    ));
    let mut news = demo_msg(
        &acc,
        &inbox,
        ("Rust UI Weekly", "news@example.com"),
        &[me],
        "Rendering text without a framework",
        now_unix - 4 * day,
        "This week: glyph rasterization, shaping basics, and why a small own-engine text stack can stay fast and dependency-light.\n\nYou are receiving this demo newsletter because it ships with the sample mailbox.",
        Flags { read: true, ..Flags::default() },
    );
    news.labels.push("Newsletter".into());
    news.list_id = Some("Rust UI Weekly <news.example.com>".into());
    news.list_unsubscribe = Some(
        "<mailto:leave@lists.example.com?subject=unsubscribe>, <https://lists.example.com/unsubscribe/demo>"
            .into(),
    );
    news.list_unsubscribe_post = true;
    news.list_post = Some("<mailto:rust-ui-weekly@lists.example.com>".into());
    news.list_help =
        Some("<https://lists.example.com/help>, <mailto:help@lists.example.com>".into());
    news.list_subscribe = Some(
        "<https://lists.example.com/subscribe>, <mailto:join@lists.example.com?subject=subscribe>"
            .into(),
    );
    store.add_message(news);

    // Calendar invite with a real text/calendar part so the
    // reading pane RSVP card has honest demo data.
    let mut invite = demo_msg(
        &acc,
        &inbox,
        ("Maya Chen", "maya@example.com"),
        &[me],
        "Invitation: Crabby suite design review",
        now_unix - 2 * hour,
        "Maya Chen invited you to Crabby suite design review.\n\nAgenda: spacing spec, Glass chrome, screenshot pass. Reply with Accept, Tentative or Decline from the invite card.",
        Flags::default(),
    );
    let invite_start = now_unix + day;
    let ics = format!(
        "BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:demo-design-review@crabby.local\r\nSUMMARY:Crabby suite design review\r\nORGANIZER:mailto:maya@example.com\r\nDTSTART:{}\r\nDTEND:{}\r\nLOCATION:Room 4 / video call\r\nSEQUENCE:0\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        crate::interop::ics_stamp_for_demo(invite_start),
        crate::interop::ics_stamp_for_demo(invite_start + hour),
    );
    invite.attachments.push(Attachment::with_data(
        "invite.ics",
        "text/calendar; method=REQUEST",
        ics.into_bytes(),
    ));
    invite.labels.push("Invite".into());
    store.add_message(invite);

    store.add_message(demo_msg(
        &acc,
        &sent,
        me,
        &[("Alex Rivera", "alex@example.com")],
        "Notes from today's sync",
        now_unix - 2 * day,
        "Alex,\n\nQuick recap: Mail is local-first, the folder model and threading are in, and IMAP/SMTP sync runs over TLS with an offline outbox.\n\nDemo User",
        Flags { read: true, ..Flags::default() },
    ));

    let mut draft_msg = demo_msg(
        &acc,
        &drafts_f,
        me,
        &[("Maya Chen", "maya@example.com")],
        "Proposal outline",
        now_unix - 6 * hour,
        "Draft outline:\n\n1. Local store and threading\n2. Compose with autosave\n3. Rules and search\n4. IMAP/SMTP over TLS",
        Flags { read: true, draft: true, ..Flags::default() },
    );
    draft_msg.id = "draft-msg-demo-draft-1".into();
    store.add_message(draft_msg);
    let mut draft = ComposeDraft::new("demo-draft-1", &acc, now_unix - 6 * hour);
    draft.to = vec!["maya@example.com".into()];
    draft.subject = "Proposal outline".into();
    draft.body = "Draft outline:\n\n1. Local store and threading\n2. Compose with autosave\n3. Rules and search\n4. IMAP/SMTP over TLS".into();
    draft.mark_saved(now_unix - 6 * hour);
    store.drafts.push(draft);

    store.add_message(demo_msg(
        &acc,
        &projects,
        ("Maya Chen", "maya@example.com"),
        &[me],
        "Milestone checklist for Mail P1",
        now_unix - 2 * day - 4 * hour,
        "Checklist:\n\n- Account and folder model\n- Thread grouping and search\n- Compose draft with autosave state\n- Rules model\n- JSON local store\n- Light, Dark and Glass screenshot QA",
        Flags { read: true, flagged: true, ..Flags::default() },
    ));
    store.add_message(demo_msg(
        &acc,
        &spam,
        ("Prize Center", "prizes@example.invalid"),
        &[me],
        "You won a prize (demo spam)",
        now_unix - 8 * hour,
        "This is sample spam so the Spam folder is not empty in the demo mailbox. Nothing here is real.",
        Flags::default(),
    ));
    store.add_message(demo_msg(
        &acc,
        &trash,
        ("Old Offers", "offers@example.com"),
        &[me],
        "Last week's promotional offer",
        now_unix - 6 * day,
        "An old demo offer, already in Trash.",
        Flags {
            read: true,
            ..Flags::default()
        },
    ));

    store.rules.push(Rule {
        id: "rule-ci".into(),
        name: "Flag CI mail".into(),
        enabled: true,
        mode: MatchMode::All,
        conditions: vec![Condition::FromContains("ci@crabby.local".into())],
        actions: vec![RuleAction::Flag, RuleAction::AddLabel("CI".into())],
        stop_processing: false,
    });
    store.rules.push(Rule {
        id: "rule-invoices".into(),
        name: "Label invoices".into(),
        enabled: true,
        mode: MatchMode::All,
        conditions: vec![Condition::SubjectContains("invoice".into())],
        actions: vec![RuleAction::AddLabel("Finance".into())],
        stop_processing: false,
    });
    store
}

// ---------- minimal JSON (store format, no dependencies) ----------

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            // Integral and in range only: a fractional or huge
            // persisted number must not truncate/saturate into a
            // plausible different value (993.9 is not port 993,
            // 1e30 is not a timestamp).
            Json::Num(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= -9_223_372_036_854_775_808.0
                    && *n < 9_223_372_036_854_775_808.0 =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= 0.0
                    && *n < 18_446_744_073_709_551_616.0 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
    fn str_or(&self, key: &str, fallback: &str) -> String {
        self.get(key)
            .and_then(Json::as_str)
            .unwrap_or(fallback)
            .to_string()
    }

    pub fn to_string_pretty(&self) -> String {
        let mut out = String::new();
        self.write(&mut out, 0);
        out.push('\n');
        out
    }

    fn write(&self, out: &mut String, indent: usize) {
        let indent = indent.min(64);
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Json::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9.007_199_254_740_992e15 {
                    out.push_str(&format!("{}", *n as i64));
                } else {
                    out.push_str(&format!("{n}"));
                }
            }
            Json::Str(s) => write_json_string(out, s),
            Json::Arr(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    item.write(out, indent + 1);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push(']');
            }
            Json::Obj(pairs) => {
                if pairs.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                for (i, (k, v)) in pairs.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    write_json_string(out, k);
                    out.push_str(": ");
                    v.write(out, indent + 1);
                    if i + 1 < pairs.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
        }
    }
}

fn write_json_string(out: &mut String, s: &str) {
    foundation::text::write_json_string(out, s)
}

pub fn parse_json(input: &str) -> Result<Json, String> {
    if input.len() > 512 * 1024 * 1024 {
        return Err("JSON input exceeds 512 MiB cap".into());
    }
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let value = parse_json_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing data at byte {pos}"));
    }
    Ok(value)
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    *pos = foundation::text::skip_ws(bytes, *pos);
}

fn parse_json_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<Json, String> {
    // A hand-edited/hostile store must not stack-overflow the
    // recursive parser; real stores nest <10 deep.
    if depth > 64 {
        return Err("JSON nesting exceeds 64 levels".into());
    }
    skip_ws(bytes, pos);
    let Some(&b) = bytes.get(*pos) else {
        return Err("unexpected end of JSON".into());
    };
    match b {
        b'{' => {
            *pos += 1;
            let mut pairs = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b'}') {
                *pos += 1;
                return Ok(Json::Obj(pairs));
            }
            loop {
                skip_ws(bytes, pos);
                let key = match parse_json_value(bytes, pos, depth + 1)? {
                    Json::Str(s) => s,
                    _ => return Err(format!("object key must be a string at byte {pos}")),
                };
                skip_ws(bytes, pos);
                if bytes.get(*pos) != Some(&b':') {
                    return Err(format!("expected ':' at byte {pos}"));
                }
                *pos += 1;
                let value = parse_json_value(bytes, pos, depth + 1)?;
                pairs.push((key, value));
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => {
                        *pos += 1;
                        return Ok(Json::Obj(pairs));
                    }
                    _ => return Err(format!("expected ',' or '}}' at byte {pos}")),
                }
            }
        }
        b'[' => {
            *pos += 1;
            let mut items = Vec::new();
            skip_ws(bytes, pos);
            if bytes.get(*pos) == Some(&b']') {
                *pos += 1;
                return Ok(Json::Arr(items));
            }
            loop {
                items.push(parse_json_value(bytes, pos, depth + 1)?);
                skip_ws(bytes, pos);
                match bytes.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => {
                        *pos += 1;
                        return Ok(Json::Arr(items));
                    }
                    _ => return Err(format!("expected ',' or ']' at byte {pos}")),
                }
            }
        }
        b'"' => Ok(Json::Str(parse_json_string(bytes, pos)?)),
        b't' => expect_lit(bytes, pos, "true", Json::Bool(true)),
        b'f' => expect_lit(bytes, pos, "false", Json::Bool(false)),
        b'n' => expect_lit(bytes, pos, "null", Json::Null),
        _ => {
            let start = *pos;
            while *pos < bytes.len()
                && matches!(bytes[*pos], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9')
            {
                *pos += 1;
            }
            let text = std::str::from_utf8(&bytes[start..*pos])
                .map_err(|_| "invalid number".to_string())?;
            text.parse::<f64>()
                .map(Json::Num)
                .map_err(|_| format!("invalid number {text:?}"))
        }
    }
}

fn expect_lit(bytes: &[u8], pos: &mut usize, lit: &str, value: Json) -> Result<Json, String> {
    if bytes[*pos..].starts_with(lit.as_bytes()) {
        *pos += lit.len();
        Ok(value)
    } else {
        Err(format!("invalid literal at byte {pos}"))
    }
}

fn parse_json_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    // Caller guarantees bytes[*pos] == '"'.
    *pos += 1;
    let mut out = String::new();
    loop {
        let Some(&b) = bytes.get(*pos) else {
            return Err("unterminated JSON string".into());
        };
        *pos += 1;
        match b {
            b'"' => return Ok(out),
            b'\\' => {
                let Some(&esc) = bytes.get(*pos) else {
                    return Err("unterminated JSON escape".into());
                };
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let read4 = |bytes: &[u8], pos: &mut usize| -> Result<u32, String> {
                            if *pos + 4 > bytes.len() {
                                return Err("short \\u escape".into());
                            }
                            let hex = std::str::from_utf8(&bytes[*pos..*pos + 4])
                                .map_err(|_| "bad \\u escape".to_string())?;
                            *pos += 4;
                            u32::from_str_radix(hex, 16).map_err(|_| "bad \\u escape".to_string())
                        };
                        let mut cp = read4(bytes, pos)?;
                        if (0xd800..0xdc00).contains(&cp) && bytes[*pos..].starts_with(b"\\u") {
                            *pos += 2;
                            let lo = read4(bytes, pos)?;
                            if (0xdc00..0xe000).contains(&lo) {
                                cp = 0x1_0000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                        }
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                    _ => return Err(format!("invalid JSON escape \\{}", esc as char)),
                }
            }
            _ => {
                // Copy the full UTF-8 sequence for this byte.
                let start = *pos - 1;
                let mut end = *pos;
                while end < bytes.len() && (bytes[end] & 0xc0) == 0x80 {
                    end += 1;
                }
                let s = std::str::from_utf8(&bytes[start..end])
                    .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                out.push_str(s);
                *pos = end;
            }
        }
    }
}

// ---------- store <-> JSON + disk ----------

fn addr_json(a: &Address) -> Json {
    Json::Obj(vec![
        (
            "name".into(),
            a.name.clone().map(Json::Str).unwrap_or(Json::Null),
        ),
        ("email".into(), Json::Str(a.email.clone())),
    ])
}

fn addr_from_json(j: &Json) -> Address {
    Address {
        name: j.get("name").and_then(Json::as_str).map(str::to_string),
        email: j.str_or("email", ""),
    }
}

fn addrs_json(list: &[Address]) -> Json {
    Json::Arr(list.iter().map(addr_json).collect())
}

fn addrs_from_json(j: Option<&Json>) -> Vec<Address> {
    j.and_then(Json::as_arr)
        .map(|a| a.iter().map(addr_from_json).collect())
        .unwrap_or_default()
}

fn attachment_json(a: &Attachment) -> Json {
    Json::Obj(vec![
        ("filename".into(), Json::Str(a.filename.clone())),
        ("content_type".into(), Json::Str(a.content_type.clone())),
        ("size_bytes".into(), Json::Num(a.size_bytes as f64)),
        ("data_b64".into(), Json::Str(base64_encode(&a.data))),
        (
            "mime_section".into(),
            a.mime_section.clone().map(Json::Str).unwrap_or(Json::Null),
        ),
        (
            "transfer_encoding".into(),
            a.transfer_encoding
                .clone()
                .map(Json::Str)
                .unwrap_or(Json::Null),
        ),
    ])
}

fn attachment_from_json(a: &Json) -> Attachment {
    // Sections/encodings from a store file are re-validated:
    // a hostile or corrupted store must not be able to inject
    // IMAP syntax through a later BODY.PEEK[<section>].
    let section = a.get("mime_section").and_then(Json::as_str);
    let encoding = a.get("transfer_encoding").and_then(Json::as_str);
    let mut att = Attachment {
        filename: sanitize_attachment_filename(&a.str_or("filename", "attachment")),
        content_type: a
            .str_or("content_type", "application/octet-stream")
            .chars()
            .take(128)
            .filter(|c| !c.is_control())
            .collect(),
        // Claimed size is untrusted metadata, capped at
        // ingest like the section/encoding re-validation
        // above; see MAX_CLAIMED_ATTACHMENT_BYTES.
        size_bytes: cap_claimed_attachment_bytes(
            a.get("size_bytes").and_then(Json::as_u64).unwrap_or(0),
        ),
        data: a
            .get("data_b64")
            .and_then(Json::as_str)
            .and_then(|v| {
                // Never materialize more than the stored cap
                // from a store file, whatever it claims.
                if base64_decoded_len(v)? > MAX_STORED_ATTACHMENT_BYTES as u64 {
                    return None;
                }
                base64_decode(v)
            })
            .unwrap_or_default(),
        mime_section: None,
        transfer_encoding: None,
    };
    if let Some(section) = section {
        att = att.with_remote_part(section, encoding);
    }
    att
}

fn attachments_json(list: &[Attachment]) -> Json {
    Json::Arr(list.iter().map(attachment_json).collect())
}

fn attachments_from_json(j: Option<&Json>) -> Vec<Attachment> {
    j.and_then(Json::as_arr)
        .map(|arr| {
            arr.iter()
                .take(MAX_MIME_ATTACHMENTS)
                .map(attachment_from_json)
                .collect()
        })
        .unwrap_or_default()
}

fn folder_status_json(status: FolderStatus) -> Json {
    let num = |v: Option<u64>| v.map(|n| Json::Num(n as f64)).unwrap_or(Json::Null);
    Json::Obj(vec![
        ("messages".into(), num(status.messages)),
        ("recent".into(), num(status.recent)),
        ("unseen".into(), num(status.unseen)),
        ("uid_next".into(), num(status.uid_next)),
        ("uid_validity".into(), num(status.uid_validity)),
        ("highest_modseq".into(), num(status.highest_modseq)),
        ("deleted".into(), num(status.deleted)),
    ])
}

fn folder_status_from_json(j: &Json) -> Option<FolderStatus> {
    // Null (never reported) and non-objects stay None; individual
    // absent/non-numeric items stay None per field, never zero.
    let get = |k: &str| j.get(k).and_then(Json::as_u64);
    let status = FolderStatus {
        messages: get("messages"),
        recent: get("recent"),
        unseen: get("unseen"),
        uid_next: get("uid_next"),
        uid_validity: get("uid_validity"),
        highest_modseq: get("highest_modseq"),
        deleted: get("deleted"),
    };
    (status != FolderStatus::default()).then_some(status)
}

fn flags_json(f: Flags) -> Json {
    Json::Obj(vec![
        ("read".into(), Json::Bool(f.read)),
        ("flagged".into(), Json::Bool(f.flagged)),
        ("answered".into(), Json::Bool(f.answered)),
        ("draft".into(), Json::Bool(f.draft)),
        ("deleted".into(), Json::Bool(f.deleted)),
    ])
}

fn flags_from_json(j: Option<&Json>) -> Flags {
    let flag = |k: &str| {
        j.and_then(|f| f.get(k))
            .and_then(Json::as_bool)
            .unwrap_or(false)
    };
    Flags {
        read: flag("read"),
        flagged: flag("flagged"),
        answered: flag("answered"),
        draft: flag("draft"),
        deleted: flag("deleted"),
    }
}

fn strings_json(list: &[String]) -> Json {
    Json::Arr(list.iter().cloned().map(Json::Str).collect())
}

fn strings_from_json(j: Option<&Json>) -> Vec<String> {
    j.and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .take(4096)
                .filter_map(|v| v.as_str().map(|s| s.chars().take(64 * 1024).collect()))
                .collect()
        })
        .unwrap_or_default()
}

fn server_json(s: &Option<ServerConfig>) -> Json {
    match s {
        None => Json::Null,
        Some(s) => Json::Obj(vec![
            ("host".into(), Json::Str(s.host.clone())),
            ("port".into(), Json::Num(s.port as f64)),
            ("tls".into(), Json::Str(s.tls.as_str().into())),
            ("username".into(), Json::Str(s.username.clone())),
        ]),
    }
}

fn server_from_json(j: Option<&Json>) -> Option<ServerConfig> {
    let j = j?;
    if matches!(j, Json::Null) {
        return None;
    }
    Some(ServerConfig {
        host: j.str_or("host", ""),
        // Out-of-range ports become 0 (unconfigured), never a
        // wrapped plausible port (66029 must not dial 493).
        port: j
            .get("port")
            .and_then(Json::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .unwrap_or(0),
        tls: j
            .get("tls")
            .and_then(Json::as_str)
            .and_then(TlsMode::from_str)
            .unwrap_or(TlsMode::ImplicitTls),
        username: j.str_or("username", ""),
    })
}

fn vacation_json(v: &Option<JmapVacation>) -> Json {
    match v {
        None => Json::Null,
        Some(v) => Json::Obj(vec![
            ("enabled".into(), Json::Bool(v.enabled)),
            (
                "from_date".into(),
                v.from_date.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "to_date".into(),
                v.to_date.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "subject".into(),
                v.subject.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "text_body".into(),
                v.text_body.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "html_body".into(),
                v.html_body.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
        ]),
    }
}

fn vacation_from_json(j: Option<&Json>) -> Option<JmapVacation> {
    let j = j?;
    if matches!(j, Json::Null) {
        return None;
    }
    let bounded = |key: &str, max: usize| -> Option<String> {
        j.get(key)
            .and_then(Json::as_str)
            .filter(|v| {
                v.len() <= max && !v.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
            })
            .map(str::to_string)
    };
    Some(JmapVacation {
        enabled: j.get("enabled").and_then(Json::as_bool).unwrap_or(false),
        from_date: bounded("from_date", 64),
        to_date: bounded("to_date", 64),
        subject: bounded("subject", 998),
        text_body: bounded("text_body", 65_536),
        html_body: bounded("html_body", 65_536),
    })
}

fn pop3_json(p: &Option<Pop3AccountConfig>) -> Json {
    match p {
        None => Json::Null,
        Some(p) => Json::Obj(vec![
            ("server".into(), server_json(&Some(p.server.clone()))),
            (
                "delete_after_download".into(),
                Json::Bool(p.delete_after_download),
            ),
            ("seen_uidls".into(), strings_json(&p.seen_uidls)),
        ]),
    }
}

fn pop3_from_json(j: Option<&Json>) -> Option<Pop3AccountConfig> {
    let j = j?;
    if matches!(j, Json::Null) {
        return None;
    }
    let server = server_from_json(j.get("server"))?;
    if server.host.is_empty() || server.port == 0 {
        return None;
    }
    // Seen UIDLs are validated, de-duplicated, sorted, and
    // capped on load: a hostile store cannot inject control
    // characters or unbounded state through them.
    let mut seen: Vec<String> = j
        .get("seen_uidls")
        .and_then(Json::as_arr)
        .map(|a| {
            a.iter()
                .take(MAX_POP3_SEEN_UIDLS)
                .filter_map(Json::as_str)
                .filter(|u| Pop3AccountConfig::is_valid_uidl(u))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    seen.sort();
    seen.dedup();
    Some(Pop3AccountConfig {
        server,
        delete_after_download: j
            .get("delete_after_download")
            .and_then(Json::as_bool)
            .unwrap_or(false),
        seen_uidls: seen,
    })
}

fn jmap_json(j: &Option<JmapAccountConfig>) -> Json {
    match j {
        None => Json::Null,
        Some(j) => Json::Obj(vec![
            ("session_url".into(), Json::Str(j.session_url.clone())),
            ("username".into(), Json::Str(j.username.clone())),
            ("auth_mode".into(), Json::Str(j.auth_mode.as_str().into())),
            (
                "api_url".into(),
                j.api_url.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "remote_account_id".into(),
                j.remote_account_id
                    .clone()
                    .map(Json::Str)
                    .unwrap_or(Json::Null),
            ),
            (
                "email_state".into(),
                j.email_state.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "mailbox_state".into(),
                j.mailbox_state.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            (
                "vacation_state".into(),
                j.vacation_state
                    .clone()
                    .map(Json::Str)
                    .unwrap_or(Json::Null),
            ),
            ("vacation".into(), vacation_json(&j.vacation)),
            (
                "vacation_fetched_unix".into(),
                j.vacation_fetched_unix
                    .map(|v| Json::Num(v as f64))
                    .unwrap_or(Json::Null),
            ),
        ]),
    }
}

fn jmap_from_json(j: Option<&Json>) -> Option<JmapAccountConfig> {
    let j = j?;
    if matches!(j, Json::Null) {
        return None;
    }
    let session_url = j.str_or("session_url", "");
    if session_url.is_empty() {
        return None;
    }
    Some(JmapAccountConfig {
        session_url,
        username: j.str_or("username", ""),
        auth_mode: j
            .get("auth_mode")
            .and_then(Json::as_str)
            .and_then(JmapAuthMode::from_str)
            .unwrap_or_default(),
        api_url: j.get("api_url").and_then(Json::as_str).map(str::to_string),
        remote_account_id: j
            .get("remote_account_id")
            .and_then(Json::as_str)
            .map(str::to_string),
        email_state: j
            .get("email_state")
            .and_then(Json::as_str)
            .map(str::to_string),
        mailbox_state: j
            .get("mailbox_state")
            .and_then(Json::as_str)
            .map(str::to_string),
        vacation_state: j
            .get("vacation_state")
            .and_then(Json::as_str)
            .map(str::to_string),
        vacation: vacation_from_json(j.get("vacation")),
        vacation_fetched_unix: j.get("vacation_fetched_unix").and_then(Json::as_i64),
    })
}

fn condition_json(c: &Condition) -> Json {
    let (kind, value) = match c {
        Condition::FromContains(v) => ("from-contains", Some(v.clone())),
        Condition::ToContains(v) => ("to-contains", Some(v.clone())),
        Condition::SubjectContains(v) => ("subject-contains", Some(v.clone())),
        Condition::BodyContains(v) => ("body-contains", Some(v.clone())),
        Condition::HasAttachment => ("has-attachment", None),
        Condition::IsUnread => ("is-unread", None),
        Condition::FromDomain(v) => ("from-domain", Some(v.clone())),
        Condition::LabelContains(v) => ("label-contains", Some(v.clone())),
        Condition::AttachmentNameContains(v) => ("attachment-name-contains", Some(v.clone())),
        Condition::IsFlagged => ("is-flagged", None),
        Condition::DateBefore(t) => ("date-before", Some(t.to_string())),
        Condition::DateAfter(t) => ("date-after", Some(t.to_string())),
    };
    Json::Obj(vec![
        ("kind".into(), Json::Str(kind.into())),
        ("value".into(), value.map(Json::Str).unwrap_or(Json::Null)),
    ])
}

fn condition_from_json(j: &Json) -> Option<Condition> {
    let v = || {
        j.get("value")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string()
    };
    Some(match j.get("kind").and_then(Json::as_str)? {
        "from-contains" => Condition::FromContains(v()),
        "to-contains" => Condition::ToContains(v()),
        "subject-contains" => Condition::SubjectContains(v()),
        "body-contains" => Condition::BodyContains(v()),
        "has-attachment" => Condition::HasAttachment,
        "is-unread" => Condition::IsUnread,
        "from-domain" => Condition::FromDomain(v()),
        "label-contains" => Condition::LabelContains(v()),
        "attachment-name-contains" => Condition::AttachmentNameContains(v()),
        "is-flagged" => Condition::IsFlagged,
        "date-before" => Condition::DateBefore(v().parse().ok()?),
        "date-after" => Condition::DateAfter(v().parse().ok()?),
        _ => return None,
    })
}

fn action_json(a: &RuleAction) -> Json {
    let (kind, value) = match a {
        RuleAction::MoveToFolder(f) => ("move-to-folder", Some(f.clone())),
        RuleAction::MarkRead => ("mark-read", None),
        RuleAction::Flag => ("flag", None),
        RuleAction::AddLabel(l) => ("add-label", Some(l.clone())),
        RuleAction::MoveToTrash => ("move-to-trash", None),
        RuleAction::MarkUnread => ("mark-unread", None),
        RuleAction::Unflag => ("unflag", None),
        RuleAction::MoveToArchive => ("move-to-archive", None),
    };
    Json::Obj(vec![
        ("kind".into(), Json::Str(kind.into())),
        ("value".into(), value.map(Json::Str).unwrap_or(Json::Null)),
    ])
}

fn action_from_json(j: &Json) -> Option<RuleAction> {
    let v = || {
        j.get("value")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string()
    };
    Some(match j.get("kind").and_then(Json::as_str)? {
        "move-to-folder" => RuleAction::MoveToFolder(v()),
        "mark-read" => RuleAction::MarkRead,
        "flag" => RuleAction::Flag,
        "add-label" => RuleAction::AddLabel(v()),
        "move-to-trash" => RuleAction::MoveToTrash,
        "mark-unread" => RuleAction::MarkUnread,
        "unflag" => RuleAction::Unflag,
        "move-to-archive" => RuleAction::MoveToArchive,
        _ => return None,
    })
}

impl MailStore {
    pub fn to_json(&self) -> Json {
        Json::Obj(vec![
            ("format".into(), Json::Str("crabby-mail-store".into())),
            ("version".into(), Json::Num(1.0)),
            ("next_id".into(), Json::Num(self.next_id as f64)),
            (
                "active_account_id".into(),
                self.active_account_id
                    .clone()
                    .map(Json::Str)
                    .unwrap_or(Json::Null),
            ),
            (
                "accounts".into(),
                Json::Arr(
                    self.accounts
                        .iter()
                        .map(|a| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(a.id.clone())),
                                ("display_name".into(), Json::Str(a.display_name.clone())),
                                ("email".into(), Json::Str(a.email.clone())),
                                ("imap".into(), server_json(&a.imap)),
                                ("smtp".into(), server_json(&a.smtp)),
                                ("pop3".into(), pop3_json(&a.pop3)),
                                ("jmap".into(), jmap_json(&a.jmap)),
                                ("sync_state".into(), Json::Str(a.sync_state.as_str().into())),
                                ("auth_method".into(), Json::Str(a.auth_method.as_str())),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "folders".into(),
                Json::Arr(
                    self.folders
                        .iter()
                        .map(|f| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(f.id.clone())),
                                ("account_id".into(), Json::Str(f.account_id.clone())),
                                ("name".into(), Json::Str(f.name.clone())),
                                ("kind".into(), Json::Str(f.kind.as_str().into())),
                                (
                                    "parent_id".into(),
                                    f.parent_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "remote_status".into(),
                                    f.remote_status
                                        .map(folder_status_json)
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "remote_id".into(),
                                    f.remote_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "messages".into(),
                Json::Arr(
                    self.messages
                        .iter()
                        .map(|m| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(m.id.clone())),
                                ("account_id".into(), Json::Str(m.account_id.clone())),
                                ("folder_id".into(), Json::Str(m.folder_id.clone())),
                                (
                                    "message_id_header".into(),
                                    m.message_id_header
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "in_reply_to".into(),
                                    m.in_reply_to.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                ("references".into(), strings_json(&m.references)),
                                ("from".into(), addr_json(&m.from)),
                                ("to".into(), addrs_json(&m.to)),
                                ("cc".into(), addrs_json(&m.cc)),
                                ("bcc".into(), addrs_json(&m.bcc)),
                                ("subject".into(), Json::Str(m.subject.clone())),
                                ("date_unix".into(), Json::Num(m.date_unix as f64)),
                                ("body_text".into(), Json::Str(m.body_text.clone())),
                                (
                                    "body_html".into(),
                                    m.body_html.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "flags".into(),
                                    Json::Obj(vec![
                                        ("read".into(), Json::Bool(m.flags.read)),
                                        ("flagged".into(), Json::Bool(m.flags.flagged)),
                                        ("answered".into(), Json::Bool(m.flags.answered)),
                                        ("draft".into(), Json::Bool(m.flags.draft)),
                                        ("deleted".into(), Json::Bool(m.flags.deleted)),
                                    ]),
                                ),
                                ("attachments".into(), attachments_json(&m.attachments)),
                                ("labels".into(), strings_json(&m.labels)),
                                (
                                    "modseq".into(),
                                    m.modseq.map(|v| Json::Num(v as f64)).unwrap_or(Json::Null),
                                ),
                                (
                                    "list_unsubscribe".into(),
                                    m.list_unsubscribe
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "list_unsubscribe_post".into(),
                                    Json::Bool(m.list_unsubscribe_post),
                                ),
                                (
                                    "list_id".into(),
                                    m.list_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "auto_submitted".into(),
                                    m.auto_submitted
                                        .as_ref()
                                        .map(|a| Json::Str(a.as_str().to_string()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "authentication".into(),
                                    m.authentication
                                        .as_ref()
                                        .map(|a| Json::Str(a.to_store_string()))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "autocrypt".into(),
                                    m.autocrypt.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                ("autocrypt_gossip".into(), strings_json(&m.autocrypt_gossip)),
                                ("arc_headers".into(), strings_json(&m.arc_headers)),
                                (
                                    "report_body".into(),
                                    m.report_body.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "tnef_summary".into(),
                                    m.tnef_summary.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "smime_summary".into(),
                                    m.smime_summary.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "list_post".into(),
                                    m.list_post.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "list_help".into(),
                                    m.list_help.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "list_subscribe".into(),
                                    m.list_subscribe
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "drafts".into(),
                Json::Arr(
                    self.drafts
                        .iter()
                        .map(|d| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(d.id.clone())),
                                ("account_id".into(), Json::Str(d.account_id.clone())),
                                ("to".into(), strings_json(&d.to)),
                                ("cc".into(), strings_json(&d.cc)),
                                ("bcc".into(), strings_json(&d.bcc)),
                                ("subject".into(), Json::Str(d.subject.clone())),
                                ("body".into(), Json::Str(d.body.clone())),
                                (
                                    "in_reply_to".into(),
                                    d.in_reply_to.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                ("references".into(), strings_json(&d.references)),
                                (
                                    "extra_headers".into(),
                                    Json::Arr(
                                        d.extra_headers
                                            .iter()
                                            .map(|(k, v)| {
                                                Json::Arr(vec![
                                                    Json::Str(k.clone()),
                                                    Json::Str(v.clone()),
                                                ])
                                            })
                                            .collect(),
                                    ),
                                ),
                                ("attachment_names".into(), strings_json(&d.attachment_names)),
                                ("attachments".into(), attachments_json(&d.attachments)),
                                ("created_unix".into(), Json::Num(d.created_unix as f64)),
                                ("updated_unix".into(), Json::Num(d.updated_unix as f64)),
                                ("revision".into(), Json::Num(d.revision as f64)),
                                ("dirty".into(), Json::Bool(d.dirty)),
                                (
                                    "last_saved_unix".into(),
                                    d.last_saved_unix
                                        .map(|t| Json::Num(t as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "remote_uid".into(),
                                    d.remote_uid
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "remote_uid_validity".into(),
                                    d.remote_uid_validity
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "uploaded_revision".into(),
                                    d.uploaded_revision
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "pgp_mime_content_type".into(),
                                    d.pgp_mime_content_type
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "crypto_state".into(),
                                    d.crypto_state.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "send_options".into(),
                                    d.send_options.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("snoozed".into(), Json::Str(self.snoozed.serialize())),
            (
                "scheduled_sends".into(),
                Json::Str(self.scheduled_sends.serialize()),
            ),
            ("follow_ups".into(), Json::Str(self.follow_ups.serialize())),
            ("cert_store".into(), Json::Str(self.cert_store.serialize())),
            (
                "template_library".into(),
                Json::Str(self.template_library.export_json()),
            ),
            (
                "smart_folders".into(),
                Json::Str(self.smart_folders.export_json()),
            ),
            (
                "folder_policies".into(),
                Json::Str(self.folder_policies.export_json()),
            ),
            (
                "identities".into(),
                Json::Str(self.identities.export_json()),
            ),
            (
                "sender_list".into(),
                Json::Str(self.sender_list.serialize()),
            ),
            (
                "vacation_replies".into(),
                Json::Str(self.vacation_replies.serialize()),
            ),
            ("vacation".into(), Json::Str(self.vacation.serialize())),
            ("quota".into(), Json::Str(self.quota.serialize())),
            (
                "saved_searches".into(),
                Json::Str(SavedSearch::list_to_text(&self.saved_searches)),
            ),
            (
                "conversation_view".into(),
                Json::Str(self.conversation_view.serialize()),
            ),
            (
                "address_book".into(),
                Json::Str(write_vcards(&self.address_book.contacts)),
            ),
            (
                "carddav".into(),
                self.carddav
                    .as_ref()
                    .map(|c| {
                        Json::Obj(vec![
                            ("server_url".into(), Json::Str(c.server_url.clone())),
                            ("username".into(), Json::Str(c.username.clone())),
                            (
                                "collection_href".into(),
                                Json::Str(c.collection_href.clone()),
                            ),
                            (
                                "collection_name".into(),
                                Json::Str(c.collection_name.clone()),
                            ),
                            (
                                "last_sync_unix".into(),
                                c.last_sync_unix
                                    .map(|t| Json::Num(t as f64))
                                    .unwrap_or(Json::Null),
                            ),
                            ("last_error".into(), Json::Str(c.last_error.clone())),
                            ("state".into(), Json::Str(c.state.clone())),
                        ])
                    })
                    .unwrap_or(Json::Null),
            ),
            (
                "rules".into(),
                Json::Arr(
                    self.rules
                        .iter()
                        .map(|r| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(r.id.clone())),
                                ("name".into(), Json::Str(r.name.clone())),
                                ("enabled".into(), Json::Bool(r.enabled)),
                                (
                                    "mode".into(),
                                    Json::Str(
                                        match r.mode {
                                            MatchMode::All => "all",
                                            MatchMode::Any => "any",
                                        }
                                        .into(),
                                    ),
                                ),
                                (
                                    "conditions".into(),
                                    Json::Arr(r.conditions.iter().map(condition_json).collect()),
                                ),
                                (
                                    "actions".into(),
                                    Json::Arr(r.actions.iter().map(action_json).collect()),
                                ),
                                ("stop_processing".into(), Json::Bool(r.stop_processing)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "outbox_queue".into(),
                Json::Arr(
                    self.outbox_queue
                        .iter()
                        .map(|q| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(q.id.clone())),
                                ("account_id".into(), Json::Str(q.account_id.clone())),
                                ("draft_id".into(), Json::Str(q.draft_id.clone())),
                                ("envelope_from".into(), Json::Str(q.envelope_from.clone())),
                                ("recipients".into(), strings_json(&q.recipients)),
                                ("raw_message".into(), Json::Str(q.raw_message.clone())),
                                ("queued_unix".into(), Json::Num(q.queued_unix as f64)),
                                ("attempts".into(), Json::Num(q.attempts as f64)),
                                (
                                    "next_attempt_unix".into(),
                                    Json::Num(q.next_attempt_unix as f64),
                                ),
                                ("state".into(), Json::Str(q.state.as_str().into())),
                                (
                                    "last_error".into(),
                                    q.last_error.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "jmap_email_id".into(),
                                    q.jmap_email_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                (
                                    "send_options".into(),
                                    if q.send_options.is_default() {
                                        Json::Null
                                    } else {
                                        Json::Str(q.send_options.serialize())
                                    },
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "folder_sync".into(),
                Json::Arr(
                    self.folder_sync
                        .iter()
                        .map(|f| {
                            Json::Obj(vec![
                                ("account_id".into(), Json::Str(f.account_id.clone())),
                                ("remote_folder".into(), Json::Str(f.remote_folder.clone())),
                                (
                                    "uid_validity".into(),
                                    f.uid_validity
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "highest_modseq".into(),
                                    f.highest_modseq
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                ("last_uid".into(), Json::Num(f.last_uid as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending_appends".into(),
                Json::Arr(
                    self.pending_appends
                        .iter()
                        .map(|q| {
                            Json::Obj(vec![
                                ("id".into(), Json::Str(q.id.clone())),
                                ("account_id".into(), Json::Str(q.account_id.clone())),
                                (
                                    "folder_kind".into(),
                                    Json::Str(q.folder_kind.as_str().into()),
                                ),
                                ("raw_message".into(), Json::Str(q.raw_message.clone())),
                                (
                                    "message_id".into(),
                                    q.message_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                ("queued_unix".into(), Json::Num(q.queued_unix as f64)),
                                ("attempts".into(), Json::Num(q.attempts as f64)),
                                (
                                    "next_attempt_unix".into(),
                                    Json::Num(q.next_attempt_unix as f64),
                                ),
                                (
                                    "last_error".into(),
                                    q.last_error.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending_flag_changes".into(),
                Json::Arr(
                    self.pending_flag_changes
                        .iter()
                        .map(|c| {
                            Json::Obj(vec![
                                ("account_id".into(), Json::Str(c.account_id.clone())),
                                ("message_id".into(), Json::Str(c.message_id.clone())),
                                ("add".into(), flags_json(c.add)),
                                ("remove".into(), flags_json(c.remove)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending_expunges".into(),
                Json::Arr(
                    self.pending_expunges
                        .iter()
                        .map(|e| {
                            Json::Obj(vec![
                                ("account_id".into(), Json::Str(e.account_id.clone())),
                                ("remote_folder".into(), Json::Str(e.remote_folder.clone())),
                                (
                                    "uid_validity".into(),
                                    e.uid_validity
                                        .map(|v| Json::Num(v as f64))
                                        .unwrap_or(Json::Null),
                                ),
                                ("uid".into(), Json::Num(e.uid as f64)),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending_jmap_edits".into(),
                Json::Arr(
                    self.pending_jmap_edits
                        .iter()
                        .map(|e| {
                            Json::Obj(vec![
                                ("account_id".into(), Json::Str(e.account_id.clone())),
                                ("email_id".into(), Json::Str(e.email_id.clone())),
                                (
                                    "message_id".into(),
                                    e.message_id.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                                ("add_keywords".into(), strings_json(&e.add_keywords)),
                                ("remove_keywords".into(), strings_json(&e.remove_keywords)),
                                (
                                    "move_to_folder_id".into(),
                                    e.move_to_folder_id
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                                (
                                    "move_from_folder_id".into(),
                                    e.move_from_folder_id
                                        .clone()
                                        .map(Json::Str)
                                        .unwrap_or(Json::Null),
                                ),
                                ("destroy".into(), Json::Bool(e.destroy)),
                                ("queued_unix".into(), Json::Num(e.queued_unix as f64)),
                                ("attempts".into(), Json::Num(e.attempts as f64)),
                                (
                                    "last_error".into(),
                                    e.last_error.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
            (
                "pending_vacation".into(),
                Json::Arr(
                    self.pending_vacation
                        .iter()
                        .map(|p| {
                            Json::Obj(vec![
                                ("account_id".into(), Json::Str(p.account_id.clone())),
                                ("vacation".into(), vacation_json(&Some(p.vacation.clone()))),
                                ("queued_unix".into(), Json::Num(p.queued_unix as f64)),
                                ("attempts".into(), Json::Num(p.attempts as f64)),
                                (
                                    "last_error".into(),
                                    p.last_error.clone().map(Json::Str).unwrap_or(Json::Null),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(j: &Json) -> Result<MailStore, String> {
        if j.get("format").and_then(Json::as_str) != Some("crabby-mail-store") {
            return Err("not a crabby-mail store file".into());
        }
        let version = j.get("version").and_then(Json::as_i64).unwrap_or(0);
        if version != 1 {
            return Err(format!("unsupported store version {version}"));
        }
        let mut store = MailStore::new();
        store.next_id = j.get("next_id").and_then(Json::as_u64).unwrap_or(0);
        // Absent in older stores; active_account() ignores an
        // id that no longer names an account.
        store.active_account_id = j
            .get("active_account_id")
            .and_then(Json::as_str)
            .map(str::to_string);
        for a in j.get("accounts").and_then(Json::as_arr).unwrap_or(&[]) {
            store.accounts.push(Account {
                id: a.str_or("id", ""),
                display_name: a.str_or("display_name", ""),
                email: a.str_or("email", ""),
                imap: server_from_json(a.get("imap")),
                smtp: server_from_json(a.get("smtp")),
                // Absent in older stores: not a POP3 account.
                pop3: pop3_from_json(a.get("pop3")),
                // Absent in older stores: not a JMAP account.
                jmap: jmap_from_json(a.get("jmap")),
                sync_state: a
                    .get("sync_state")
                    .and_then(Json::as_str)
                    .and_then(SyncState::from_str)
                    .unwrap_or(SyncState::NotConfigured),
                // Absent in older stores: password auth.
                auth_method: a
                    .get("auth_method")
                    .and_then(Json::as_str)
                    .map(AuthMethod::from_store_str)
                    .unwrap_or_default(),
            });
        }
        for f in j.get("folders").and_then(Json::as_arr).unwrap_or(&[]) {
            store.folders.push(Folder {
                id: f.str_or("id", ""),
                account_id: f.str_or("account_id", ""),
                name: f.str_or("name", ""),
                kind: f
                    .get("kind")
                    .and_then(Json::as_str)
                    .and_then(FolderKind::from_str)
                    .unwrap_or(FolderKind::Custom),
                parent_id: f
                    .get("parent_id")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                // Absent in older stores: no server counts known.
                remote_status: f.get("remote_status").and_then(folder_status_from_json),
                remote_id: f
                    .get("remote_id")
                    .and_then(Json::as_str)
                    .map(str::to_string),
            });
        }
        for m in j.get("messages").and_then(Json::as_arr).unwrap_or(&[]) {
            let flags = m.get("flags");
            let flag = |k: &str| {
                flags
                    .and_then(|f| f.get(k))
                    .and_then(Json::as_bool)
                    .unwrap_or(false)
            };
            store.messages.push(Message {
                id: m.str_or("id", ""),
                account_id: m.str_or("account_id", ""),
                folder_id: m.str_or("folder_id", ""),
                message_id_header: m
                    .get("message_id_header")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                in_reply_to: m
                    .get("in_reply_to")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                references: strings_from_json(m.get("references")),
                from: m
                    .get("from")
                    .map(addr_from_json)
                    .unwrap_or_else(|| Address::new(Some("Unknown sender"), "unknown@invalid")),
                to: addrs_from_json(m.get("to")),
                cc: addrs_from_json(m.get("cc")),
                bcc: addrs_from_json(m.get("bcc")),
                subject: m.str_or("subject", ""),
                date_unix: m.get("date_unix").and_then(Json::as_i64).unwrap_or(0),
                body_text: m.str_or("body_text", ""),
                body_html: m
                    .get("body_html")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                flags: Flags {
                    read: flag("read"),
                    flagged: flag("flagged"),
                    answered: flag("answered"),
                    draft: flag("draft"),
                    deleted: flag("deleted"),
                },
                attachments: attachments_from_json(m.get("attachments")),
                labels: strings_from_json(m.get("labels")),
                // Absent in older stores.
                modseq: m
                    .get("modseq")
                    .and_then(Json::as_i64)
                    .and_then(|v| u64::try_from(v).ok())
                    .filter(|v| *v > 0),
                list_unsubscribe: m
                    .get("list_unsubscribe")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                list_unsubscribe_post: m
                    .get("list_unsubscribe_post")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
                list_id: m.get("list_id").and_then(Json::as_str).map(str::to_string),
                // Absent in older stores.
                auto_submitted: m
                    .get("auto_submitted")
                    .and_then(Json::as_str)
                    .and_then(AutoSubmitted::parse),
                // Absent in older stores.
                authentication: m
                    .get("authentication")
                    .and_then(Json::as_str)
                    .and_then(SenderAuthentication::from_store_string),
                // Absent in older stores.
                autocrypt: m
                    .get("autocrypt")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= 16_384),
                autocrypt_gossip: strings_from_json(m.get("autocrypt_gossip"))
                    .into_iter()
                    .filter(|v| v.len() <= 16_384)
                    .take(8)
                    .collect(),
                arc_headers: strings_from_json(m.get("arc_headers"))
                    .into_iter()
                    .filter(|v| v.len() <= crate::arc::MAX_ARC_HEADER_BYTES)
                    .take(crate::arc::MAX_ARC_HEADERS)
                    .collect(),
                report_body: m
                    .get("report_body")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= crate::dsn::MAX_DSN_BYTES),
                tnef_summary: m
                    .get("tnef_summary")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= 1024),
                smime_summary: m
                    .get("smime_summary")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= 1024),
                list_post: m
                    .get("list_post")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                list_help: m
                    .get("list_help")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                list_subscribe: m
                    .get("list_subscribe")
                    .and_then(Json::as_str)
                    .map(str::to_string),
            });
        }
        for d in j.get("drafts").and_then(Json::as_arr).unwrap_or(&[]) {
            store.drafts.push(ComposeDraft {
                id: d.str_or("id", ""),
                account_id: d.str_or("account_id", ""),
                to: strings_from_json(d.get("to")),
                cc: strings_from_json(d.get("cc")),
                bcc: strings_from_json(d.get("bcc")),
                subject: d.str_or("subject", ""),
                body: d.str_or("body", ""),
                in_reply_to: d
                    .get("in_reply_to")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                references: strings_from_json(d.get("references")),
                extra_headers: d
                    .get("extra_headers")
                    .and_then(Json::as_arr)
                    .map(|a| {
                        a.iter()
                            .filter_map(|pair| {
                                let pair = pair.as_arr()?;
                                Some((
                                    pair.first()?.as_str()?.to_string(),
                                    pair.get(1)?.as_str()?.to_string(),
                                ))
                            })
                            .take(8)
                            .collect()
                    })
                    .unwrap_or_default(),
                attachment_names: strings_from_json(d.get("attachment_names")),
                attachments: attachments_from_json(d.get("attachments")),
                created_unix: d.get("created_unix").and_then(Json::as_i64).unwrap_or(0),
                updated_unix: d.get("updated_unix").and_then(Json::as_i64).unwrap_or(0),
                revision: d.get("revision").and_then(Json::as_u64).unwrap_or(0),
                dirty: d.get("dirty").and_then(Json::as_bool).unwrap_or(false),
                last_saved_unix: d.get("last_saved_unix").and_then(Json::as_i64),
                remote_uid: d.get("remote_uid").and_then(Json::as_u64),
                remote_uid_validity: d.get("remote_uid_validity").and_then(Json::as_u64),
                uploaded_revision: d.get("uploaded_revision").and_then(Json::as_u64),
                pgp_mime_content_type: d
                    .get("pgp_mime_content_type")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                crypto_state: d
                    .get("crypto_state")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= 8192),
                // Kept verbatim (bounded); parsed strictly at
                // validate/queue time so a corrupt record is
                // named there, not silently dropped here.
                send_options: d
                    .get("send_options")
                    .and_then(Json::as_str)
                    .map(str::to_string)
                    .filter(|v| v.len() <= 512),
            });
        }
        if let Some(text) = j.get("snoozed").and_then(Json::as_str) {
            store.snoozed = SnoozeQueue::deserialize(text);
        }
        if let Some(text) = j.get("scheduled_sends").and_then(Json::as_str) {
            store.scheduled_sends = ScheduledSendQueue::deserialize(text);
        }
        if let Some(text) = j.get("follow_ups").and_then(Json::as_str) {
            store.follow_ups = FollowUpQueue::deserialize(text);
        }
        if let Some(text) = j.get("cert_store").and_then(Json::as_str) {
            // Re-validated on load (re-parsed from DER).
            store.cert_store = CertStore::deserialize(text).0;
        }
        if let Some(text) = j.get("template_library").and_then(Json::as_str) {
            store.template_library = TemplateLibrary::deserialize(text).0;
        }
        if let Some(text) = j.get("smart_folders").and_then(Json::as_str) {
            // Re-validated on load; invalid rows are dropped.
            store.smart_folders = SmartFolderBook::deserialize(text).0;
        }
        if let Some(text) = j.get("folder_policies").and_then(Json::as_str) {
            store.folder_policies = FolderPolicyBook::deserialize(text).0;
        }
        if let Some(text) = j.get("identities").and_then(Json::as_str) {
            store.identities = IdentityBook::deserialize(text).0;
        }
        if let Some(text) = j.get("sender_list").and_then(Json::as_str) {
            store.sender_list = SenderList::deserialize(text);
        }
        if let Some(text) = j.get("vacation_replies").and_then(Json::as_str) {
            store.vacation_replies = crate::sieve::VacationLedger::deserialize(text);
        }
        if let Some(text) = j.get("vacation").and_then(Json::as_str) {
            store.vacation = crate::sieve::VacationConfig::deserialize(text);
        }
        if let Some(text) = j.get("quota").and_then(Json::as_str) {
            store.quota = crate::quota::QuotaBook::deserialize(text);
        }
        if let Some(text) = j.get("saved_searches").and_then(Json::as_str) {
            // Strict parse; a corrupt record keeps no saved
            // searches rather than inventing some (the rest
            // of the mailbox still loads).
            store.saved_searches = SavedSearch::list_from_text(text).unwrap_or_default();
        }
        if let Some(text) = j.get("conversation_view").and_then(Json::as_str) {
            store.conversation_view = ConversationViewState::deserialize(text);
        }
        if let Some(text) = j.get("address_book").and_then(Json::as_str) {
            let (contacts, _report) = parse_vcards(text);
            for contact in contacts {
                // Duplicate-email cards in a hand-edited store
                // are skipped, never merged silently.
                let _ = store.address_book.add(contact, 0);
            }
        }
        if let Some(c) = j.get("carddav") {
            if c.get("server_url").is_some() {
                store.carddav = Some(crate::carddav_sync::CardDavConfig {
                    server_url: c.str_or("server_url", ""),
                    username: c.str_or("username", ""),
                    collection_href: c.str_or("collection_href", ""),
                    collection_name: c.str_or("collection_name", ""),
                    last_sync_unix: c.get("last_sync_unix").and_then(Json::as_i64),
                    last_error: c.str_or("last_error", ""),
                    state: c.str_or("state", ""),
                });
            }
        }
        for r in j.get("rules").and_then(Json::as_arr).unwrap_or(&[]) {
            store.rules.push(Rule {
                id: r.str_or("id", ""),
                name: r.str_or("name", ""),
                enabled: r.get("enabled").and_then(Json::as_bool).unwrap_or(true),
                mode: if r.get("mode").and_then(Json::as_str) == Some("any") {
                    MatchMode::Any
                } else {
                    MatchMode::All
                },
                conditions: r
                    .get("conditions")
                    .and_then(Json::as_arr)
                    .map(|a| a.iter().filter_map(condition_from_json).collect())
                    .unwrap_or_default(),
                actions: r
                    .get("actions")
                    .and_then(Json::as_arr)
                    .map(|a| a.iter().filter_map(action_from_json).collect())
                    .unwrap_or_default(),
                stop_processing: r
                    .get("stop_processing")
                    .and_then(Json::as_bool)
                    .unwrap_or(false),
            });
        }
        for q in j.get("outbox_queue").and_then(Json::as_arr).unwrap_or(&[]) {
            // Delivery options parse strictly: a corrupt
            // record parks the entry as Failed with the
            // reason named, never a silent plain send.
            // Absent in older stores = plain submission.
            let (send_options, options_error) = match q.get("send_options").and_then(Json::as_str) {
                None => (SmtpSendOptions::default(), None),
                Some(text) => match SmtpSendOptions::parse(text) {
                    Ok(options) => (options, None),
                    Err(e) => (
                        SmtpSendOptions::default(),
                        Some(format!("stored delivery options are invalid: {e}")),
                    ),
                },
            };
            store.outbox_queue.push(QueuedMessage {
                id: q.str_or("id", ""),
                account_id: q.str_or("account_id", ""),
                draft_id: q.str_or("draft_id", ""),
                envelope_from: q.str_or("envelope_from", ""),
                recipients: strings_from_json(q.get("recipients")),
                raw_message: q.str_or("raw_message", ""),
                queued_unix: q.get("queued_unix").and_then(Json::as_i64).unwrap_or(0),
                attempts: q
                    .get("attempts")
                    .and_then(Json::as_u64)
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                    .unwrap_or(0),
                next_attempt_unix: q
                    .get("next_attempt_unix")
                    .and_then(Json::as_i64)
                    .unwrap_or(0),
                // Sending recovers to Queued (crash mid-send).
                state: if options_error.is_some() {
                    QueueState::Failed
                } else {
                    q.get("state")
                        .and_then(Json::as_str)
                        .and_then(QueueState::from_str)
                        .unwrap_or(QueueState::Queued)
                },
                last_error: options_error.or_else(|| {
                    q.get("last_error")
                        .and_then(Json::as_str)
                        .map(str::to_string)
                }),
                jmap_email_id: q
                    .get("jmap_email_id")
                    .and_then(Json::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 255)
                    .map(str::to_string),
                send_options,
            });
        }
        // Absent in older stores: empty incremental state.
        for f in j.get("folder_sync").and_then(Json::as_arr).unwrap_or(&[]) {
            store.folder_sync.push(FolderSyncState {
                account_id: f.str_or("account_id", ""),
                remote_folder: f.str_or("remote_folder", ""),
                uid_validity: f.get("uid_validity").and_then(Json::as_u64),
                highest_modseq: f.get("highest_modseq").and_then(Json::as_u64),
                last_uid: f.get("last_uid").and_then(Json::as_u64).unwrap_or(0),
            });
        }
        for q in j
            .get("pending_appends")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
        {
            store.pending_appends.push(PendingAppend {
                id: q.str_or("id", ""),
                account_id: q.str_or("account_id", ""),
                folder_kind: q
                    .get("folder_kind")
                    .and_then(Json::as_str)
                    .and_then(FolderKind::from_str)
                    .unwrap_or(FolderKind::Sent),
                raw_message: q.str_or("raw_message", ""),
                message_id: q
                    .get("message_id")
                    .and_then(Json::as_str)
                    .map(str::to_string),
                queued_unix: q.get("queued_unix").and_then(Json::as_i64).unwrap_or(0),
                attempts: q
                    .get("attempts")
                    .and_then(Json::as_u64)
                    .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
                    .unwrap_or(0),
                next_attempt_unix: q
                    .get("next_attempt_unix")
                    .and_then(Json::as_i64)
                    .unwrap_or(0),
                last_error: q
                    .get("last_error")
                    .and_then(Json::as_str)
                    .map(str::to_string),
            });
        }
        // Absent in older stores: no pending server changes.
        // Malformed entries are dropped, never trusted: empty
        // ids, empty/overlapping deltas, a smuggled \Deleted,
        // control characters in a folder name, UID 0.
        for c in j
            .get("pending_flag_changes")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
        {
            let account_id = c.str_or("account_id", "");
            let message_id = c.str_or("message_id", "");
            let mut add = flags_from_json(c.get("add"));
            let mut remove = flags_from_json(c.get("remove"));
            add.deleted = false;
            remove.deleted = false;
            // A flag in both deltas cancels out entirely.
            let overlap = add.intersection(remove);
            add = add.difference(overlap);
            remove = remove.difference(overlap);
            if account_id.is_empty()
                || message_id.is_empty()
                || (add.is_empty() && remove.is_empty())
            {
                continue;
            }
            // Coalesce duplicates a hand-edited store may carry.
            match store
                .pending_flag_changes
                .iter_mut()
                .find(|e| e.account_id == account_id && e.message_id == message_id)
            {
                Some(existing) => existing.absorb(add, remove),
                None => store.pending_flag_changes.push(PendingFlagChange {
                    account_id,
                    message_id,
                    add,
                    remove,
                }),
            }
        }
        store
            .pending_flag_changes
            .retain(|c| !(c.add.is_empty() && c.remove.is_empty()));
        for e in j
            .get("pending_expunges")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
        {
            let account_id = e.str_or("account_id", "");
            let remote_folder = e.str_or("remote_folder", "");
            let uid = e.get("uid").and_then(Json::as_u64).unwrap_or(0);
            if account_id.is_empty()
                || remote_folder.is_empty()
                || remote_folder.chars().any(|c| c.is_control())
                || uid == 0
            {
                continue;
            }
            let pending = PendingExpunge {
                account_id,
                remote_folder,
                uid_validity: e.get("uid_validity").and_then(Json::as_u64),
                uid,
            };
            if !store.pending_expunges.contains(&pending) {
                store.pending_expunges.push(pending);
            }
        }
        // Leap-24: pending JMAP edits. Absent in older
        // stores. Malformed entries are dropped, never
        // trusted: empty/control ids, invalid keywords,
        // empty edits, duplicates coalesced.
        for e in j
            .get("pending_jmap_edits")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(10_000)
        {
            let account_id = e.str_or("account_id", "");
            let email_id = e.str_or("email_id", "");
            if account_id.is_empty()
                || email_id.is_empty()
                || email_id.len() > 255
                || email_id.chars().any(|c| c.is_control())
            {
                continue;
            }
            let keywords = |key: &str| -> Vec<String> {
                e.get(key)
                    .and_then(Json::as_arr)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(Json::as_str)
                    .filter(|kw| crate::jmap::validate_keyword(kw).is_ok())
                    .take(64)
                    .map(str::to_string)
                    .collect()
            };
            let mut edit = PendingJmapEdit {
                account_id: account_id.clone(),
                email_id: email_id.clone(),
                message_id: e
                    .get("message_id")
                    .and_then(Json::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 512)
                    .map(str::to_string),
                add_keywords: Vec::new(),
                remove_keywords: Vec::new(),
                move_to_folder_id: e
                    .get("move_to_folder_id")
                    .and_then(Json::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 512)
                    .map(str::to_string),
                move_from_folder_id: e
                    .get("move_from_folder_id")
                    .and_then(Json::as_str)
                    .filter(|v| !v.is_empty() && v.len() <= 512)
                    .map(str::to_string),
                destroy: e.get("destroy").and_then(Json::as_bool).unwrap_or(false),
                queued_unix: e.get("queued_unix").and_then(Json::as_i64).unwrap_or(0),
                attempts: e.get("attempts").and_then(Json::as_u64).unwrap_or(0) as u32,
                last_error: e
                    .get("last_error")
                    .and_then(Json::as_str)
                    .filter(|v| v.len() <= 1024)
                    .map(str::to_string),
            };
            edit.absorb_keywords(&keywords("add_keywords"), &keywords("remove_keywords"));
            if edit.is_empty() {
                continue;
            }
            match store
                .pending_jmap_edits
                .iter_mut()
                .find(|x| x.account_id == account_id && x.email_id == email_id)
            {
                Some(existing) => {
                    if edit.destroy {
                        *existing = edit;
                    } else if !existing.destroy {
                        existing.absorb_keywords(&edit.add_keywords, &edit.remove_keywords);
                        if edit.move_to_folder_id.is_some() {
                            if existing.move_to_folder_id.is_none() {
                                existing.move_from_folder_id = edit.move_from_folder_id;
                            }
                            existing.move_to_folder_id = edit.move_to_folder_id;
                        }
                    }
                }
                None => store.pending_jmap_edits.push(edit),
            }
        }
        store.pending_jmap_edits.retain(|e| !e.is_empty());
        for p in j
            .get("pending_vacation")
            .and_then(Json::as_arr)
            .unwrap_or(&[])
            .iter()
            .take(256)
        {
            let account_id = p.str_or("account_id", "");
            let Some(vacation) = vacation_from_json(p.get("vacation")) else {
                continue;
            };
            if account_id.is_empty()
                || store
                    .pending_vacation
                    .iter()
                    .any(|x| x.account_id == account_id)
            {
                continue;
            }
            store.pending_vacation.push(PendingVacation {
                account_id,
                vacation,
                queued_unix: p.get("queued_unix").and_then(Json::as_i64).unwrap_or(0),
                attempts: p.get("attempts").and_then(Json::as_u64).unwrap_or(0) as u32,
                last_error: p
                    .get("last_error")
                    .and_then(Json::as_str)
                    .filter(|v| v.len() <= 1024)
                    .map(str::to_string),
            });
        }
        Ok(store)
    }

    pub fn serialize(&self) -> String {
        self.to_json().to_string_pretty()
    }

    pub fn deserialize(text: &str) -> Result<MailStore, String> {
        MailStore::from_json(&parse_json(text)?)
    }

    /// Atomic save: write a unique sibling temp file
    /// (`create_new`, 0600 on Unix — the store holds message
    /// bodies), fsync, then rename over the target so a crash
    /// mid-write cannot truncate the store and a planted temp
    /// symlink is never followed.
    pub fn save_to_path(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Unique per save (pid + process counter + nanos): two
        // concurrent saves in one process must not collide on
        // create_new or clobber each other's temp file.
        static SAVE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SAVE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("json.tmp-{}-{seq}-{nanos}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        let result = file
            .write_all(self.serialize().as_bytes())
            .and_then(|()| file.sync_all());
        drop(file);
        match result {
            Ok(()) => {
                std::fs::rename(&tmp, path)?;
                // Fsync the directory so the rename itself is
                // durable, not just the file contents.
                #[cfg(unix)]
                if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                    if let Ok(dir_file) = std::fs::File::open(dir) {
                        let _ = dir_file.sync_all();
                    }
                }
                Ok(())
            }
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    pub fn load_from_path(path: &Path) -> Result<MailStore, String> {
        let text = read_mailbox_text_capped(path, MAX_MAILBOX_STORE_BYTES)?;
        MailStore::deserialize(&text)
    }
}

/// Mailbox store load cap (512 MiB), enforced during the read.
const MAX_MAILBOX_STORE_BYTES: u64 = 512 * 1024 * 1024;

/// Single-open bounded mailbox read: the `take` cap is the
/// enforcement (a metadata-then-read pair lets a swapped or
/// growing file, or a special file whose metadata length is
/// 0, be read without bound); the handle length check only
/// fails fast with the exact size. Non-regular files are
/// refused and the text must be strict UTF-8.
fn read_mailbox_text_capped(path: &Path, cap: u64) -> Result<String, String> {
    use std::io::Read;
    let file = foundation::fs::open_regular_nonblocking(path, true)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("read {}: not a regular file", path.display()));
    }
    if meta.len() > cap {
        return Err(format!(
            "mailbox file {} is {} bytes, over the 512 MiB load cap",
            path.display(),
            meta.len()
        ));
    }
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if bytes.len() as u64 > cap {
        return Err(format!(
            "mailbox file {} is {} bytes, over the 512 MiB load cap",
            path.display(),
            bytes.len()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| format!("read {}: mailbox is not UTF-8 text", path.display()))
}

/// Startup load that can never destroy an existing mailbox:
/// missing file seeds and saves; a parsed store is used as-is
/// (an account-less store seeds in memory only, file
/// untouched); an unreadable/corrupt file is first copied
/// byte-identical to a `.corrupt` sibling (never overwriting
/// an earlier backup) and only then replaced by the seed —
/// if the backup fails, the seed runs in memory and the
/// original file is left exactly as found. Returns the store
/// plus an honest status note when anything unusual happened.
pub fn load_or_seed(path: &Path, seed: impl FnOnce() -> MailStore) -> (MailStore, Option<String>) {
    if !path.exists() {
        let store = seed();
        let note = store
            .save_to_path(path)
            .err()
            .map(|e| format!("Could not save new mailbox {}: {e}", path.display()));
        return (store, note);
    }
    match MailStore::load_from_path(path) {
        Ok(store) if !store.accounts.is_empty() => (store, None),
        Ok(_) => (
            seed(),
            Some("Saved mailbox has no accounts; showing demo data without overwriting it.".into()),
        ),
        Err(e) => {
            let mut backup = path.with_extension("json.corrupt");
            let mut n = 1;
            while backup.exists() {
                n += 1;
                backup = path.with_extension(format!("json.corrupt-{n}"));
            }
            match std::fs::copy(path, &backup) {
                Ok(_) => {
                    let store = seed();
                    let note = match store.save_to_path(path) {
                        Ok(()) => format!(
                            "Saved mailbox was unreadable ({e}); preserved as {} and started fresh.",
                            backup.display()
                        ),
                        Err(save_e) => format!(
                            "Saved mailbox was unreadable ({e}); preserved as {}, but saving the fresh mailbox failed: {save_e}",
                            backup.display()
                        ),
                    };
                    (store, Some(note))
                }
                Err(copy_e) => (
                    seed(),
                    Some(format!(
                        "Saved mailbox was unreadable ({e}) and could not be backed up ({copy_e}); showing demo data, original file untouched."
                    )),
                ),
            }
        }
    }
}

/// Pure app-data-dir resolution (testable): explicit override
/// wins, then the per-OS convention.
pub fn resolve_app_data_dir(
    override_dir: Option<&str>,
    appdata: Option<&str>,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
    os: &str,
) -> PathBuf {
    if let Some(d) = override_dir.filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    match os {
        "windows" => appdata
            .map(|a| PathBuf::from(a).join("CrabbyMail"))
            .unwrap_or_else(|| PathBuf::from("CrabbyMail")),
        "macos" => home
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("CrabbyMail")
            })
            .unwrap_or_else(|| PathBuf::from("CrabbyMail")),
        _ => {
            if let Some(x) = xdg_data_home.filter(|x| !x.is_empty()) {
                PathBuf::from(x).join("crabby-mail")
            } else if let Some(h) = home {
                PathBuf::from(h)
                    .join(".local")
                    .join("share")
                    .join("crabby-mail")
            } else {
                PathBuf::from("crabby-mail")
            }
        }
    }
}

/// App data directory for this process:
/// `CRABBY_MAIL_DATA_DIR` override, else `%APPDATA%\CrabbyMail`
/// (Windows), `~/Library/Application Support/CrabbyMail` (macOS),
/// `$XDG_DATA_HOME/crabby-mail` or `~/.local/share/crabby-mail`.
pub fn app_data_dir() -> PathBuf {
    let env = |k: &str| std::env::var(k).ok();
    resolve_app_data_dir(
        env("CRABBY_MAIL_DATA_DIR").as_deref(),
        env("APPDATA").as_deref(),
        env("HOME").as_deref(),
        env("XDG_DATA_HOME").as_deref(),
        std::env::consts::OS,
    )
}

pub fn store_path_in(dir: &Path) -> PathBuf {
    dir.join("mailbox.json")
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewChoice {
    Inbox,
    Compose,
    Account,
    Smart,
    /// Reading pane on an oversized, metadata-only attachment
    /// that can be re-fetched from the server (render/demo
    /// surface for the fetch-on-click card).
    Attachment,
    /// Sidebar badges from server-reported folder counts
    /// (LIST-STATUS; render/demo surface, seeded counts only).
    FolderCounts,
    /// Account switcher panel (render/demo seeds a second
    /// demo account; nothing is contacted).
    Accounts,
    /// Reading pane on a calendar-invite message with the
    /// RSVP card (render/demo surface).
    Invite,
    /// Reading pane on an OpenPGP-signed message with the
    /// verification banner (render/demo surface; demo key
    /// generated in memory, nothing contacted).
    Pgp,
    /// OpenPGP key-management dialog (Leap-16; render/demo
    /// seeds demo keys in memory, nothing contacted).
    Keys,
    /// Scheduling replies dialog (Leap-18 Calendar handoff
    /// inbox; render/demo seeds pending handoffs in memory,
    /// nothing contacted or queued).
    Handoff,
    /// Account dialog in JMAP mode (Leap-23; render/demo
    /// seeds fake JMAP values, nothing contacted).
    Jmap,
    /// Reading pane on a message with a safety banner
    /// (Leap-23; render/demo seeds a risky demo message,
    /// nothing contacted).
    Safety,
    /// Vacation reply dialog (Leap-24 JMAP
    /// VacationResponse; render/demo seeds a cached server
    /// value, nothing contacted).
    Vacation,
    /// Account dialog after autodiscovery filled the
    /// servers (Leap-25; render/demo seeds the found
    /// settings, nothing contacted).
    Autodiscover,
    /// Rules manager dialog (Leap-25; render/demo shows
    /// the demo rules, nothing contacted).
    Rules,
    /// Contacts dialog (Leap-26; render/demo seeds demo
    /// contacts, nothing contacted).
    Contacts,
    /// Delivery center dialog (Leap-26; render/demo seeds
    /// a DSN/MDN, nothing contacted).
    Delivery,
    /// Reading pane on a message with TNEF + S/MIME banners
    /// (Leap-28; render/demo seeds summaries, nothing
    /// contacted).
    Trust,
    /// Server Scripts (ManageSieve) dialog (Leap-29;
    /// render/demo seeds demo scripts, not connected).
    Scripts,
    /// Duplicate review dialog (Leap-29; render/demo seeds
    /// duplicate copies in memory).
    Duplicates,
    /// Conversation (threaded) message list (Leap-29).
    Threads,
    /// Mailing-list banner + actions dialog (Leap-30).
    ListActions,
    /// Autocrypt peer readiness dialog (Leap-30).
    Autocrypt,
    /// Compose crypto readiness matrix (Leap-30).
    ComposeCrypto,
    /// S/MIME certificate manager (Leap-31).
    Certs,
    /// Canned-response template picker/editor (Leap-31).
    Templates,
    /// Snooze + follow-up reminder list (Leap-31).
    Reminders,
    /// Contacts/groups/birthdays completion (Leap-32).
    Contacts32,
    /// Mailbox import/export (Leap-32).
    ImportExport,
    /// Smart-folder manager (Leap-32).
    Smart32,
    /// Account diagnostics (Leap-32).
    Diagnostics,
    /// Smart-query editor + import/export apply (Leap-33).
    SmartEdit,
    /// Retention policies + legal hold (Leap-33).
    Retention,
    /// Source inspector + print preview (Leap-33).
    SourcePrint,
    /// Identities and signatures (Leap-33).
    Identities,
    /// Focused-inbox triage queue (Leap-34).
    Focus,
    /// Waiting-on follow-up tracker (Leap-34).
    Waiting,
    /// Attachment audit (Leap-34).
    AttachAudit,
    /// Folder growth/quota forecast (Leap-34).
    Forecast,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub view: ViewChoice,
    pub once: bool,
    pub help: bool,
    /// Strict `--locale` override (en|es|fr|de); `None` falls
    /// back to `CRABBY_LOCALE`/`LC_ALL`/`LANG`.
    pub locale: Option<Locale>,
    pub version: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            theme: None,
            render: None,
            view: ViewChoice::Inbox,
            once: false,
            help: false,
            locale: None,
            version: false,
        }
    }
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(mut it: I) -> Result<Args, String> {
    let mut a = Args::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--help" | "-h" => a.help = true,
            "--version" | "-V" => a.version = true,
            "--locale" => {
                let v = it.next().ok_or("--locale needs en|es|fr|de")?;
                a.locale = Some(
                    Locale::try_from_tag(&v)
                        .ok_or(format!("unsupported --locale {v:?} (en|es|fr|de)"))?,
                );
            }
            "--once" => a.once = true,
            "--theme" => {
                let v = it.next().ok_or("--theme needs light|dark|glass")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => {
                a.render = Some(it.next().ok_or("--render needs a .png path")?);
            }
            "--view" => {
                let v = it
                    .next()
                    .ok_or("--view needs inbox|compose|account|smart|attachment|foldercounts|accounts|invite")?;
                a.view = match v.as_str() {
                    "inbox" => ViewChoice::Inbox,
                    "compose" => ViewChoice::Compose,
                    "account" => ViewChoice::Account,
                    "smart" => ViewChoice::Smart,
                    "attachment" => ViewChoice::Attachment,
                    "foldercounts" => ViewChoice::FolderCounts,
                    "accounts" => ViewChoice::Accounts,
                    "invite" => ViewChoice::Invite,
                    "pgp" => ViewChoice::Pgp,
                    "keys" => ViewChoice::Keys,
                    "handoff" => ViewChoice::Handoff,
                    "jmap" => ViewChoice::Jmap,
                    "safety" => ViewChoice::Safety,
                    "vacation" => ViewChoice::Vacation,
                    "autodiscover" => ViewChoice::Autodiscover,
                    "rules" => ViewChoice::Rules,
                    "contacts" => ViewChoice::Contacts,
                    "delivery" => ViewChoice::Delivery,
                    "trust" => ViewChoice::Trust,
                    "scripts" => ViewChoice::Scripts,
                    "duplicates" => ViewChoice::Duplicates,
                    "threads" => ViewChoice::Threads,
                    "listactions" => ViewChoice::ListActions,
                    "autocrypt" => ViewChoice::Autocrypt,
                    "composecrypto" => ViewChoice::ComposeCrypto,
                    "certs" => ViewChoice::Certs,
                    "templates" => ViewChoice::Templates,
                    "reminders" => ViewChoice::Reminders,
                    "contacts32" => ViewChoice::Contacts32,
                    "importexport" => ViewChoice::ImportExport,
                    "smart32" => ViewChoice::Smart32,
                    "diagnostics" => ViewChoice::Diagnostics,
                    "smartedit" => ViewChoice::SmartEdit,
                    "retention" => ViewChoice::Retention,
                    "sourceprint" => ViewChoice::SourcePrint,
                    "identities" => ViewChoice::Identities,
                    "focus" => ViewChoice::Focus,
                    "waiting" => ViewChoice::Waiting,
                    "attachaudit" => ViewChoice::AttachAudit,
                    "forecast" => ViewChoice::Forecast,
                    _ => {
                        return Err(format!(
                        "unknown view {v:?} (inbox|compose|account|smart|attachment|foldercounts|accounts|invite|pgp|keys|handoff|jmap|safety|vacation|autodiscover|rules|contacts|delivery|trust|scripts|duplicates|threads|listactions|autocrypt|composecrypto|certs|templates|reminders|contacts32|importexport|smart32|diagnostics|smartedit|retention|sourceprint|identities|focus|waiting|attachaudit|forecast)"
                    ))
                    }
                };
            }
            other if other.starts_with("--locale=") => {
                let v = &other["--locale=".len()..];
                a.locale = Some(
                    Locale::try_from_tag(v)
                        .ok_or(format!("unsupported --locale {v:?} (en|es|fr|de)"))?,
                );
            }
            other if other.starts_with("--theme=") => {
                let v = &other["--theme=".len()..];
                a.theme = Some(parse_theme(v).ok_or(format!("unknown theme {v:?}"))?);
            }
            other if other.starts_with("--render=") => {
                a.render = Some(other["--render=".len()..].to_string());
            }
            other if other.starts_with("--view=") => {
                let v = &other["--view=".len()..];
                a.view = match v {
                    "inbox" => ViewChoice::Inbox,
                    "compose" => ViewChoice::Compose,
                    "account" => ViewChoice::Account,
                    "smart" => ViewChoice::Smart,
                    "attachment" => ViewChoice::Attachment,
                    "foldercounts" => ViewChoice::FolderCounts,
                    "accounts" => ViewChoice::Accounts,
                    "invite" => ViewChoice::Invite,
                    "pgp" => ViewChoice::Pgp,
                    "keys" => ViewChoice::Keys,
                    "handoff" => ViewChoice::Handoff,
                    "jmap" => ViewChoice::Jmap,
                    "safety" => ViewChoice::Safety,
                    "vacation" => ViewChoice::Vacation,
                    "autodiscover" => ViewChoice::Autodiscover,
                    "rules" => ViewChoice::Rules,
                    "contacts" => ViewChoice::Contacts,
                    "delivery" => ViewChoice::Delivery,
                    "trust" => ViewChoice::Trust,
                    "scripts" => ViewChoice::Scripts,
                    "duplicates" => ViewChoice::Duplicates,
                    "threads" => ViewChoice::Threads,
                    "listactions" => ViewChoice::ListActions,
                    "autocrypt" => ViewChoice::Autocrypt,
                    "composecrypto" => ViewChoice::ComposeCrypto,
                    "certs" => ViewChoice::Certs,
                    "templates" => ViewChoice::Templates,
                    "reminders" => ViewChoice::Reminders,
                    "contacts32" => ViewChoice::Contacts32,
                    "importexport" => ViewChoice::ImportExport,
                    "smart32" => ViewChoice::Smart32,
                    "diagnostics" => ViewChoice::Diagnostics,
                    "smartedit" => ViewChoice::SmartEdit,
                    "retention" => ViewChoice::Retention,
                    "sourceprint" => ViewChoice::SourcePrint,
                    "identities" => ViewChoice::Identities,
                    "focus" => ViewChoice::Focus,
                    "waiting" => ViewChoice::Waiting,
                    "attachaudit" => ViewChoice::AttachAudit,
                    "forecast" => ViewChoice::Forecast,
                    _ => {
                        return Err(format!(
                        "unknown view {v:?} (inbox|compose|account|smart|attachment|foldercounts|accounts|invite|pgp|keys|handoff|jmap|safety|vacation|autodiscover|rules|contacts|delivery|trust|scripts|duplicates|threads|listactions|autocrypt|composecrypto|certs|templates|reminders|contacts32|importexport|smart32|diagnostics|smartedit|retention|sourceprint|identities|focus|waiting|attachaudit|forecast)"
                    ))
                    }
                };
            }
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Mail - local-first mail on the Crabby UI engine (P1)

Usage: crabby-mail [--theme light|dark|glass] [--locale en|es|fr|de]
                   [--view inbox|compose|account|smart|attachment|foldercounts|accounts|invite|pgp|keys|handoff|jmap|safety|vacation|autodiscover|rules|contacts|delivery|trust|scripts|duplicates|threads|listactions|autocrypt|composecrypto|certs|templates|reminders|contacts32|importexport|smart32|diagnostics|smartedit|retention|sourceprint|identities|focus|waiting|attachaudit|forecast]
                   [--render out.png] [--once] [--version]

  --theme <name>   Start in Light, Dark or Glass (default: light;
                   env CRABBY_MAIL_THEME works too)
  --view <name>    Start on the inbox or with compose open
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_MAIL_RENDER works too)
  --locale <tag>   UI chrome language en|es|fr|de (strict:
                   unsupported tags error; env CRABBY_LOCALE /
                   LC_ALL / LANG stay lenient)
  --once           Print a one-shot mailbox summary and exit
  --pgp-list       List OpenPGP keys in the keyring and exit
  --pgp-generate 'Name' you@example.com
                   Generate an own OpenPGP key (passphrase
                   from CRABBY_PGP_PASSPHRASE, required)
  --pgp-import <file.asc>   Import a public/secret key block
  --pgp-export <fingerprint-or-email>  Print a public key
  --pgp-trust <fingerprint> verified|unverified|revoked
  --pgp-remove <fingerprint>
  --version, -V    Print version and exit
  --help           This text

The mailbox is stored as JSON under the app data dir
(CRABBY_MAIL_DATA_DIR overrides it). Open Account in the window
to configure IMAP/SMTP servers (STARTTLS or implicit TLS only),
a JMAP session (HTTPS only, Bearer token or Basic app
password), or sign in with OAuth. Sync now runs incremental
IMAP sync + SMTP Outbox drain + sent-mail APPEND + draft
upload, or the JMAP Mailbox/Email sync + EmailSubmission
drain for JMAP accounts.
Credentials live in the session vault, CRABBY_MAIL_PASSWORD,
or the OS keychain on opt-in; never in the mailbox file.
Until an account is configured the window shows labeled demo
data, and composed mail is never shown as sent before the
server accepts it. OAuth sign-in (XOAUTH2 IMAP/SMTP) completes
when a client id is configured via
CRABBY_MAIL_OAUTH_CLIENT_ID_<PROVIDER>; Crabby has no embedded
client id yet (docs/CRABBY_MAIL_OAUTH.md). IDLE push resync
runs on a persistent connection.

In the window: click folders and messages, type in Search to
filter, Up/Down to move, Delete moves to Trash, New mail opens
compose (To/Cc/Bcc/Subject/Body plus attach-by-path; Tab moves
between fields). Accounts opens the account switcher (add,
edit, switch; each account keeps its own mail, queue and
credential, and the active account is remembered). Ctrl+K
opens smart folders, snooze, reply templates and local
.eml/mbox import; Ctrl+U toggles read/unread; Ctrl+E exports
the selected message as .eml to ~/Downloads (the reading pane
also exports the folder as mbox). Calendar invites show an
RSVP card (Accept/Tentative/Decline opens a reply draft);
List-Unsubscribe opens a prefilled draft for mailto targets
and shows https links without fetching them. Tab reaches
every control with a visible focus ring; Enter activates.
UI chrome follows --locale, then CRABBY_LOCALE/LC_ALL/LANG
(en/es/fr/de; sync status detail stays English). Sidebar rules toggle on click
and apply to newly imported mail. Queueing holds mail for a
10-second undo-send window. Attachment cards save to
~/Downloads (CRABBY_MAIL_DOWNLOAD_DIR overrides); bodies over
10 MiB stay metadata-only locally and are re-fetched from the
server as a single MIME part (BODY.PEEK) when clicked.
";

// ---------- PNG writer (fixed-Huffman DEFLATE, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32_chunked(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    foundation::checksum::png_chunk(out, kind, data)
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG with
/// per-row filter choice and a small fixed-Huffman DEFLATE
/// compressor, so screenshots stay small with zero dependencies.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    let (w, h) = (width as usize, height as usize);
    let stride = w * 3;
    let mut raw = Vec::with_capacity(h * (1 + stride));
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

fn lit_code(sym: u16) -> (u32, u32) {
    foundation::checksum::lit_code(sym)
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter {
        out: Vec::with_capacity(data.len() / 4 + 16),
        acc: 0,
        nbits: 0,
    };
    bw.bits(1, 1); // BFINAL
    bw.bits(0b01, 2); // BTYPE = fixed Huffman

    const HASH_BITS: u32 = 15;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
    };
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let h = hash(i);
            let mut cand = head[h];
            let mut tries = 0;
            while cand != usize::MAX && i - cand <= 32_768 && tries < 32 {
                let max_len = (data.len() - i).min(258);
                let mut len = 0;
                while len < max_len && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_dist = i - cand;
                    if len >= max_len {
                        break;
                    }
                }
                cand = prev[cand];
                tries += 1;
            }
            prev[i] = head[h];
            head[h] = i;
        }
        if best_len >= 3 {
            let len = best_len as u16;
            let sym = (0..29).rev().find(|&s| LEN_BASE[s] <= len).unwrap_or(0);
            let (code, n) = lit_code(257 + sym as u16);
            bw.code(code, n);
            if LEN_EXTRA[sym] > 0 {
                bw.bits((len - LEN_BASE[sym]) as u32, LEN_EXTRA[sym]);
            }
            let dist = best_dist as u16;
            let dsym = (0..30).rev().find(|&s| DIST_BASE[s] <= dist).unwrap_or(0);
            bw.code(dsym as u32, 5);
            if DIST_EXTRA[dsym] > 0 {
                bw.bits((dist - DIST_BASE[dsym]) as u32, DIST_EXTRA[dsym]);
            }
            // Index the positions we skip over, cheaply.
            let end = (i + best_len).min(data.len());
            let mut j = i + 1;
            while j + 3 <= data.len() && j < end {
                let h = hash(j);
                prev[j] = head[h];
                head[h] = j;
                j += 1;
            }
            i = end;
        } else {
            let (code, n) = lit_code(data[i] as u16);
            bw.code(code, n);
            i += 1;
        }
    }
    let (code, n) = lit_code(256);
    bw.code(code, n);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600; // fixed reference instant

    #[test]
    fn address_parsing_and_validation() {
        let a = Address::parse("Maya Chen <maya@example.com>").unwrap();
        assert_eq!(a.name.as_deref(), Some("Maya Chen"));
        assert_eq!(a.initials(), "MC");
        let b = Address::parse("\"Chen, Maya\" <maya@example.com>").unwrap();
        assert_eq!(b.name.as_deref(), Some("Chen, Maya"));
        let c = Address::parse("sam@example.com").unwrap();
        assert_eq!(c.display(), "sam@example.com");
        assert!(Address::parse("not an address").is_none());
        assert!(Address::parse("missing@dot").is_none());
        assert!(!is_valid_email("two@@example.com"));
        let list = parse_address_list(r#""Chen, \"Maya\"" <maya@example.com>, sam@example.com"#);
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].email, "sam@example.com");
    }

    #[test]
    fn account_gets_system_folders_and_custom_folder_rules() {
        let mut store = MailStore::new();
        let acc = store.add_account("Demo", "demo@crabby.local");
        assert_eq!(store.account_folders(&acc).len(), 7);
        for kind in FolderKind::SYSTEM {
            assert!(store.system_folder(&acc, kind).is_some(), "{kind:?}");
        }
        let projects = store.add_custom_folder(&acc, "Projects", None).unwrap();
        assert!(store.add_custom_folder(&acc, "projects", None).is_err());
        assert!(store.add_custom_folder(&acc, "  ", None).is_err());
        assert!(store.add_custom_folder("nope", "X", None).is_err());
        // Same name under a different parent is fine.
        assert!(store
            .add_custom_folder(&acc, "Projects", Some(&projects))
            .is_ok());
    }

    #[test]
    fn demo_mailbox_shape_and_counts() {
        let store = demo_mailbox(NOW);
        let acc = &store.accounts[0];
        assert_eq!(acc.sync_state, SyncState::DemoLocal);
        let inbox = store.system_folder(&acc.id, FolderKind::Inbox).unwrap();
        // 7 + the calendar invite demo message.
        assert_eq!(store.folder_messages(&inbox.id).len(), 8);
        assert_eq!(store.unread_count(&inbox.id), 4);
        // Newest first.
        let msgs = store.folder_messages(&inbox.id);
        assert!(msgs[0].date_unix >= msgs[1].date_unix);
        assert_eq!(msgs[0].subject, "Re: Crabby suite design review");
        assert!(store
            .folders
            .iter()
            .any(|f| f.kind == FolderKind::Custom && f.name == "Projects"));
        assert_eq!(store.drafts.len(), 1);
        assert_eq!(store.rules.len(), 2);
    }

    #[test]
    fn flags_move_trash_delete() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let id = store.folder_messages(&inbox)[0].id.clone();
        assert!(store.message(&id).unwrap().is_unread());
        assert!(store.mark_read(&id, true));
        assert!(!store.message(&id).unwrap().is_unread());
        let was = store.message(&id).unwrap().flags.flagged;
        assert_eq!(store.toggle_flag(&id), Some(!was));
        assert!(store.trash_message(&id));
        assert_eq!(
            store.message(&id).unwrap().folder_id,
            store.system_folder(&acc, FolderKind::Trash).unwrap().id
        );
        // Trashing again is a no-op, permanent delete works.
        assert!(!store.trash_message(&id));
        assert!(store.delete_permanently(&id));
        assert!(store.message(&id).is_none());
    }

    #[test]
    fn threading_by_references_and_subject_fallback() {
        let store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let threads = store.threads_in_folder(&inbox);
        let review = threads
            .iter()
            .find(|t| t.subject == "Crabby suite design review")
            .expect("review thread");
        assert_eq!(review.count(), 3);
        assert_eq!(review.unread_count, 2);
        assert_eq!(review.participants, vec!["Maya Chen", "Alex Rivera"]);
        // Oldest first inside the thread.
        let dates: Vec<i64> = review
            .message_ids
            .iter()
            .map(|id| store.message(id).unwrap().date_unix)
            .collect();
        assert!(dates[0] < dates[1] && dates[1] < dates[2]);

        // Same subject without Re: and without headers stays apart.
        let mut s2 = MailStore::new();
        let a2 = s2.add_account("D", "d@example.com");
        let ib = s2.system_folder(&a2, FolderKind::Inbox).unwrap().id.clone();
        for (from, subj) in [("A", "Hello"), ("B", "Hello"), ("C", "Re: Hello")] {
            s2.add_message(demo_msg(
                &a2,
                &ib,
                (from, "x@example.com"),
                &[],
                subj,
                NOW,
                "body",
                Flags::default(),
            ));
        }
        let t2 = s2.threads_in_folder(&ib);
        assert_eq!(t2.len(), 1, "reply joins the subject group");
        assert_eq!(t2[0].count(), 3);
        assert_eq!(
            normalize_subject("Re: Fwd: [list]  Hello   world"),
            "Hello world"
        );
    }

    #[test]
    fn thread_participants_dedup_first_appearance_order() {
        let mut store = MailStore::new();
        let acc = store.add_account("D", "d@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        for (from, at) in [
            ("Maya", NOW),
            ("Alex", NOW + 1),
            ("Maya", NOW + 2),
            ("Alex", NOW + 3),
        ] {
            store.add_message(demo_msg(
                &acc,
                &inbox,
                (from, "x@example.com"),
                &[],
                "Re: Hello",
                at,
                "body",
                Flags::default(),
            ));
        }
        let threads = store.threads_in_folder(&inbox);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads[0].participants, vec!["Maya", "Alex"]);
    }

    #[test]
    fn search_filters() {
        let store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let q = SearchQuery {
            text: "maya revised".into(),
            folder_id: Some(inbox.clone()),
            ..SearchQuery::default()
        };
        let hits = store.search(&q);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].subject.contains("design review"));

        let unread = store.search(&SearchQuery {
            folder_id: Some(inbox.clone()),
            unread_only: true,
            ..SearchQuery::default()
        });
        assert_eq!(unread.len(), 4); // incl. the demo invite
        let flagged = store.search(&SearchQuery {
            flagged_only: true,
            ..SearchQuery::default()
        });
        assert_eq!(flagged.len(), 2); // inbox latest + Projects checklist
        let attach = store.search(&SearchQuery {
            folder_id: Some(inbox),
            has_attachment: true,
            ..SearchQuery::default()
        });
        assert_eq!(attach.len(), 4); // incl. invite.ics
        let from = store.search(&SearchQuery {
            from_contains: Some("priya".into()),
            ..SearchQuery::default()
        });
        assert_eq!(from.len(), 1);
        let none = store.search(&SearchQuery {
            text: "zzz-no-match".into(),
            ..SearchQuery::default()
        });
        assert!(none.is_empty());
    }

    #[test]
    fn mime_headers_unfold_and_encoded_words() {
        let raw = "From: =?UTF-8?Q?Maya_Chen?= <maya@example.com>\r\n\
                   Subject: =?UTF-8?B?Q3JhYmJ5IE1haWw=?= =?UTF-8?Q?_P1?=\r\n\
                   X-Long: first part\r\n\tsecond part\r\n\
                   Date: Tue, 15 Dec 2026 16:33:57 -0500\r\n\
                   Message-ID: <abc@example.com>\r\n\
                   References: <one@example.com> <two@example.com>\r\n\
                   \r\n\
                   Hello body.\r\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.from.unwrap().name.as_deref(), Some("Maya Chen"));
        assert_eq!(parsed.subject, "Crabby Mail P1");
        assert_eq!(
            get_header(&parsed.headers, "x-long"),
            Some("first part second part")
        );
        assert_eq!(parsed.message_id.as_deref(), Some("abc@example.com"));
        assert_eq!(parsed.references.len(), 2);
        assert_eq!(parsed.body_text, "Hello body.");
        // 16:33:57 at -0500 == 21:33:57 UTC.
        assert_eq!(
            parsed.date_unix,
            Some(days_from_civil(2026, 12, 15) * 86_400 + 21 * 3600 + 33 * 60 + 57)
        );
    }

    #[test]
    fn html_bare_ampersands_and_multipart_bare_newlines_bounded() {
        // Entity scan: '&' with no ';' anywhere used to
        // rescan the whole remaining body per ampersand.
        let html = "&".repeat(200_000);
        assert_eq!(html_to_safe_text(&html).len(), 200_000);
        assert_eq!(
            html_to_safe_text("a &amp; b &unknown; c"),
            "a & b &unknown; c"
        );
        // Multipart split streams lines: a body of bare
        // newlines yields no parts and no line vector.
        let body = "\n".repeat(1_000_000);
        assert!(split_multipart(&body, "x").is_empty());
        let body = "--x\r\nhello\r\n--x--\r\n";
        assert_eq!(split_multipart(body, "x"), vec!["hello"]);
    }

    #[test]
    fn remy_2543_html_entity_multibyte_crossing_bare_flood_and_benign() {
        // The entity window is 13 bytes; `&a` + six `é`
        // (2 bytes each) + `;` puts byte 13 inside an `é`.
        // Slicing the &str there panicked; the unknown
        // entity must simply stand as written.
        let crossing = format!("&a{};", "é".repeat(6));
        assert_eq!(html_to_safe_text(&crossing), crossing);
        // Every multibyte width crossing the window edge,
        // at every repeat count, with a benign entity after.
        for ch in ['é', '€', '😀'] {
            for n in 1..=8usize {
                let input = format!("&x{}; tail &amp; ok", ch.to_string().repeat(n));
                assert_eq!(
                    html_to_safe_text(&input),
                    format!("&x{}; tail & ok", ch.to_string().repeat(n)),
                    "crossing {ch:?} x{n}"
                );
            }
        }
        // Bare-ampersand floods stay linear and intact,
        // including multibyte neighbours.
        let flood = "&".repeat(100_000);
        assert_eq!(html_to_safe_text(&flood).len(), 100_000);
        let flood = "&é".repeat(20_000);
        assert_eq!(html_to_safe_text(&flood), flood);
        let flood = "&aé;".repeat(20_000);
        assert_eq!(html_to_safe_text(&flood), flood);
        // Benign entities still decode; unknown/bare forms
        // stand.
        assert_eq!(
            html_to_safe_text("&amp; &lt; &gt; &quot; &apos; &hellip; &#65; &#x42;"),
            "& < > \" ' ... A B"
        );
        assert_eq!(
            html_to_safe_text("a &unknown; b &amp c &; d"),
            "a &unknown; b &amp c &; d"
        );
    }

    #[test]
    fn mime_multipart_text_and_attachment() {
        let pdf_b64 = base64_encode(b"%PDF-fake-content");
        let raw = format!(
            "From: Priya <priya@example.com>\n\
             To: demo@crabby.local\n\
             Subject: Invoice\n\
             Content-Type: multipart/mixed; boundary=\"BOUND\"\n\
             \n\
             --BOUND\n\
             Content-Type: text/plain; charset=utf-8\n\
             Content-Transfer-Encoding: quoted-printable\n\
             \n\
             Hello=2C attached is the invoice=\n\
             for December.\n\
             --BOUND\n\
             Content-Type: application/pdf; name=\"invoice.pdf\"\n\
             Content-Disposition: attachment; filename=\"invoice.pdf\"\n\
             Content-Transfer-Encoding: base64\n\
             \n\
             {pdf_b64}\n\
             --BOUND--\n"
        );
        let parsed = parse_mime_message(&raw);
        assert!(parsed
            .body_text
            .contains("Hello, attached is the invoicefor December."));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "invoice.pdf");
        assert_eq!(parsed.attachments[0].size_bytes, 17);
        assert_eq!(parsed.to.len(), 1);
    }

    #[test]
    fn date_parsing_and_labels() {
        // 1970-01-01 00:00:00 UTC == 0.
        assert_eq!(
            parse_rfc2822_date("Thu, 1 Jan 1970 00:00:00 +0000"),
            Some(0)
        );
        assert_eq!(parse_rfc2822_date("1 Jan 1970 01:00:00 GMT"), Some(3600));
        assert_eq!(
            parse_rfc2822_date("Thu, 1 Jan 70 00:00 EST"),
            Some(5 * 3600)
        );
        assert!(parse_rfc2822_date("not a date").is_none());
        // Round-trip civil conversions across a wide range.
        for day in [-10_000, -1, 0, 1, 20_000, 50_000] {
            let (y, m, d) = civil_from_days(day);
            assert_eq!(days_from_civil(y, m, d), day);
        }
        let noon = days_from_civil(2026, 12, 15) * 86_400 + 12 * 3600;
        assert_eq!(format_date_label(noon, noon + 3600), "12:00");
        assert_eq!(format_date_label(noon - 86_400, noon), "Yesterday");
        assert_eq!(format_date_label(noon - 3 * 86_400, noon), "Sat");
        assert_eq!(
            format_date_label(days_from_civil(2026, 1, 5) * 86_400, noon),
            "5 Jan"
        );
        assert!(format_date_full(noon).starts_with("Tue 15 Dec 2026"));
    }

    #[test]
    fn compose_autosave_validate_queue() {
        let mut draft = ComposeDraft::new("d1", "account-1", NOW);
        assert!(!draft.should_autosave(NOW + 60, 5));
        draft.edit_subject("Hello".into(), NOW + 10);
        draft.edit_body("Body text".into(), NOW + 12);
        assert_eq!(draft.revision, 2);
        assert!(draft.dirty);
        assert!(!draft.should_autosave(NOW + 14, 5), "still typing");
        assert!(draft.should_autosave(NOW + 20, 5));
        draft.mark_saved(NOW + 20);
        assert!(!draft.dirty);
        assert!(draft.autosave_label().contains("Autosaved locally"));

        // No recipient yet: validation blocks queueing.
        assert!(!draft.validate().is_empty());
        assert!(draft.queue_outbox(NOW).is_err());
        draft.edit_recipients(vec!["not-an-address".into()], NOW);
        assert!(draft
            .validate()
            .iter()
            .any(|e| e.contains("invalid address")));
        draft.edit_recipients(vec!["maya@example.com".into()], NOW);
        assert!(draft.validate().is_empty());
        let entry = draft.queue_outbox(NOW).unwrap();
        assert_eq!(entry.state, OutboxState::QueuedOffline);
        assert!(entry.state.label().contains("will send when connected"));

        let msg = draft.to_message(
            "folder-drafts",
            Address::new(Some("Demo"), "demo@crabby.local"),
            NOW,
        );
        assert!(msg.flags.draft && msg.flags.read);
        assert_eq!(msg.to[0].email, "maya@example.com");
    }

    #[test]
    fn rules_apply_and_stop() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let invoice_id = store
            .folder_messages(&inbox)
            .iter()
            .find(|m| m.subject.contains("Invoice"))
            .unwrap()
            .id
            .clone();
        let log = apply_rules(&mut store, &invoice_id);
        assert_eq!(log, vec!["Label invoices: add label \"Finance\""]);
        assert!(store
            .message(&invoice_id)
            .unwrap()
            .labels
            .contains(&"Finance".to_string()));
        // Idempotent label, no duplicate.
        apply_rules(&mut store, &invoice_id);
        assert_eq!(store.message(&invoice_id).unwrap().labels.len(), 1);

        // Disabled rule never fires; stop_processing halts the chain.
        let mut s2 = MailStore::new();
        let a2 = s2.add_account("D", "d@example.com");
        let ib = s2.system_folder(&a2, FolderKind::Inbox).unwrap().id.clone();
        let mid = s2.add_message(demo_msg(
            &a2,
            &ib,
            ("CI", "ci@example.com"),
            &[],
            "build",
            NOW,
            "ok",
            Flags::default(),
        ));
        s2.rules = vec![
            Rule {
                id: "r1".into(),
                name: "off".into(),
                enabled: false,
                mode: MatchMode::All,
                conditions: vec![Condition::FromContains("ci@".into())],
                actions: vec![RuleAction::MarkRead],
                stop_processing: false,
            },
            Rule {
                id: "r2".into(),
                name: "flag-stop".into(),
                enabled: true,
                mode: MatchMode::Any,
                conditions: vec![
                    Condition::SubjectContains("nope".into()),
                    Condition::FromContains("ci@".into()),
                ],
                actions: vec![RuleAction::Flag],
                stop_processing: true,
            },
            Rule {
                id: "r3".into(),
                name: "never".into(),
                enabled: true,
                mode: MatchMode::All,
                conditions: vec![Condition::IsUnread],
                actions: vec![RuleAction::MarkRead],
                stop_processing: false,
            },
        ];
        let log = apply_rules(&mut s2, &mid);
        assert_eq!(log, vec!["flag-stop: flag"]);
        assert!(s2.message(&mid).unwrap().flags.flagged);
        assert!(s2.message(&mid).unwrap().is_unread(), "r3 was stopped");
    }

    #[test]
    fn protocols_implemented_and_unconfigured_account_is_honest() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        assert!(IMAP_IMPLEMENTED && SMTP_IMPLEMENTED);
        // Demo account has no server config: sync/send must say so,
        // never fake a connection. (Mock-server protocol tests live
        // in protocol::tests; no real account is contacted here.)
        let secret = Secret::new("not-a-real-password");
        assert!(matches!(
            sync_account(&mut store, &acc, &secret, NOW),
            Err(MailError::NotConfigured(_))
        ));
        assert!(matches!(
            sync_account(&mut store, "ghost", &secret, NOW),
            Err(MailError::UnknownAccount(_))
        ));
        assert!(matches!(
            send_queued(&mut store, &acc, &secret, NOW),
            Err(MailError::NotConfigured(_))
        ));
        assert!(SyncState::DemoLocal.label().contains("Demo"));
        assert_eq!(
            SyncState::from_str("offline-stub"),
            Some(SyncState::Offline)
        );
    }

    #[test]
    fn send_options_survive_draft_and_queue_store_round_trip() {
        let mut store = demo_mailbox(NOW);
        let account = store.accounts[0].id.clone();
        let options = SmtpSendOptions {
            dsn_notify: Some(DsnNotify::success_and_failure()),
            dsn_ret: Some(DsnRet::Headers),
            dsn_orcpt: true,
            require_tls: true,
            mt_priority: Some(5),
            ..Default::default()
        };
        let mut draft = ComposeDraft::new("draft-opts", &account, NOW);
        draft.to = vec!["alice@example.com".into()];
        draft.subject = "Options".into();
        draft.body = "body".into();
        draft.set_send_options(&options, NOW);
        assert!(draft.validate().is_empty(), "{:?}", draft.validate());
        store.drafts.push(draft.clone());
        let from = Address::new(Some("Demo"), &store.accounts[0].email.clone());
        let outgoing = OutgoingMessage::from_draft(&draft, from, NOW);
        store.outbox_queue.push(
            QueuedMessage::new_with_options(
                "queue-draft-opts",
                &account,
                &draft.id,
                &outgoing,
                NOW,
                options.clone(),
            )
            .unwrap(),
        );
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.drafts, store.drafts);
        assert_eq!(back.outbox_queue, store.outbox_queue);
        assert_eq!(back.outbox_queue[0].send_options, options);
        // Corrupt stored options park the entry as Failed
        // with the reason named; the mail is kept, not sent
        // plain and not dropped.
        let corrupt = store
            .serialize()
            .replace(&options.serialize(), "v1;priority=99");
        let back = MailStore::deserialize(&corrupt).unwrap();
        assert_eq!(back.outbox_queue[0].state, QueueState::Failed);
        assert!(
            back.outbox_queue[0]
                .last_error
                .as_deref()
                .unwrap_or_default()
                .contains("delivery options"),
            "{:?}",
            back.outbox_queue[0].last_error
        );
        // A draft with corrupt options cannot queue.
        let mut bad = draft.clone();
        bad.send_options = Some("v1;bogus=1".into());
        assert!(bad
            .validate()
            .iter()
            .any(|e| e.contains("delivery options")));
        assert!(bad.queue_outbox(NOW).is_err());
    }

    #[test]
    fn json_round_trip_store() {
        let mut store = demo_mailbox(NOW);
        // Exercise escaping: quotes, newline, unicode, control char.
        store.messages[0].subject = "Quote \" and \\ and \u{1} crab".into();
        store.messages[0].body_text = "line one\nline two\t- done".into();
        let text = store.serialize();
        let back = MailStore::deserialize(&text).unwrap();
        assert_eq!(back.accounts, store.accounts);
        assert_eq!(back.active_account_id, store.active_account_id);
        assert!(back.active_account_id.is_some());
        assert_eq!(back.folders, store.folders);
        assert_eq!(back.messages, store.messages);
        assert_eq!(back.drafts, store.drafts);
        assert_eq!(back.rules, store.rules);
        assert!(MailStore::deserialize("{}").is_err());
        assert!(MailStore::deserialize("not json").is_err());
        // JSON primitives.
        let v = parse_json(r#"{"a":[1,-2.5,true,null,"xé😀"]}"#).unwrap();
        assert_eq!(v.get("a").unwrap().as_arr().unwrap().len(), 5);
        assert!(parse_json("[1,]").is_err());
    }

    #[test]
    fn store_save_load_on_disk() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("crabby-mail-test-{}-{unique}", std::process::id()));
        let path = store_path_in(&dir);
        let store = demo_mailbox(NOW);
        store.save_to_path(&path).unwrap();
        let back = MailStore::load_from_path(&path).unwrap();
        assert_eq!(back.messages.len(), store.messages.len());
        assert!(
            !path
                .with_extension(format!("json.tmp-{}", std::process::id()))
                .exists(),
            "tmp renamed away"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mailbox is owner-only");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mailbox_read_is_capped_during_read() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("crabby-mail-cap-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mailbox.json");
        std::fs::write(&path, b"123456789").unwrap();
        assert_eq!(read_mailbox_text_capped(&path, 9).unwrap(), "123456789");
        let err = read_mailbox_text_capped(&path, 8).unwrap_err();
        assert!(err.contains("over the 512 MiB load cap"), "{err}");
        // Non-UTF-8 is a named error, never a lossy decode.
        std::fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(read_mailbox_text_capped(&path, 16)
            .unwrap_err()
            .contains("not UTF-8"));
        // A directory at the mailbox path is refused, not read.
        assert!(read_mailbox_text_capped(&dir, 16)
            .unwrap_err()
            .contains("not a regular file"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_or_seed_never_clobbers_existing_mailbox() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("crabby-mail-seed-{}-{unique}", std::process::id()));
        let path = store_path_in(&dir);
        // Missing: seeds and saves, no note.
        let (store, note) = load_or_seed(&path, || demo_mailbox(NOW));
        assert!(note.is_none() && !store.accounts.is_empty() && path.exists());
        // Corrupt: byte-identical backup, fresh seed saved, note.
        std::fs::write(&path, b"{corrupt").unwrap();
        let (store, note) = load_or_seed(&path, || demo_mailbox(NOW));
        assert!(!store.accounts.is_empty());
        assert!(note.unwrap().contains("preserved as"));
        assert_eq!(
            std::fs::read(path.with_extension("json.corrupt")).unwrap(),
            b"{corrupt"
        );
        assert!(MailStore::load_from_path(&path).is_ok());
        // Second corruption does not overwrite the first backup.
        std::fs::write(&path, b"{corrupt2").unwrap();
        let _ = load_or_seed(&path, || demo_mailbox(NOW));
        assert_eq!(
            std::fs::read(path.with_extension("json.corrupt")).unwrap(),
            b"{corrupt"
        );
        assert_eq!(
            std::fs::read(path.with_extension("json.corrupt-2")).unwrap(),
            b"{corrupt2"
        );
        // Account-less parsed store: file untouched.
        MailStore::new().save_to_path(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let (store, note) = load_or_seed(&path, || demo_mailbox(NOW));
        assert!(!store.accounts.is_empty() && note.is_some());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_data_dir_resolution() {
        assert_eq!(
            resolve_app_data_dir(Some("/tmp/x"), None, None, None, "linux"),
            PathBuf::from("/tmp/x")
        );
        assert_eq!(
            resolve_app_data_dir(
                None,
                Some("C:\\Users\\r\\AppData\\Roaming"),
                None,
                None,
                "windows"
            ),
            PathBuf::from("C:\\Users\\r\\AppData\\Roaming").join("CrabbyMail")
        );
        assert_eq!(
            resolve_app_data_dir(None, None, Some("/home/r"), None, "macos"),
            PathBuf::from("/home/r/Library/Application Support/CrabbyMail")
        );
        assert_eq!(
            resolve_app_data_dir(None, None, Some("/home/r"), Some("/data"), "linux"),
            PathBuf::from("/data/crabby-mail")
        );
        assert_eq!(
            resolve_app_data_dir(None, None, Some("/home/r"), None, "linux"),
            PathBuf::from("/home/r/.local/share/crabby-mail")
        );
    }

    #[test]
    fn cli_args() {
        let a = parse_args(
            ["--theme", "dark", "--view=compose", "--render=/tmp/x.png"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert_eq!(a.view, ViewChoice::Compose);
        assert_eq!(a.render.as_deref(), Some("/tmp/x.png"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
        let a = parse_args(["--locale=fr-FR", "-V"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.locale, Some(Locale::Fr));
        assert!(a.version);
        assert!(parse_args(["--locale", "ja"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--locale"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn png_encoder_signature_and_size() {
        let px = vec![0xff12_3456u32; 64 * 48];
        let png = encode_png_argb(&px, 64, 48);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        // Solid color compresses far below the raw size.
        assert!(png.len() < 64 * 48);
        let noise: Vec<u32> = (0..128 * 96)
            .map(|i| 0xff00_0000 | (((i as u32).wrapping_mul(2654435761u32)) >> 8) & 0xff_ffff)
            .collect();
        let png2 = encode_png_argb(&noise, 128, 96);
        assert_eq!(&png2[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
    }

    #[test]
    fn snippet_and_human_bytes() {
        let store = demo_mailbox(NOW);
        let m = &store.messages[0];
        let s = m.snippet(40);
        assert!(s.chars().count() <= 40);
        assert!(!s.contains('\n'));
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(96_400), "94.1 KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MB");
    }
    #[test]
    fn store_round_trips_auth_sync_state_and_pending_appends() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        store.accounts[0].auth_method = AuthMethod::OAuth("google".into());
        store.folder_sync.push(FolderSyncState {
            account_id: acc.clone(),
            remote_folder: "INBOX".into(),
            uid_validity: Some(777),
            highest_modseq: Some(42),
            last_uid: 99,
        });
        store.pending_appends.push(PendingAppend {
            id: "append-1".into(),
            account_id: acc.clone(),
            folder_kind: FolderKind::Sent,
            raw_message: "Message-ID: <x@example.com>\r\n\r\nbody\r\n".into(),
            message_id: Some("x@example.com".into()),
            queued_unix: NOW,
            attempts: 2,
            next_attempt_unix: NOW + 120,
            last_error: Some("trycreate".into()),
        });
        let mut draft = ComposeDraft::new("d-remote", &acc, NOW);
        draft.remote_uid = Some(41);
        draft.remote_uid_validity = Some(55);
        draft.uploaded_revision = Some(3);
        store.drafts.push(draft);
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(
            back.accounts[0].auth_method,
            AuthMethod::OAuth("google".into())
        );
        assert_eq!(back.folder_sync, store.folder_sync);
        assert_eq!(back.pending_appends, store.pending_appends);
        let draft = back.drafts.iter().find(|d| d.id == "d-remote").unwrap();
        assert_eq!(draft.remote_uid, Some(41));
        assert_eq!(draft.uploaded_revision, Some(3));
        assert_eq!(PendingAppend::backoff_secs(1), 60);
        assert_eq!(PendingAppend::backoff_secs(99), 3600);

        // A store written before these fields existed still
        // loads, defaulting to password auth and empty state.
        let legacy = r#"{"format":"crabby-mail-store","version":1,"next_id":1,
            "accounts":[{"id":"a1","display_name":"Demo","email":"demo@example.com",
            "imap":null,"smtp":null,"sync_state":"offline"}],
            "folders":[],"messages":[],"drafts":[],"rules":[],"outbox_queue":[]}"#;
        let back = MailStore::deserialize(legacy).unwrap();
        assert_eq!(back.accounts[0].auth_method, AuthMethod::Password);
        assert!(back.folder_sync.is_empty());
        assert!(back.pending_appends.is_empty());
    }

    #[test]
    fn vacation_summary_multibyte_dates_never_panic() {
        let vacation = JmapVacation {
            enabled: true,
            // 9 ASCII bytes + a 2-byte char straddling byte 10.
            from_date: Some("2026-12-2éT00:00:00Z".into()),
            to_date: Some("2027-01-05T00:00:00Z".into()),
            ..Default::default()
        };
        let summary = vacation.summary();
        assert!(summary.contains("from 2026-12-2"), "{summary}");
        assert!(summary.contains("until 2027-01-05"), "{summary}");
    }

    #[test]
    fn pending_jmap_edits_and_vacation_round_trip() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let mut config = JmapAccountConfig::new(
            "https://example.com/.well-known/jmap",
            "demo@example.com",
            JmapAuthMode::Bearer,
        );
        config.vacation = Some(JmapVacation {
            enabled: true,
            text_body: Some("Away.".into()),
            ..Default::default()
        });
        config.vacation_fetched_unix = Some(NOW);
        store.accounts[0].jmap = Some(config);
        // Queue a flag edit + vacation update + destroy.
        let id = store.messages[0].id.clone();
        store.messages[0].labels.push("jmap:e1".into());
        let was_read = store.message(&id).unwrap().flags.read;
        assert!(store.mark_read(&id, !was_read));
        store.queue_vacation_response(
            &acc,
            JmapVacation {
                enabled: false,
                ..Default::default()
            },
            NOW,
        );
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.pending_jmap_edits, store.pending_jmap_edits);
        assert_eq!(back.pending_vacation, store.pending_vacation);
        assert_eq!(
            back.accounts[0].jmap.as_ref().unwrap().vacation,
            store.accounts[0].jmap.as_ref().unwrap().vacation
        );
        // Permanent delete supersedes the flag edit with a
        // destroy, and that survives serialization too.
        assert!(store.delete_permanently(&id));
        assert_eq!(store.pending_jmap_edits.len(), 1);
        assert!(store.pending_jmap_edits[0].destroy);
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.pending_jmap_edits, store.pending_jmap_edits);
    }

    #[test]
    fn reapply_pending_jmap_edits_first_duplicate_identity_wins() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        // Two local copies share one (account, jmap id)
        // identity; the edit must land on the first only, as
        // the old linear find did. A destroy edit for the
        // same identity is skipped, and a later edit in
        // queue order still applies on top.
        for msg in store.messages.iter_mut().take(2) {
            msg.labels.push("jmap:dup-1".into());
            msg.flags = Flags::default();
        }
        let mut destroy = PendingJmapEdit::new(&acc, "dup-1", None, NOW);
        destroy.destroy = true;
        destroy.add_keywords = vec!["$answered".into()];
        let mut flag = PendingJmapEdit::new(&acc, "dup-1", None, NOW);
        flag.add_keywords = vec!["$seen".into(), "$flagged".into()];
        flag.move_to_folder_id = Some("folder-x".into());
        let mut unflag = PendingJmapEdit::new(&acc, "dup-1", None, NOW);
        unflag.remove_keywords = vec!["$flagged".into()];
        store.pending_jmap_edits = vec![destroy, flag, unflag];
        store.reapply_pending_jmap_edits();
        assert!(store.messages[0].flags.read);
        assert!(!store.messages[0].flags.flagged);
        assert!(!store.messages[0].flags.answered);
        assert_eq!(store.messages[0].folder_id, "folder-x");
        assert_eq!(store.messages[1].flags, Flags::default());
        assert_ne!(store.messages[1].folder_id, "folder-x");
    }

    #[test]
    fn pending_flag_changes_coalesce_persist_and_expunge_captures_identity() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let id = store.messages[0].id.clone();
        // Local/demo mail (no imap: label) never queues.
        let was_read = store.message(&id).unwrap().flags.read;
        assert!(store.mark_read(&id, !was_read));
        assert!(store.pending_flag_changes.is_empty());
        assert!(store.mark_read(&id, was_read));

        // Server mail queues coalesced deltas; toggling back
        // before sync cancels instead of queueing both ways.
        store
            .message_mut(&id)
            .unwrap()
            .labels
            .push("imap:777:41".into());
        assert!(store.mark_read(&id, !was_read));
        assert_eq!(store.toggle_flag(&id), Some(true));
        assert_eq!(store.pending_flag_changes.len(), 1);
        let change = &store.pending_flag_changes[0];
        assert_eq!(change.account_id, acc);
        assert_eq!(change.message_id, id);
        assert_eq!(change.add.read, !was_read);
        assert_eq!(change.remove.read, was_read);
        assert!(change.add.flagged);
        assert_eq!(store.toggle_flag(&id), Some(false));
        assert_eq!(store.pending_flag_changes.len(), 1);
        assert!(!store.pending_flag_changes[0].add.flagged);
        assert!(store.mark_read(&id, was_read));
        assert!(store.pending_flag_changes.is_empty());

        // Persistence round-trips both queues; a hand-edited
        // store cannot smuggle \Deleted, UID 0, or controls.
        assert!(store.mark_read(&id, !was_read));
        let other = store.messages[1].id.clone();
        store
            .message_mut(&other)
            .unwrap()
            .labels
            .push("imap:projects:888:9".into());
        assert!(store.delete_permanently(&other));
        assert_eq!(store.pending_expunges.len(), 1);
        assert_eq!(store.pending_expunges[0].remote_folder, "projects");
        assert_eq!(store.pending_expunges[0].uid_validity, Some(888));
        assert_eq!(store.pending_expunges[0].uid, 9);
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.pending_flag_changes, store.pending_flag_changes);
        assert_eq!(back.pending_expunges, store.pending_expunges);

        let hostile = r#"{"format":"crabby-mail-store","version":1,"next_id":1,
            "accounts":[],"folders":[],"messages":[],"drafts":[],"rules":[],
            "outbox_queue":[],
            "pending_flag_changes":[
              {"account_id":"a","message_id":"m",
               "add":{"read":true,"deleted":true},"remove":{"read":true}},
              {"account_id":"","message_id":"m","add":{"read":true},"remove":{}}],
            "pending_expunges":[
              {"account_id":"a","remote_folder":"INBOX","uid_validity":7,"uid":0},
              {"account_id":"a","remote_folder":"IN\r\nBOX","uid":3},
              {"account_id":"a","remote_folder":"INBOX","uid_validity":7,"uid":3},
              {"account_id":"a","remote_folder":"INBOX","uid_validity":7,"uid":3}]}"#;
        let back = MailStore::deserialize(hostile).unwrap();
        // Overlapping add/remove cancels; \Deleted is stripped.
        assert!(back.pending_flag_changes.is_empty());
        assert_eq!(back.pending_expunges.len(), 1);
        assert_eq!(back.pending_expunges[0].uid, 3);

        // Label identity parsing shapes.
        assert_eq!(
            parse_imap_label_identity("imap:777:41"),
            Some(("INBOX".to_string(), Some(777), 41))
        );
        assert_eq!(
            parse_imap_label_identity("imap::41"),
            Some(("INBOX".to_string(), None, 41))
        );
        assert_eq!(parse_imap_label_identity("imap:777:0"), None);
        assert_eq!(parse_imap_label_identity("work"), None);
        assert_eq!(parse_imap_label_identity("imap:bad\r\nfolder:7:3"), None);
    }

    #[test]
    fn charset_decoding_covers_legacy_mail() {
        // Windows-1252 smart quotes / euro, ISO-8859-15 euro,
        // UTF-16LE with BOM, unknown falls back lossy.
        assert_eq!(
            decode_charset(&[0x93, b'h', b'i', 0x94, 0x80], "windows-1252"),
            "\u{201c}hi\u{201d}\u{20ac}"
        );
        assert_eq!(decode_charset(&[0xA4], "iso-8859-15"), "\u{20ac}");
        assert_eq!(decode_charset(&[0xE9], "iso-8859-1"), "é");
        // Leap-5 single-byte charsets, exact words per charset.
        assert_eq!(
            decode_charset(&[80, 248, 237, 108, 105, 185], "iso-8859-2"),
            "Příliš"
        );
        assert_eq!(
            decode_charset(&[191, 224, 216, 210, 213, 226], "iso-8859-5"),
            "Привет"
        );
        assert_eq!(
            decode_charset(&[193, 232, 222, 237, 225], "iso-8859-7"),
            "Αθήνα"
        );
        assert_eq!(
            decode_charset(&[221, 115, 116, 97, 110, 98, 117, 108], "iso-8859-9"),
            "İstanbul"
        );
        assert_eq!(
            decode_charset(&[90, 97, 191, 243, 179, 230], "windows-1250"),
            "Zażółć"
        );
        assert_eq!(
            decode_charset(&[207, 240, 232, 226, 229, 242], "windows-1251"),
            "Привет"
        );
        assert_eq!(
            decode_charset(&[240, 210, 201, 215, 197, 212], "koi8-r"),
            "Привет"
        );
        assert_eq!(
            decode_charset(&[240, 210, 201, 215, 166, 212], "koi8-u"),
            "Привіт"
        );
        // Aliases + C1 controls never reach the reading pane.
        assert_eq!(decode_charset(&[0xB9], "latin2"), "š");
        assert_eq!(decode_charset(&[0x81], "iso-8859-2"), "\u{fffd}");
        assert_eq!(decode_charset(&[0x81], "windows-1250"), "\u{fffd}");
        // Encoded-word subject in a Leap-5 charset.
        let raw = "From: a@example.com\r\nSubject: =?KOI8-R?B?8NLJ18XU?=\r\n\r\nbody\r\n";
        assert_eq!(parse_mime_message(raw).subject, "Привет");
        let utf16: Vec<u8> = [0xFF, 0xFE, b'H', 0, b'i', 0].to_vec();
        assert_eq!(decode_charset(&utf16, "utf-16"), "Hi");
        assert_eq!(decode_charset(b"plain", "x-unknown-charset"), "plain");
        // Encoded-word + body charset flow through MIME parsing.
        let raw = "From: a@example.com\r\nSubject: =?WINDOWS-1252?Q?=93Hi=94?=\r\nContent-Type: text/plain; charset=windows-1252\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=E9 =80\r\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.subject, "\u{201c}Hi\u{201d}");
        assert!(
            parsed.body_text.contains("café \u{20ac}"),
            "{}",
            parsed.body_text
        );
    }

    #[test]
    fn charset_decoding_covers_remaining_single_byte_family() {
        // Whole-table pins: decoding all 256 bytes in each
        // charset added 2026-12-22 must keep the exact
        // codepoint sum and U+FFFD count enumerated against
        // a reference codec (undefined slots + ISO C1 range
        // are U+FFFD, never raw controls or lossy-UTF-8
        // collapse of neighbouring bytes).
        let all: Vec<u8> = (0u16..=255).map(|b| b as u8).collect();
        for (name, sum, replacements) in [
            ("iso-8859-3", 2586337u32, 39usize),
            ("iso-8859-4", 2131888, 32),
            ("iso-8859-6", 5131034, 77),
            ("iso-8859-8", 4534897, 68),
            ("iso-8859-10", 2138393, 32),
            ("iso-8859-11", 2945360, 40),
            ("iso-8859-13", 2162035, 32),
            ("iso-8859-14", 2293293, 32),
            ("iso-8859-16", 2154744, 32),
            ("windows-874", 2429680, 31),
            ("windows-1253", 1341301, 17),
            ("windows-1254", 631093, 7),
            ("windows-1255", 1763772, 23),
            ("windows-1256", 288161, 0),
            ("windows-1257", 961600, 12),
            ("windows-1258", 772808, 9),
            ("ibm866", 580306, 0),
            ("macintosh", 480955, 0),
            ("tis-620", 3010733, 41),
        ] {
            let text = decode_charset(&all, name);
            assert_eq!(text.chars().count(), 256, "{name}");
            assert_eq!(text.chars().map(u32::from).sum::<u32>(), sum, "{name}");
            assert_eq!(
                text.chars().filter(|&c| c == '\u{fffd}').count(),
                replacements,
                "{name}"
            );
            assert!(
                !text.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c)),
                "{name} leaked a C1 control"
            );
        }
        // Spot checks, one signature character per charset.
        for (byte, name, want) in [
            (0xAB, "iso-8859-3", '\u{11e}'),
            (0xA2, "iso-8859-4", '\u{138}'),
            (0xAC, "iso-8859-6", '\u{60c}'),
            (0xE0, "iso-8859-8", '\u{5d0}'),
            (0xD0, "iso-8859-10", '\u{d0}'),
            (0xA1, "iso-8859-11", '\u{e01}'),
            (0xA5, "iso-8859-13", '\u{201e}'),
            (0xD0, "iso-8859-14", '\u{174}'),
            (0xAA, "iso-8859-16", '\u{218}'),
            (0x80, "windows-874", '\u{20ac}'),
            (0x80, "windows-1253", '\u{20ac}'),
            (0xD0, "windows-1254", '\u{11e}'),
            (0xE0, "windows-1255", '\u{5d0}'),
            (0xA1, "windows-1256", '\u{60c}'),
            (0x84, "windows-1257", '\u{201e}'),
            (0xD5, "windows-1258", '\u{1a0}'),
            (0x80, "ibm866", '\u{410}'),
            (0x8E, "macintosh", '\u{e9}'),
            (0xA1, "tis-620", '\u{e01}'),
        ] {
            assert_eq!(decode_charset(&[byte], name), want.to_string(), "{name}");
        }
        // The Thai trio really differ where the standards
        // differ: TIS-620 leaves 0xA0 undefined, ISO-8859-11
        // maps it to NBSP, Windows-874 adds euro/quotes.
        assert_eq!(decode_charset(&[0xA0], "tis-620"), "\u{fffd}");
        assert_eq!(decode_charset(&[0xA0], "iso-8859-11"), "\u{a0}");
        assert_eq!(decode_charset(&[0x80], "tis-620"), "\u{fffd}");
        assert_eq!(decode_charset(&[0x93], "windows-874"), "\u{201c}");
        // IANA/common aliases, case and underscore spellings.
        assert_eq!(decode_charset(&[0xAB], "Latin3"), "\u{11e}");
        assert_eq!(decode_charset(&[0xAC], "csISOLatinArabic"), "\u{60c}");
        assert_eq!(decode_charset(&[0xE0], "iso-8859-8-i"), "\u{5d0}");
        assert_eq!(decode_charset(&[0xAA], "iso-ir-226"), "\u{218}");
        assert_eq!(decode_charset(&[0x80], "cp1253"), "\u{20ac}");
        assert_eq!(decode_charset(&[0x80], "CP866"), "\u{410}");
        assert_eq!(decode_charset(&[0x8E], "x-mac-roman"), "\u{e9}");
        assert_eq!(decode_charset(&[0xA1], "TIS_620"), "\u{e01}");
        // Undefined slots stay in sync: one U+FFFD per byte,
        // neighbours unaffected (no lossy-UTF-8 resync).
        assert_eq!(
            decode_charset(&[b'a', 0xA5, b'b', 0xFF], "iso-8859-3"),
            "a\u{fffd}b\u{2d9}"
        );
        // Encoded-word subject + body in a new charset flow
        // through MIME parsing end to end.
        let raw = "From: a@example.com\r\nSubject: =?ISO-8859-8?B?4A==?=\r\nContent-Type: text/plain; charset=windows-1256\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n=A1\r\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.subject, "\u{5d0}");
        assert!(parsed.body_text.contains('\u{60c}'), "{}", parsed.body_text);
    }

    #[test]
    fn attachment_bytes_and_snooze_survive_store_round_trip() {
        let mut store = demo_mailbox(1_797_422_400);
        let inbox = store
            .system_folder(&store.accounts[0].id.clone(), FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut msg = store.folder_messages(&inbox)[0].clone();
        msg.attachments = vec![Attachment::with_data(
            "a.pdf",
            "application/pdf",
            vec![1, 2, 3, 250],
        )];
        let id = msg.id.clone();
        *store.message_mut(&id).unwrap() = msg;
        store.snoozed.snooze(&id, 1_797_500_000);
        let mut draft = ComposeDraft::new("d-att", &store.accounts[0].id.clone(), 1_797_422_400);
        draft.attachments.push(Attachment::with_data(
            "notes.txt",
            "text/plain",
            b"hello".to_vec(),
        ));
        store.drafts.push(draft);

        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(
            back.message(&id).unwrap().attachments[0].data,
            vec![1, 2, 3, 250]
        );
        assert!(back.is_snoozed(&id, 1_797_422_400));
        assert_eq!(
            back.unread_count_at(&inbox, 1_797_422_400),
            store.unread_count_at(&inbox, 1_797_422_400)
        );
        let back_draft = back.drafts.iter().find(|d| d.id == "d-att").unwrap();
        assert_eq!(back_draft.attachments[0].data, b"hello".to_vec());
        // Waking returns the id exactly once.
        let mut back = back;
        assert_eq!(back.wake_snoozed(1_797_500_000), vec![id]);
        assert!(back.wake_snoozed(1_797_500_000).is_empty());
    }

    #[test]
    fn attachment_filename_sanitizing_never_escapes() {
        assert_eq!(sanitize_attachment_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_attachment_filename("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_attachment_filename("..."), "attachment");
        assert_eq!(sanitize_attachment_filename("a<b>:c.pdf"), "a_b__c.pdf");
        assert_eq!(guess_content_type("x.PDF"), "application/pdf");
        assert_eq!(
            guess_content_type("x.unknownext"),
            "application/octet-stream"
        );
    }

    #[test]
    fn mime_attachment_sections_recorded_for_refetch() {
        // multipart/mixed: part 1 is multipart/alternative
        // (1.1 text, 1.2 html), part 2 the attachment. Section
        // numbers must match the server's BODY.PEEK numbering.
        let raw = "From: a@example.com\n\
            To: b@example.com\n\
            Subject: sections\n\
            MIME-Version: 1.0\n\
            Content-Type: multipart/mixed; boundary=\"OUTER\"\n\
            \n\
            --OUTER\n\
            Content-Type: multipart/alternative; boundary=\"INNER\"\n\
            \n\
            --INNER\n\
            Content-Type: text/plain\n\
            \n\
            hello\n\
            --INNER\n\
            Content-Type: text/html\n\
            \n\
            <p>hello</p>\n\
            --INNER--\n\
            --OUTER\n\
            Content-Type: application/pdf; name=\"big.pdf\"\n\
            Content-Disposition: attachment; filename=\"big.pdf\"\n\
            Content-Transfer-Encoding: base64\n\
            \n\
            aGVsbG8=\n\
            --OUTER--\n\
            epilogue is not a part\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.attachments.len(), 1);
        let att = &parsed.attachments[0];
        assert_eq!(att.mime_section.as_deref(), Some("2"));
        assert_eq!(att.transfer_encoding.as_deref(), Some("base64"));
        assert_eq!(att.data, b"hello".to_vec());

        // Single-part attachment message: section TEXT.
        let raw = "From: a@example.com\n\
            Content-Type: application/pdf; name=\"one.pdf\"\n\
            Content-Disposition: attachment; filename=\"one.pdf\"\n\
            Content-Transfer-Encoding: quoted-printable\n\
            \n\
            a=62c\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.attachments[0].mime_section.as_deref(), Some("TEXT"));
        assert_eq!(
            parsed.attachments[0].transfer_encoding.as_deref(),
            Some("quoted-printable")
        );
    }

    #[test]
    fn mime_section_validation_rejects_injection() {
        for ok in ["1", "2", "2.1", "10.20.3", "TEXT"] {
            assert!(valid_mime_section(ok), "{ok}");
        }
        for bad in [
            "", "0", "01", "2.", ".2", "2..1", "2] ", "2\r\nX", "HEADER", "text", "2.1]",
        ] {
            assert!(!valid_mime_section(bad), "{bad:?}");
        }
        // A hostile store file cannot smuggle a section through.
        let att = Attachment::metadata("x.pdf", "application/pdf", 5)
            .with_remote_part("2]\r\nBAD", Some("base64"));
        assert_eq!(att.mime_section, None);
    }

    #[test]
    fn attachment_remote_part_survives_store_round_trip() {
        let mut store = demo_mailbox(1_797_422_400);
        let id = store.messages[0].id.clone();
        store.messages[0].attachments =
            vec![
                Attachment::metadata("big.pdf", "application/pdf", 14 * 1024 * 1024)
                    .with_remote_part("2.1", Some("Base64")),
            ];
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        let att = &back.message(&id).unwrap().attachments[0];
        assert_eq!(att.mime_section.as_deref(), Some("2.1"));
        assert_eq!(att.transfer_encoding.as_deref(), Some("base64"));
        assert!(!att.has_data(), "oversized body stays metadata only");
    }

    #[test]
    fn hostile_store_attachment_size_is_capped_at_ingest() {
        // A store file's claimed size_bytes is untrusted
        // metadata: a multi-terabyte claim must not be stored
        // verbatim to poison display/audit/retention totals,
        // while normal and exactly-at-cap sizes pass through.
        let att = |size: f64| {
            attachment_from_json(&Json::Obj(vec![
                ("filename".into(), Json::Str("big.pdf".into())),
                ("content_type".into(), Json::Str("application/pdf".into())),
                ("size_bytes".into(), Json::Num(size)),
            ]))
        };
        assert_eq!(att(12_345.0).size_bytes, 12_345);
        assert_eq!(
            att(MAX_CLAIMED_ATTACHMENT_BYTES as f64).size_bytes,
            MAX_CLAIMED_ATTACHMENT_BYTES
        );
        assert_eq!(
            att(9_000_000_000_000.0).size_bytes,
            MAX_CLAIMED_ATTACHMENT_BYTES
        );
        assert_eq!(
            cap_claimed_attachment_bytes(u64::MAX),
            MAX_CLAIMED_ATTACHMENT_BYTES
        );
        assert_eq!(cap_claimed_attachment_bytes(0), 0);
    }

    #[test]
    fn decode_transfer_bytes_is_strict() {
        assert_eq!(
            decode_transfer_bytes(b"aGVsbG8=", Some("base64")).unwrap(),
            b"hello".to_vec()
        );
        assert!(decode_transfer_bytes(b"!!!not-base64!!!", Some("base64")).is_err());
        assert_eq!(
            decode_transfer_bytes(b"a=62c", Some("quoted-printable")).unwrap(),
            b"abc".to_vec()
        );
        // Binary passes through byte-exact, invalid UTF-8 included.
        assert_eq!(
            decode_transfer_bytes(&[0xff, 0x00, 0xfe], Some("binary")).unwrap(),
            vec![0xff, 0x00, 0xfe]
        );
        assert!(decode_transfer_bytes(b"x", Some("x-uuencode")).is_err());
    }

    #[test]
    fn run_rules_on_inbox_touches_matching_mail_only() {
        let mut store = demo_mailbox(1_797_422_400);
        let acc = store.accounts[0].id.clone();
        let (touched, log) = run_rules_on_inbox(&mut store, &acc);
        assert!(touched >= 1, "demo rules should match demo mail");
        assert!(!log.is_empty());
        // Disabled rules do not fire.
        for rule in &mut store.rules {
            rule.enabled = false;
        }
        let (touched2, _) = run_rules_on_inbox(&mut store, &acc);
        assert_eq!(touched2, 0);
    }
    #[test]
    fn leap2_mime_bounds_and_boundary_anchoring() {
        // --boundaryXYZ inside content must not split the part.
        let raw = "From: a@example.com\r\nSubject: hi\r\nContent-Type: multipart/mixed; boundary=\"BB\"\r\n\r\n--BB\r\nContent-Type: text/plain\r\n\r\nline one\r\n--BBXYZ not a delimiter\r\nline two\r\n--BB--\r\nepilogue\r\n";
        let parsed = parse_mime_message(raw);
        assert!(
            parsed.body_text.contains("line one"),
            "{:?}",
            parsed.body_text
        );
        assert!(
            parsed.body_text.contains("--BBXYZ"),
            "{:?}",
            parsed.body_text
        );
        assert!(parsed.body_text.contains("line two"));
        assert!(!parsed.body_text.contains("epilogue"));
        // Many parts: capped, first text still wins.
        let mut many = String::from(
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n",
        );
        for i in 0..600 {
            many.push_str(&format!(
                "--B\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"f{i}.bin\"\r\n\r\nx\r\n"
            ));
        }
        many.push_str("--B--\r\n");
        let parsed = parse_mime_message(&many);
        assert!(parsed.attachments.len() <= MAX_MIME_ATTACHMENTS);
        // Header flood: bounded, subject still parsed first.
        let mut flood = String::from("Subject: kept\r\n");
        for i in 0..2000 {
            flood.push_str(&format!("X-Flood-{i}: {}\r\n", "y".repeat(200)));
        }
        flood.push_str("\r\nbody\r\n");
        let parsed = parse_mime_message(&flood);
        assert_eq!(parsed.subject, "kept");
        assert!(parsed.headers.len() <= MAX_MIME_HEADERS);
    }

    #[test]
    fn leap2_rfc2231_and_nested_message() {
        let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n--B\r\nContent-Type: application/pdf; name*=utf-8''%E2%82%AC%20rates.pdf\r\nContent-Disposition: attachment; filename*0*=utf-8''%E2%82%AC%20ra; filename*1*=tes.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--B--\r\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "\u{20ac} rates.pdf");
        // Forwarded message/rfc822: inner text is collected.
        let fwd = "From: a@example.com\r\nSubject: Fwd: inner\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: message/rfc822\r\n\r\nFrom: b@example.com\r\nSubject: inner\r\nContent-Type: text/plain\r\n\r\ninner body here\r\n--B--\r\n";
        let parsed = parse_mime_message(fwd);
        assert!(
            parsed.body_text.contains("inner body here"),
            "{:?}",
            parsed.body_text
        );
    }

    #[test]
    fn leap2_filename_and_display_safety() {
        assert_eq!(sanitize_attachment_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_attachment_filename("..\\..\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_attachment_filename("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_attachment_filename("com1"), "_com1");
        assert_eq!(
            sanitize_attachment_filename("invoice\u{202e}fdp.exe"),
            "invoicefdp.exe"
        );
        assert_eq!(sanitize_attachment_filename("name...   "), "name");
        let long = format!("{}.pdf", "a".repeat(200));
        let cleaned = sanitize_attachment_filename(&long);
        assert!(cleaned.chars().count() <= 120 && cleaned.ends_with(".pdf"));
        assert_eq!(
            sanitize_display_text("a\u{200b}b\u{202e}c  d", 100),
            "abc d"
        );
    }

    #[test]
    fn leap2_encoded_word_charset_and_base64_strictness() {
        assert_eq!(decode_header_value("=?UTF-8*en?Q?caf=C3=A9?="), "caf\u{e9}");
        // Payload with a space is not a valid encoded-word.
        assert!(decode_header_value("=?UTF-8?B?aGVs bG8=?=").contains("=?"));
        assert_eq!(decode_charset(&[0x81], "windows-1252"), "\u{fffd}");
        assert_eq!(decode_charset(&[0xe9], "us-ascii"), "\u{fffd}");
        assert_eq!(decode_charset("hi".as_bytes(), "utf-8*en"), "hi");
        assert!(base64_decode("QQ==QQ==").is_none(), "data after padding");
        assert!(base64_decode("Q").is_none());
        assert_eq!(base64_decode("QQ==").unwrap(), b"A".to_vec());
        assert_eq!(base64_decoded_len("aGVsbG8="), Some(5));
        assert_eq!(base64_decoded_len("QQ"), Some(1));
    }

    #[test]
    fn leap2_rules_search_and_draft_bounds() {
        let mut store = demo_mailbox(NOW);
        let acc = store.accounts[0].id.clone();
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        // Empty needle never matches everything.
        assert!(!Condition::SubjectContains(String::new())
            .matches(&store.folder_messages(&inbox)[0].clone()));
        let rule = Rule {
            id: "r-leap2".into(),
            name: "archive ci".into(),
            enabled: true,
            mode: MatchMode::All,
            conditions: vec![Condition::FromDomain("crabby.local".into())],
            actions: vec![RuleAction::MoveToArchive, RuleAction::AddLabel("ci".into())],
            stop_processing: false,
        };
        assert!(rule.validate().is_empty());
        store.rules = vec![rule];
        let (touched, log) = run_rules_on_inbox(&mut store, &acc);
        assert!(touched >= 1 && log.iter().any(|l| l.contains("archive")));
        // Rule JSON round-trip for the new variants.
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.rules[0].conditions, store.rules[0].conditions);
        assert_eq!(back.rules[0].actions, store.rules[0].actions);
        // Search limit/offset page deterministically.
        let page1 = store.search(&SearchQuery {
            limit: Some(2),
            ..SearchQuery::default()
        });
        let page2 = store.search(&SearchQuery {
            limit: Some(2),
            offset: 2,
            ..SearchQuery::default()
        });
        assert_eq!(page1.len(), 2);
        assert!(page1.iter().all(|a| page2.iter().all(|b| a.id != b.id)));
        // Draft bounds.
        let mut draft = ComposeDraft::new("d1", &acc, NOW);
        draft.to = vec!["maya@example.com".into(), "MAYA@example.com".into()];
        draft.subject = "x".repeat(2000);
        assert!(draft.validate().iter().any(|e| e.contains("subject")));
        assert!(draft.warnings().iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn leap2_json_depth_and_address_hardening() {
        let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
        assert!(parse_json(&deep).is_err());
        assert!(!is_valid_email(".maya@example.com"));
        assert!(!is_valid_email("ma..ya@example.com"));
        assert!(!is_valid_email("maya@-example.com"));
        assert!(is_valid_email("maya+tag@example.co.uk"));
        let list =
            parse_address_list("(comment, with comma) Maya <maya@example.com>, sam@example.com");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].email, "maya@example.com");
    }
    #[test]
    fn local_vacation_trigger_host_queues_outbox_once() {
        let now = 1_700_100_000;
        let mut store = MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let outbox = store
            .system_folder(&acc, FolderKind::Outbox)
            .unwrap()
            .id
            .clone();
        let mut human = parse_mime_message(
            "From: Person <person@example.com>\r\nTo: me@example.com\r\nSubject: Question\r\n\r\nHi\r\n",
        )
        .into_message(&acc, &inbox, now - 60);
        human.id = "m-human".into();
        human.date_unix = now - 60;
        store.messages.push(human);
        // Disabled by default: inactive, nothing queued.
        let report = store.run_local_vacation_trigger(&acc, now);
        assert!(report.inactive.is_some());
        assert!(store.outbox_queue.is_empty());
        // Enabled via the form model, as the GUI saves it.
        store.vacation = VacationForm {
            enabled: true,
            subject: "Away".into(),
            message: "Back on Monday.".into(),
            from_date: String::new(),
            until_date: String::new(),
            days: "7".into(),
            addresses: String::new(),
        }
        .to_config()
        .unwrap();
        let report = store.run_local_vacation_trigger(&acc, now);
        assert_eq!(report.queued.len(), 1, "{report:?}");
        assert_eq!(store.outbox_queue.len(), 1);
        let queued = &store.outbox_queue[0];
        assert_eq!(queued.recipients, vec!["person@example.com".to_string()]);
        assert!(
            queued.raw_message.contains("Auto-Submitted: auto-replied"),
            "raw: {}",
            queued.raw_message
        );
        assert!(
            store
                .messages
                .iter()
                .any(|m| m.folder_id == outbox && m.id.starts_with("outbox-vacation-")),
            "Outbox message materialized"
        );
        assert!(store.drafts.is_empty(), "queued, not left as a draft");
        // Ledger idempotence: a second arrival pass (next sync)
        // queues nothing and names the suppression.
        let report = store.run_local_vacation_trigger(&acc, now + 3600);
        assert!(report.queued.is_empty());
        assert_eq!(store.outbox_queue.len(), 1);
        assert!(
            report
                .suppressed
                .iter()
                .any(|(_, r)| r.contains("already replied")),
            "{report:?}"
        );
        // Config + ledger survive a store round-trip, so a
        // restart does not double-reply either.
        let mut back = MailStore::deserialize(&store.serialize()).unwrap();
        assert!(back.vacation.enabled);
        let report = back.run_local_vacation_trigger(&acc, now + 7200);
        assert!(report.queued.is_empty());
        assert_eq!(back.outbox_queue.len(), 1);
    }

    #[test]
    fn leap8_sender_authentication_parse_mime_and_store_round_trip() {
        let raw = "From: Example Bank <alerts@bank.example.com>\r\n\
                   Reply-To: help@bank.example.com\r\n\
                   Subject: Statement\r\n\
                   Authentication-Results: mx.crabby.example;\
                   spf=pass smtp.mailfrom=bounce@bank.example.com;\
                   dkim=pass header.d=bank.example.com;\
                   dmarc=pass header.from=bank.example.com\r\n\
                   Authentication-Results: mx.evil.example; dmarc=fail\r\n\
                   DKIM-Signature: v=1; d=bank.example.com; s=sel1; b=zz\r\n\r\nbody\r\n";
        let parsed = parse_mime_message(raw);
        let auth = parsed.authentication.clone().expect("auth recorded");
        assert_eq!(auth.verdict, AuthVerdict::Verified);
        assert_eq!(auth.authserv_id.as_deref(), Some("mx.crabby.example"));
        assert_eq!(auth.dkim_signature_domains, vec!["bank.example.com"]);
        let msg = parsed.into_message("a", "inbox", 0);
        assert_eq!(msg.authentication.as_ref(), Some(&auth));

        // Store round-trip keeps the verdict; mail without auth
        // headers stays None (never a fake failure).
        let mut store = MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut stored = msg.clone();
        stored.id = "m-auth".into();
        stored.account_id = acc.clone();
        stored.folder_id = inbox.clone();
        store.messages.push(stored);
        let plain = parse_mime_message("From: alice@example.com\r\nSubject: Hi\r\n\r\nbody\r\n");
        assert_eq!(plain.authentication, None);
        let mut plain_msg = plain.into_message(&acc, &inbox, 0);
        plain_msg.id = "m-plain".into();
        store.messages.push(plain_msg);
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(back.messages[0].authentication.as_ref(), Some(&auth));
        assert_eq!(back.messages[1].authentication, None);
    }

    #[test]
    fn leap6_auto_submitted_parse_mime_and_store_round_trip() {
        assert_eq!(AutoSubmitted::parse("no"), Some(AutoSubmitted::No));
        assert_eq!(
            AutoSubmitted::parse("Auto-Replied; owner-token=abc"),
            Some(AutoSubmitted::AutoReplied)
        );
        assert_eq!(
            AutoSubmitted::parse("(gateway) auto-generated"),
            Some(AutoSubmitted::AutoGenerated)
        );
        assert_eq!(
            AutoSubmitted::parse("auto-notified"),
            Some(AutoSubmitted::AutoNotified)
        );
        // Unknown extension values are automated, never human.
        let other = AutoSubmitted::parse("x-custom-thing").unwrap();
        assert!(other.is_automated());
        assert!(!AutoSubmitted::No.is_automated());
        assert_eq!(AutoSubmitted::parse(""), None);
        assert_eq!(AutoSubmitted::parse("not a token!"), None);
        assert_eq!(AutoSubmitted::parse(&"a".repeat(200)), None);

        let raw = "From: bot@example.com\r\nSubject: Report\r\n\
                   Auto-Submitted: auto-generated\r\n\r\nbody\r\n";
        let parsed = parse_mime_message(raw);
        assert_eq!(parsed.auto_submitted, Some(AutoSubmitted::AutoGenerated));
        let msg = parsed.into_message("a", "inbox", 0);
        assert!(msg.is_automated());

        // Store round-trip keeps it; older stores without the
        // field load as None.
        let mut store = MailStore::new();
        let acc = store.add_account("Me", "me@example.com");
        let inbox = store
            .system_folder(&acc, FolderKind::Inbox)
            .unwrap()
            .id
            .clone();
        let mut stored = msg.clone();
        stored.id = "m-auto".into();
        stored.account_id = acc.clone();
        stored.folder_id = inbox;
        store.messages.push(stored);
        store
            .vacation_replies
            .record("Bot@Example.com", 1_700_000_000);
        let mut draft = ComposeDraft::new("d-vac", &acc, 1_700_000_000);
        draft.to = vec!["bot@example.com".into()];
        draft.references = vec!["id-1@example.com".into()];
        draft.extra_headers = vec![("Auto-Submitted".into(), "auto-replied".into())];
        store.drafts.push(draft);
        let back = MailStore::deserialize(&store.serialize()).unwrap();
        assert_eq!(
            back.messages[0].auto_submitted,
            Some(AutoSubmitted::AutoGenerated)
        );
        assert_eq!(
            back.vacation_replies.last_reply_unix("bot@example.com"),
            Some(1_700_000_000)
        );
        assert_eq!(
            back.drafts[0].references,
            vec!["id-1@example.com".to_string()]
        );
        assert_eq!(back.drafts[0].extra_headers[0].0, "Auto-Submitted");
    }

    #[test]
    fn proof83_hostile_address_date_and_base64() {
        // Trailing junk / a second angle address is not one address.
        assert!(Address::parse("Maya <maya@example.com> trailing").is_none());
        assert!(Address::parse("Maya <maya@example.com> <evil@example.com>").is_none());
        assert!(Address::parse("<maya@example.com> (Maya)").is_none());
        let quoted = Address::parse(r#""Chen \"Maya\"" <maya@example.com>"#).unwrap();
        assert_eq!(quoted.email, "maya@example.com");
        assert!(!quoted.display().contains('\\'));
        // Address construction / rendering cannot inject headers or spoof.
        let made = Address::new(
            Some("Evil\r\nBcc: x@y.example.com\u{202e}"),
            " maya@example.com ",
        );
        assert!(
            !made.full().contains(['\r', '\n', '\u{202e}']),
            "{:?}",
            made.full()
        );
        // Email shape: ASCII local, alphabetic TLD of at least two chars, no IP-as-domain.
        assert!(!is_valid_email("\u{fc}ser@example.com"));
        assert!(!is_valid_email("maya@example.123"));
        assert!(!is_valid_email("maya@bb.c"));
        assert!(!is_valid_email("maya@127.0.0.1"));
        assert!(is_valid_email("maya@example.co"));
        // Extended invisible-format set parity.
        assert_eq!(
            sanitize_display_text("a\u{34f}b\u{61c}c\u{115f}d\u{180e}e\u{206a}f\u{2800}g\u{3164}h\u{ffa0}i\u{fff9}j\u{fe0f}k\u{1bca0}l\u{1d173}m\u{e0100}n", 100),
            "abcdefghijklmn"
        );
        // Windows reserved stems survive trailing space/dot and superscript forms.
        assert!(sanitize_attachment_filename("CON .txt").starts_with('_'));
        assert!(sanitize_attachment_filename("COM0.txt").starts_with('_'));
        assert!(sanitize_attachment_filename("CLOCK$.txt").starts_with('_'));
        assert!(sanitize_attachment_filename("COM\u{b9}.txt").starts_with('_'));
        assert!(sanitize_attachment_filename("LPT\u{b2}").starts_with('_'));
        // RFC 2822 date: unknown zone / extra fields / bogus or mismatched weekday refuse.
        assert!(parse_rfc2822_date("Thu, 1 Jan 1970 00:00:00 XYZ").is_none());
        assert!(parse_rfc2822_date("Thu, 1 Jan 1970 00:00:00 +0000 extra").is_none());
        assert!(parse_rfc2822_date("Thu, 1 Jan 1970 00:00:00:99 +0000").is_none());
        assert!(parse_rfc2822_date("Xyz, 1 Jan 1970 00:00:00 +0000").is_none());
        assert!(parse_rfc2822_date("Mon, 1 Jan 1970 00:00:00 +0000").is_none());
        assert!(parse_rfc2822_date("1 Jan 970 00:00:00 +0000").is_none());
        assert!(parse_rfc2822_date("+1 Jan 1970 00:00:00 +0000").is_none());
        assert_eq!(
            parse_rfc2822_date("1 Jan 1970 00:00:00 (comment) EST"),
            Some(5 * 3600)
        );
        // Base64 canonical trailing bits and decoded-length parity.
        assert!(base64_decode("QR==").is_none());
        assert!(base64_decode("QQF=").is_none());
        assert_eq!(base64_decoded_len("QQ="), None);
        assert_eq!(base64_decoded_len("QQQQ="), None);
        assert_eq!(base64_decoded_len("QR=="), None);
        assert_eq!(base64_decoded_len("QQ=="), Some(1));
        // Address list honours escaped quotes; unterminated quote/comment yields nothing trusted.
        let list = parse_address_list(r#""Chen, \"Maya\"" <maya@example.com>, sam@example.com"#);
        assert_eq!(list.len(), 2, "{list:?}");
        assert!(parse_address_list("\"Maya <maya@example.com>").is_empty());
        assert!(parse_address_list("(unterminated Maya <maya@example.com>").is_empty());
    }

    #[test]
    fn proof101_mail_canonical_extended_format_set() {
        for c in [
            '\u{180b}',
            '\u{180c}',
            '\u{180d}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{fffc}',
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
        ] {
            assert!(is_invisible_format(c), "U+{:04X}", c as u32);
            assert_eq!(sanitize_display_text(&format!("a{c}b"), 100), "ab");
        }
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_invisible_format(c), "{c:?}");
            assert_eq!(sanitize_display_text(&format!("a{c}b"), 80), "ab");
        }
    }
}

#[cfg(test)]
mod chief0025_tests {
    use super::*;

    #[test]
    fn chief0025_header_block_exact_grammar() {
        // Leading folding whitespace with no previous header, and
        // whitespace before the colon, are not header lines another
        // reader would agree on: the block is body, not metadata.
        let (headers, body) = parse_headers(" Subject: spoofed\r\n\r\nreal body");
        assert!(headers.is_empty(), "{headers:?}");
        assert!(body.contains("spoofed"), "{body:?}");
        let (headers, _) = parse_headers("Subject : spoofed\r\nFrom: a@example.com\r\n\r\nbody");
        assert!(headers.is_empty(), "{headers:?}");
        // Only SP/TAB is folding/field whitespace: a NBSP value
        // prefix is data, never trim-repaired away.
        let (headers, _) = parse_headers("Subject:\u{a0}hello\r\n\r\nbody");
        assert_eq!(headers[0].value, "\u{a0}hello");
        let (headers, _) = parse_headers("Subject: hello\r\n\t world \r\n\r\nbody");
        assert_eq!(headers[0].value, "hello world");
    }

    #[test]
    fn chief0025_base64_and_qp_exact_whitespace() {
        for bad in ["Q\u{a0}Q==", "QQ==\u{2028}", "Q\u{c}Q==", "Q\u{b}Q=="] {
            assert!(base64_decode(bad).is_none(), "{bad:?}");
            assert_eq!(base64_decoded_len(bad), None, "{bad:?}");
        }
        assert_eq!(base64_decode("Q Q==\r\n").unwrap(), b"A".to_vec());
        // A soft break eats exactly one CRLF/LF, never the blank
        // line after it or a bare CR.
        assert_eq!(decode_quoted_printable("a=\n\nb", false), b"a\nb".to_vec());
        assert_eq!(
            decode_quoted_printable("a=\r\n\r\nb", false),
            b"a\r\nb".to_vec()
        );
        assert_eq!(decode_quoted_printable("a=\rb", false), b"a=\rb".to_vec());
        assert_eq!(decode_quoted_printable("a=\r\nb", false), b"ab".to_vec());
    }

    #[test]
    fn chief0025_date_year_and_separators() {
        // Four-digit years are literal: 0099 is not 1999, and
        // year 0000 is not silently remapped to 2000.
        assert_eq!(
            parse_rfc2822_date("1 Jan 0099 00:00:00 +0000"),
            Some(days_from_civil(99, 1, 1) * 86_400)
        );
        assert!(parse_rfc2822_date("1 Jan 0000 00:00:00 +0000").is_none());
        assert_eq!(parse_rfc2822_date("Thu, 1 Jan 70 00:00:00 +0000"), Some(0));
        // NBSP is not date FWS and a comma belongs only after
        // the weekday.
        assert!(parse_rfc2822_date("1\u{a0}Jan 1970 00:00:00 +0000").is_none());
        assert!(parse_rfc2822_date("1 Jan, 1970 00:00:00 +0000").is_none());
        assert!(parse_rfc2822_date("Thu 1 Jan 1970 00:00:00 +0000").is_none());
    }

    #[test]
    fn chief0025_encoded_word_and_address_exact() {
        // NBSP between encoded-words is preserved text, not the
        // linear whitespace RFC 2047 lets a reader drop.
        assert_eq!(
            decode_header_value("=?utf-8?Q?a?=\u{a0}=?utf-8?Q?b?="),
            "a\u{a0}b"
        );
        assert_eq!(decode_header_value("=?utf-8?Q?a?= =?utf-8?Q?b?="), "ab");
        // Malformed Q payloads stay literal instead of decoding
        // around a bad escape / a raw '?'.
        assert!(decode_header_value("=?utf-8?Q?a=ZZb?=").contains("=?"));
        assert!(decode_header_value("=?utf-8?Q?a?b?=").contains("=?"));
        assert!(decode_header_value("=?utf-8?Q??=").contains("=?"));
        // Unicode-whitespace padding is not trim-repaired into
        // a valid mailbox.
        assert!(!is_valid_email("\u{a0}maya@example.com"));
        assert!(!is_valid_email("maya@example.com\u{a0}"));
        assert!(Address::parse("Maya <\u{a0}maya@example.com>").is_none());
        assert!(Address::parse("\u{a0}maya@example.com").is_none());
        // Multibyte junk where an IMAP keyword prefix is
        // expected refuses instead of slicing mid-char.
        assert!(parse_quota_response("\u{fffd}\u{fffd}\u{fffd} QUOTA").is_none());
        assert!(crate::quota::parse_quotaroot_response(
            "\u{fffd}\u{fffd}\u{fffd}\u{fffd} QUOTAROOT"
        )
        .is_none());
    }
}

#[cfg(test)]
mod address_list_corpus_912_tests {
    use super::*;

    fn emails(raw: &str) -> Vec<String> {
        parse_address_list(raw)
            .into_iter()
            .map(|a| a.email)
            .collect()
    }

    /// Issue #912 corpus. `parse_address_list` has no error
    /// channel: an expected-empty / expected-partial row is the
    /// documented explicit-error shape (invalid entries are
    /// skipped, an unterminated tail is dropped, completed
    /// entries before it are kept). It must never panic or hang.
    #[test]
    fn issue912_address_list_corpus() {
        let cases: &[(&str, &[&str])] = &[
            // Plain addresses and display names.
            ("a@x.com", &["a@x.com"]),
            ("a@x.com, b@y.com", &["a@x.com", "b@y.com"]),
            (
                "Maya Chen <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            ("<maya@example.com>", &["maya@example.com"]),
            ("<a@x.com>, <b@y.com>", &["a@x.com", "b@y.com"]),
            ("\ta@x.com\t,\tb@y.com\t", &["a@x.com", "b@y.com"]),
            ("a@x.com,,b@y.com,", &["a@x.com", "b@y.com"]),
            ("a@[127.0.0.1], b@y.com", &["a@[127.0.0.1]", "b@y.com"]),
            (
                "a@[IPv6:2001:db8::1], b@y.com",
                &["a@[IPv6:2001:db8::1]", "b@y.com"],
            ),
            // Quoted display names: commas, escaped quotes,
            // escaped backslash before the closing quote, and
            // quoted local parts carrying list syntax as data.
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r#""Chen, \"Maya\"" <maya@example.com>, sam@example.com"#,
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r#""Chen \\" <maya@example.com>, sam@example.com"#,
                &["maya@example.com", "sam@example.com"],
            ),
            ("\"\" <a@x.com>, b@y.com", &["a@x.com", "b@y.com"]),
            ("\"Re: hello\" <a@x.com>, b@y.com", &["a@x.com", "b@y.com"]),
            ("\"a;b\" <a@x.com>; b@y.com", &["a@x.com", "b@y.com"]),
            (
                "\"a,b\"@example.com, c@y.com",
                &["\"a,b\"@example.com", "c@y.com"],
            ),
            (
                "\"a;b\"@example.com; c@y.com",
                &["\"a;b\"@example.com", "c@y.com"],
            ),
            // Group syntax, empty groups, quoted group labels,
            // groups beside plain addresses, Outlook ';'.
            ("Team: a@x.com, b@y.com;", &["a@x.com", "b@y.com"]),
            (
                "Team: a@x.com, b@y.com;, c@z.com",
                &["a@x.com", "b@y.com", "c@z.com"],
            ),
            ("Team:;", &[]),
            ("undisclosed-recipients:;", &[]),
            ("undisclosed-recipients:;, a@x.com", &["a@x.com"]),
            ("a@x.com, Team:;", &["a@x.com"]),
            ("Team: a@x.com, b@y.com", &["a@x.com", "b@y.com"]),
            ("\"Team, Ops\": a@x.com, b@y.com;", &["a@x.com", "b@y.com"]),
            ("\"a@b\": x@y.com;", &["x@y.com"]),
            (
                "Team: a@x.com; Team2: b@y.com; c@z.com",
                &["a@x.com", "b@y.com", "c@z.com"],
            ),
            (
                "a@x.com, Team: b@y.com, c@z.com;, d@w.com",
                &["a@x.com", "b@y.com", "c@z.com", "d@w.com"],
            ),
            (
                "Group: \"Chen, Maya\" <maya@example.com>, sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            ("a@x.com; b@y.com", &["a@x.com", "b@y.com"]),
            (
                "a@x.com,b@y.com;c@z.com,d@w.com",
                &["a@x.com", "b@y.com", "c@z.com", "d@w.com"],
            ),
            // A colon is group syntax only after a plausible
            // display-name label: never after a real address,
            // an empty label, or header-injection-shaped text.
            ("a@x.com: b@y.com;", &[]),
            (": a@x.com;", &[]),
            ("a@x.com\r\nBcc: evil@x.com", &[]),
            // Missing / mismatched angle brackets.
            ("Maya maya@example.com", &[]),
            ("Maya <maya@example.com", &[]),
            ("Maya maya@example.com>", &[]),
            (
                "Maya <maya@example.com>>, sam@example.com",
                &["sam@example.com"],
            ),
            // Unterminated '<': that entry is dropped, but the
            // comma resyncs so later entries still parse (see
            // issue912_nested_groups_and_unterminated_angle_resync).
            ("a@x.com, <b@y.com, c@z.com", &["a@x.com", "c@z.com"]),
            // Comments in parentheses (CFWS): leading, trailing,
            // nested, escaped, carrying commas/semicolons.
            ("(comment) a@x.com, b@y.com", &["a@x.com", "b@y.com"]),
            ("a@x.com (Alice), b@y.com", &["a@x.com", "b@y.com"]),
            (
                "Alice (the boss) <alice@example.com>, b@y.com",
                &["alice@example.com", "b@y.com"],
            ),
            ("(nested (inner) comment) a@x.com", &["a@x.com"]),
            (
                r"(escaped \) paren) a@x.com, b@y.com",
                &["a@x.com", "b@y.com"],
            ),
            (
                "a@x.com (comment, with comma), b@y.com",
                &["a@x.com", "b@y.com"],
            ),
            ("(a;b) a@x.com; b@y.com", &["a@x.com", "b@y.com"]),
            // Internationalized display names.
            (
                "José Müller <jose@example.com>, 李雷 <lilei@example.com>",
                &["jose@example.com", "lilei@example.com"],
            ),
            ("\"Müller, José\" <jose@example.com>", &["jose@example.com"]),
            // Empty and invalid entries are skipped, valid
            // neighbours survive.
            ("", &[]),
            ("   ", &[]),
            (",,,", &[]),
            ("not-an-address, b@y.com", &["b@y.com"]),
            ("a@x.com, garbage", &["a@x.com"]),
            ("a@@x.com, b@y.com", &["b@y.com"]),
            // Truncated / hostile tails: completed entries are
            // kept, the unterminated tail is dropped whole.
            ("\"unterminated <a@x.com>, b@y.com", &[]),
            ("a@x.com, \"unterminated <b@y.com>", &["a@x.com"]),
            ("(unterminated a@x.com, b@y.com", &[]),
            ("a@x.com, (unterminated b@y.com", &["a@x.com"]),
            (
                "Maya <maya@example.com>, (unterminated",
                &["maya@example.com"],
            ),
            ("((((a@x.com))))", &[]),
            ("a@x.com)))), b@y.com", &["b@y.com"]),
            ("a@x.com, <<<b@y.com>>>, c@z.com", &["a@x.com", "c@z.com"]),
        ];
        assert!(cases.len() >= 30, "corpus shrank: {}", cases.len());
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Display names survive where the corpus pins them.
        let list =
            parse_address_list("\"Chen, Maya\" <maya@example.com>, José Müller <jose@example.com>");
        assert_eq!(list[0].name.as_deref(), Some("Chen, Maya"));
        assert_eq!(list[1].name.as_deref(), Some("José Müller"));
    }

    #[test]
    fn issue912_long_list_is_capped_not_unbounded() {
        let long = (0..300)
            .map(|i| format!("u{i}@example.com"))
            .collect::<Vec<_>>()
            .join(", ");
        let parsed = parse_address_list(&long);
        assert_eq!(parsed.len(), MAX_ADDRESSES_PER_FIELD);
        assert_eq!(parsed[0].email, "u0@example.com");
        // Far past the 64Ki-char scan bound: still capped.
        let huge = "a@x.com,".repeat(20_000);
        assert_eq!(parse_address_list(&huge).len(), MAX_ADDRESSES_PER_FIELD);
    }

    /// Issue #912 follow-up: a hostile run of '[' must not
    /// blow up super-quadratically. No wall-clock assertion
    /// (flaky); the large cases simply have to complete with
    /// the same reading as their small analogues, which on
    /// the unfixed scanner they effectively never reach.
    #[test]
    fn issue912_hostile_bracket_run_completes() {
        for run in [8usize, 2_000, 20_000] {
            let brackets = "[".repeat(run);
            // Unterminated tags with no mailbox: refused whole.
            assert!(emails(&brackets).is_empty(), "run {run}");
            assert!(emails(&format!("@{brackets}")).is_empty(), "run {run}");
            // A completed neighbour before the run survives.
            assert_eq!(
                emails(&format!("maya@example.com, {brackets}")),
                ["maya@example.com"],
                "run {run}"
            );
            // An unterminated tag after a complete entry is
            // refused whole, but the neighbour after its first
            // separator is recovered, however long the run.
            assert_eq!(
                emails(&format!("maya@example.com [{brackets}, sam@example.com")),
                ["sam@example.com"],
                "run {run}"
            );
            assert_eq!(
                emails(&format!(
                    "[EXTERNAL maya@example.com [{brackets}, sam@example.com"
                )),
                ["sam@example.com"],
                "run {run}"
            );
        }
    }

    /// Issue #912 follow-up: interleaved hostile patterns
    /// (brackets mixed with letters, separators, quotes,
    /// backslashes, comments, colons, or whitespace runs)
    /// must stay bounded too, not only a plain '[' run.
    /// Each pattern re-ran the whole-entry completeness /
    /// bare-token scans at every construct opener on the
    /// unfixed scanner, which is quadratic-to-cubic: at
    /// a tenth of these sizes several already took
    /// seconds in a debug build, and the backslash pattern
    /// did not finish at all. The batch therefore runs on
    /// a thread with a generous bound, so a regression
    /// fails in bounded time instead of hanging the suite,
    /// and every row keeps the reading of its small
    /// analogue, neighbours of broken entries included.
    #[test]
    fn issue912_interleaved_hostile_patterns_complete() {
        let n = 2_000usize;
        let cases: Vec<(String, Vec<&str>)> = vec![
            // Interleaved brackets / separators / quotes /
            // backslashes with no complete mailbox: refused
            // whole, nothing fabricated.
            (format!("@{}", "[a".repeat(n)), vec![]),
            (format!("[a@x{}", ",[a".repeat(n)), vec![]),
            (format!("@{}", " \"[a".repeat(n)), vec![]),
            (format!("@{}", " \\\"a".repeat(n)), vec![]),
            (format!("maya@example.com note{}", " [a".repeat(n)), vec![]),
            (format!("{}{}", "[a".repeat(n), ":".repeat(n)), vec![]),
            (format!("maya@example.com{}", " \"tag\"".repeat(n)), vec![]),
            // Trailing comments after a bare mailbox stay
            // that mailbox, however many there are.
            (
                format!("maya@example.com{}", " (note)".repeat(n)),
                vec!["maya@example.com"],
            ),
            // Neighbours of broken entries survive: after an
            // unterminated tag carrying a bare mailbox (with
            // tag words, note words, or a quoted local part
            // buried under them), after long junk before the
            // mailbox, and after unterminated quote, comment,
            // and backslash-escaped material.
            (
                format!(
                    "[EXTERNAL maya@example.com note{}, sam@example.com",
                    " [a".repeat(n)
                ),
                vec!["sam@example.com"],
            ),
            (
                format!(
                    "[EXTERNAL maya@example.com{}, sam@example.com",
                    " note".repeat(n)
                ),
                vec!["sam@example.com"],
            ),
            (
                format!(
                    "[EXTERNAL \"a b\"@example.com{}, sam@example.com",
                    " note".repeat(n)
                ),
                vec!["sam@example.com"],
            ),
            (
                format!("[{} maya@example.com, sam@example.com", "[a".repeat(n)),
                vec!["sam@example.com"],
            ),
            (
                format!(
                    "maya@example.com \"unterminated{}, sam@example.com",
                    " [a".repeat(n)
                ),
                vec!["sam@example.com"],
            ),
            (
                format!(
                    "maya@example.com (unterminated{}, sam@example.com",
                    " [a".repeat(n)
                ),
                vec!["maya@example.com", "sam@example.com"],
            ),
            (
                format!("@{}, sam@example.com", " \\\"a".repeat(n)),
                vec!["sam@example.com"],
            ),
            (
                format!("maya@[127.0.0.1]{} , sam@example.com", "[a".repeat(n)),
                vec!["sam@example.com"],
            ),
            // Long whitespace runs are CFWS beside '@', not
            // a quadratic rescan, and a tag after such a
            // mailbox still cannot swallow its neighbour.
            (
                format!("maya{}@example.com, sam@example.com", " ".repeat(n * 8)),
                vec!["maya@example.com", "sam@example.com"],
            ),
            (
                format!(
                    "maya{}@{}example.com [tag, sam@example.com",
                    " ".repeat(n * 2),
                    " ".repeat(n * 2)
                ),
                vec!["sam@example.com"],
            ),
            // Long group labels and display names still
            // parse whole.
            (
                format!(
                    "{}: maya@example.com, sam@example.com;",
                    "Team ".repeat(n / 4)
                ),
                vec!["maya@example.com", "sam@example.com"],
            ),
            (
                format!(
                    "{} <maya@example.com>, sam@example.com",
                    "Maya ".repeat(n / 2)
                ),
                vec!["maya@example.com", "sam@example.com"],
            ),
            // Sealed evidence never extracts data from a
            // tag that does close, and an escaped separator
            // in a long entry fabricates no fragment entry.
            (
                format!(
                    "[EXTERNAL maya@example.com note{}, sam@example.com] , lee@example.com",
                    " note".repeat(n / 4)
                ),
                vec!["lee@example.com"],
            ),
            (
                format!(
                    "Maya \\, Chen{} <maya@example.com>, sam@example.com",
                    " note".repeat(n / 4)
                ),
                vec!["sam@example.com"],
            ),
        ];
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let results: Vec<Vec<String>> = cases.iter().map(|(raw, _)| emails(raw)).collect();
            let _ = sender.send((cases, results));
        });
        let (cases, results) = receiver
            .recv_timeout(std::time::Duration::from_secs(15))
            .expect("interleaved hostile patterns did not complete in 15s");
        for ((raw, expected), got) in cases.iter().zip(results.iter()) {
            assert_eq!(
                got,
                expected,
                "input prefix {:?}",
                &raw[..raw.len().min(60)]
            );
        }
    }

    #[test]
    fn issue912_truncations_and_seeded_hostile_never_panic() {
        let seed = "\"Chen, \\\"Maya\\\"\" <maya@example.com>, Team: a@[IPv6:2001:db8::1], \
                    (note, x) sam@example.com; 李雷 <lilei@example.com>";
        for end in 0..=seed.len() {
            if !seed.is_char_boundary(end) {
                continue;
            }
            let parsed = parse_address_list(&seed[..end]);
            assert!(parsed.len() <= MAX_ADDRESSES_PER_FIELD);
            assert!(parsed.iter().all(|a| is_valid_email(&a.email)));
        }
        // Deterministic seeded mutations of list syntax.
        let alphabet: &[char] = &[
            'a', '@', '.', ',', ';', ':', '<', '>', '(', ')', '[', ']', '"', '\\', ' ', '\t', '-',
            'x',
        ];
        let mut state: u64 = 0x9120_2026_1224;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..2_000 {
            let len = (next() % 96) as usize;
            let raw: String = (0..len)
                .map(|_| alphabet[(next() as usize) % alphabet.len()])
                .collect();
            let parsed = parse_address_list(&raw);
            assert!(parsed.len() <= MAX_ADDRESSES_PER_FIELD, "{raw:?}");
            assert!(
                parsed.iter().all(|a| is_valid_email(&a.email)),
                "{raw:?} -> {parsed:?}"
            );
        }
    }

    /// Issue #912 follow-up: nested groups need depth tracking
    /// (a bool loses the first member of every inner group),
    /// and an unterminated '<' must resync at the next list
    /// separator instead of swallowing the rest of the field.
    /// The unterminated entry itself is still dropped whole:
    /// it is not trusted, only its neighbours are recovered.
    #[test]
    fn issue912_nested_groups_and_unterminated_angle_resync() {
        let cases: &[(&str, &[&str])] = &[
            // Nested groups: inner label is syntax, not data.
            (
                "Outer: Inner: a@x.com, b@y.com;, c@z.com;",
                &["a@x.com", "b@y.com", "c@z.com"],
            ),
            (
                "Outer: a@x.com, Inner: b@y.com, c@z.com;, d@w.com;",
                &["a@x.com", "b@y.com", "c@z.com", "d@w.com"],
            ),
            (
                "A: B: C: a@x.com;, b@y.com;, c@z.com;",
                &["a@x.com", "b@y.com", "c@z.com"],
            ),
            ("Outer: Inner:;, a@x.com;", &["a@x.com"]),
            (
                "x@w.com, Outer: Inner: a@x.com;;, y@v.com",
                &["x@w.com", "a@x.com", "y@v.com"],
            ),
            (
                "Outer: \"Inner, Ops\": a@x.com;, b@y.com;",
                &["a@x.com", "b@y.com"],
            ),
            (
                "Outer: Inner: Maya <maya@example.com>, sam@example.com;, lee@example.com;",
                &["maya@example.com", "sam@example.com", "lee@example.com"],
            ),
            // Missing outer ';' at end of field: members kept.
            ("Outer: Inner: a@x.com, b@y.com;", &["a@x.com", "b@y.com"]),
            // A colon after a real address is still not a group,
            // nested or not.
            ("Team: a@x.com: b@y.com;", &[]),
            ("Outer: Inner: a@x.com: b@y.com;;", &[]),
            // Unterminated '<': drop that entry, resync at the
            // comma/semicolon, keep everything after it.
            (
                "Maya <maya@example.com, sam@example.com, lee@example.com",
                &["sam@example.com", "lee@example.com"],
            ),
            ("<b@y.com, c@z.com, d@w.com", &["c@z.com", "d@w.com"]),
            ("Team: <a@x.com, b@y.com;, c@z.com", &["b@y.com", "c@z.com"]),
            ("<a@x.com, <b@y.com, c@z.com", &["c@z.com"]),
            ("<a@x.com, Team: b@y.com, c@z.com;", &["b@y.com", "c@z.com"]),
            (
                "Maya <maya@example.com; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Team: Maya <maya@example.com; sam@example.com",
                &["sam@example.com"],
            ),
            // No separator after the unterminated entry: still
            // dropped whole, completed neighbours kept.
            ("a@x.com, Maya <maya@example.com", &["a@x.com"]),
            // Commas that are data must not resync: quoted local
            // part inside angle brackets, domain literal.
            (
                "<\"a,b\"@example.com>, c@y.com",
                &["\"a,b\"@example.com", "c@y.com"],
            ),
            ("<a@[127.0.0.1]>, b@y.com", &["a@[127.0.0.1]", "b@y.com"]),
            // Obsolete route-addr is not a mailbox; the plain
            // neighbour after it survives.
            (
                "<@relay.example.com:user@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Seeded nesting depth: 1..=16 group levels around one
        // member, closed by that many semicolons.
        let mut state: u64 = 0x9120_2026_1341;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..64 {
            let depth = 1 + (next() % 16) as usize;
            let mut raw = String::new();
            for level in 0..depth {
                raw.push_str(&format!("G{level}: "));
            }
            raw.push_str("a@x.com, b@y.com");
            raw.push_str(&";".repeat(depth));
            raw.push_str(", c@z.com");
            assert_eq!(
                emails(&raw),
                ["a@x.com", "b@y.com", "c@z.com"],
                "depth {depth}: {raw:?}"
            );
        }
        // Seeded unterminated-angle placement: however many
        // completed entries precede it, the entries after the
        // resync comma survive and the broken one does not.
        for _ in 0..64 {
            let before = (next() % 5) as usize;
            let after = 1 + (next() % 5) as usize;
            let mut raw = String::new();
            let mut expected: Vec<String> = Vec::new();
            for i in 0..before {
                raw.push_str(&format!("pre{i}@example.com, "));
                expected.push(format!("pre{i}@example.com"));
            }
            raw.push_str("Broken <broken@example.com");
            for i in 0..after {
                raw.push_str(&format!(", post{i}@example.com"));
                expected.push(format!("post{i}@example.com"));
            }
            assert_eq!(emails(&raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: an escaped backslash inside a
    /// comment must not leave the next parenthesis escaped.
    /// The list scanner already gets this right; the single
    /// address path (`Address::parse`, used for From/Reply-To)
    /// strips comments separately and must agree: `(a\\)`
    /// closes, so the address after it parses, while `(a\\(b)`
    /// nests, so the address after it is still inside an
    /// unterminated comment and must not be extracted.
    #[test]
    fn issue912_comment_escaped_backslash_in_single_address() {
        let closed = Address::parse(r"(a\\) maya@example.com")
            .expect("comment with escaped backslash closes");
        assert_eq!(closed.email, "maya@example.com");
        let named = Address::parse(r"Maya (a\\) <maya@example.com>")
            .expect("comment with escaped backslash closes before angle-addr");
        assert_eq!(named.email, "maya@example.com");
        assert!(
            Address::parse(r"(a\\(b) evil@example.com").is_none(),
            "address inside unterminated nested comment must not be extracted"
        );
        // The list path already agrees; pin parity.
        assert_eq!(
            emails(r"(a\\) maya@example.com, sam@example.com"),
            ["maya@example.com", "sam@example.com"]
        );
        assert_eq!(emails(r"(a\\(b) evil@example.com"), Vec::<String>::new());
    }

    /// Issue #912 follow-up: `strip_mime_comments` (Content-Type /
    /// Content-Disposition params and transfer-encoding) must
    /// apply the same RFC 5322 quoted-pair rule as the address
    /// scanners fixed for #912. An escaped backslash inside a
    /// comment is data, so `(a\\)` closes and the params after
    /// it survive, while `(a\\(b)` nests and the params after
    /// it stay inside an unterminated comment and are dropped.
    /// An escaped paren `(a\))` still does not close early.
    #[test]
    fn issue912_mime_comment_escaped_backslash() {
        assert_eq!(
            strip_mime_comments(r"text/plain (a\\) ; charset=utf-8"),
            "text/plain   ; charset=utf-8"
        );
        let (main, params) = parse_content_type(r"text/plain (a\\) ; charset=utf-8");
        assert_eq!(main, "text/plain");
        assert_eq!(params, [("charset".to_string(), "utf-8".to_string())]);
        assert_eq!(normalize_transfer_encoding(Some(r"(a\\) base64")), "base64");

        assert_eq!(
            strip_mime_comments(r"text/plain (a\\(b); charset=evil"),
            "text/plain "
        );
        let (main, params) = parse_content_type(r"text/plain (a\\(b); charset=evil");
        assert_eq!(main, "text/plain");
        assert!(params.is_empty(), "params inside comment: {params:?}");
        assert_eq!(normalize_transfer_encoding(Some(r"(a\\(b) base64")), "");

        // Escaped paren remains data; the real close follows.
        let (main, params) = parse_content_type(r"text/plain (a\)) ; charset=utf-8");
        assert_eq!(main, "text/plain");
        assert_eq!(params, [("charset".to_string(), "utf-8".to_string())]);
    }

    /// Duplicate MIME parameters must not read first-wins:
    /// `boundary=AAA; boundary=BBB` (likewise `charset`,
    /// `filename`) names no value another reader would agree
    /// on — parsers that take the last copy split/decode/name
    /// differently, which is how an attachment hides from one
    /// reader and appears in another. Same refusal policy as
    /// duplicate singleton headers (`get_header`): the
    /// duplicated name is dropped whole, in either order, even
    /// when the copies agree. The one legitimate pairing,
    /// plain + RFC 2231 extended/continuation fallback, is
    /// not a duplicate: the extended form wins in either
    /// order. Two extended forms, or a repeated continuation
    /// segment, conflict and are refused.
    #[test]
    fn duplicate_mime_parameters_refused_not_first_wins() {
        let get = |raw: &str, name: &str| {
            let (_, params) = parse_content_type(raw);
            param(&params, name).map(str::to_string)
        };
        // Duplicate boundary/charset/filename: refused whole.
        assert_eq!(
            get("multipart/mixed; boundary=AAA; boundary=BBB", "boundary"),
            None
        );
        assert_eq!(
            get("multipart/mixed; boundary=BBB; boundary=AAA", "boundary"),
            None
        );
        assert_eq!(
            get("multipart/mixed; boundary=AAA; boundary=AAA", "boundary"),
            None
        );
        assert_eq!(
            get("text/plain; charset=utf-8; charset=iso-8859-1", "charset"),
            None
        );
        assert_eq!(
            get(
                "attachment; filename=safe.txt; filename=evil.exe",
                "filename"
            ),
            None
        );
        // Case-insensitive name, quoted or not: still duplicate.
        assert_eq!(
            get(
                "multipart/mixed; Boundary=\"AAA\"; boundary=BBB",
                "boundary"
            ),
            None
        );
        // Distinct parameters and single copies are unaffected.
        assert_eq!(
            get("multipart/mixed; boundary=AAA; charset=utf-8", "boundary"),
            Some("AAA".to_string())
        );
        assert_eq!(
            get("text/plain; charset=utf-8", "charset"),
            Some("utf-8".to_string())
        );
        // Plain + extended fallback: extended wins either order.
        assert_eq!(
            get(
                "attachment; filename=plain.txt; filename*=utf-8''%E2%82%AC.txt",
                "filename"
            ),
            Some("\u{20ac}.txt".to_string())
        );
        assert_eq!(
            get(
                "attachment; filename*=utf-8''%E2%82%AC.txt; filename=plain.txt",
                "filename"
            ),
            Some("\u{20ac}.txt".to_string())
        );
        // Plain + continuation fallback: continuation wins.
        assert_eq!(
            get(
                "attachment; filename=plain.txt; filename*0*=utf-8''%E2%82%AC; filename*1*=.txt",
                "filename"
            ),
            Some("\u{20ac}.txt".to_string())
        );
        // Repeated continuation segment, plain/encoded segment
        // clash, and single-extended vs continuation: refused.
        assert_eq!(
            get(
                "attachment; filename*0=a; filename*0=b; filename*1=.txt",
                "filename"
            ),
            None
        );
        assert_eq!(
            get(
                "attachment; filename*0=a; filename*0*=utf-8''b; filename*1=.txt",
                "filename"
            ),
            None
        );
        assert_eq!(
            get(
                "attachment; filename*=utf-8''a.txt; filename*0=b.txt",
                "filename"
            ),
            None
        );
        // End to end: a duplicated boundary splits nothing —
        // no fabricated parts/attachments from either copy.
        let raw = "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=AAA; boundary=BBB\r\n\r\n--AAA\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=x.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0=\r\n--AAA--\r\n";
        let parsed = parse_mime_message(raw);
        assert!(
            parsed.attachments.is_empty(),
            "duplicate boundary fabricated attachments: {:?}",
            parsed.attachments.len()
        );
    }

    /// Issue #912 follow-up: an unterminated domain literal
    /// must resync at the next list separator, exactly like an
    /// unterminated '<'. A comma/semicolon can never occur in
    /// a domain literal this crate accepts (`mailbox` refuses
    /// both in literal content), so one inside `@[...` proves
    /// the ']' never came: drop that entry, keep its
    /// neighbours, instead of swallowing the rest of the
    /// field. Brackets that are not a domain literal (a
    /// display-name tag like `[EXTERNAL]`) keep their current
    /// lenient reading.
    #[test]
    fn issue912_unterminated_domain_literal_resync() {
        let cases: &[(&str, &[&str])] = &[
            // Unterminated literal: drop it, keep what follows.
            ("a@[127.0.0.1, b@y.com", &["b@y.com"]),
            (
                "a@x.com, b@[IPv6:2001:db8::1, c@z.com",
                &["a@x.com", "c@z.com"],
            ),
            (
                "Maya <maya@[127.0.0.1, sam@example.com",
                &["sam@example.com"],
            ),
            ("a@[127.0.0.1; b@y.com", &["b@y.com"]),
            ("Team: a@[127.0.0.1; b@y.com;", &["b@y.com"]),
            // A comma inside a closed literal is still not a
            // mailbox this crate accepts; neighbours survive.
            ("a@[foo,bar], b@y.com", &["b@y.com"]),
            // No separator after the broken entry: dropped
            // whole, completed neighbours kept.
            ("a@x.com, b@[127.0.0.1", &["a@x.com"]),
            // Closed literals are unchanged.
            ("a@[127.0.0.1], b@y.com", &["a@[127.0.0.1]", "b@y.com"]),
            (
                "a@[IPv6:2001:db8::1], b@y.com",
                &["a@[IPv6:2001:db8::1]", "b@y.com"],
            ),
            // Display-name bracket tags are not domain
            // literals: a plain tag parses as before, and a
            // separator/paren inside a tag cannot swallow the
            // neighbours (that entry itself is refused for the
            // unquoted special in its display name, as before).
            (
                "[EXTERNAL] Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[Ops, Team] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[a;b] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[a(b] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a comment in an address list is
    /// CFWS, i.e. a token separator, exactly as
    /// `strip_address_comments` (single address) and
    /// `strip_mime_comments` already treat it: each replaces a
    /// closed comment with one space so tokens never join
    /// across it. The list scanner dropped the comment with
    /// nothing in its place, fabricating a mailbox no other
    /// reader agrees on (`maya@exam(comment)ple.com` became
    /// `maya@example.com`, which `Address::parse` refuses).
    /// Comments between whole tokens keep parsing as before.
    #[test]
    fn issue912_list_comment_never_joins_tokens() {
        let cases: &[(&str, &[&str])] = &[
            // Tokens joined across a comment: not a mailbox
            // this crate accepts; neighbours survive.
            (
                "maya@exam(comment)ple.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@(comment)example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya(comment)@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@exam(comment)ple.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // Comments between whole tokens are unchanged.
            (
                "(comment) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com (Maya), sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com(comment), sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya (the boss) <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // A comment before a domain literal still leaves
            // the literal recognised (and resyncable).
            (
                "maya@(comment)[127.0.0.1], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@[127.0.0.1] (literal), sam@example.com",
                &["maya@[127.0.0.1]", "sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Parity with the single-address path.
        assert!(Address::parse("maya@exam(comment)ple.com").is_none());
        // A display name is not joined across a comment either.
        let list = parse_address_list("Maya(comment)Chen <maya@example.com>");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name.as_deref(), Some("Maya Chen"));
    }

    /// Issue #912 follow-up: a `"` inside brackets is data,
    /// never the start of a quoted-string. Domain-literal
    /// content this crate accepts excludes `"` (`mailbox`
    /// refuses it), and a display-name tag (`[EXTERNAL]`) is
    /// bracket data, so a quote there cannot open a
    /// quoted-string another reader would agree on. The list
    /// scanner already treats `(`, `:`, `,` and `;` inside
    /// brackets as data, but a quote still toggled
    /// quoted-string state: one stray `"` in a literal or
    /// tag merged the rest of the field into a single
    /// unterminated entry and every later address was lost.
    /// The broken entry itself stays refused; its neighbours
    /// must survive, and real quoted-strings (which may
    /// carry brackets as data) are unchanged.
    #[test]
    fn issue912_quote_inside_brackets_is_data() {
        let cases: &[(&str, &[&str])] = &[
            // Stray quote in a domain literal: entry refused,
            // neighbours after ',' / ';' survive.
            ("a@[foo\"bar], b@y.com", &["b@y.com"]),
            ("a@[foo\"bar]; b@y.com", &["b@y.com"]),
            ("x@w.com, a@[foo\"bar], b@y.com", &["x@w.com", "b@y.com"]),
            (
                "Maya <maya@[foo\"bar]>, sam@example.com",
                &["sam@example.com"],
            ),
            // Stray quote in a display-name tag: same rule
            // (that entry is refused for the unquoted special
            // in its display name, as with a comma in a tag).
            (
                "[a\"b] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[a\"b\"c] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // Bracket tags and closed literals are unchanged.
            (
                "[EXTERNAL] Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            ("a@[127.0.0.1], b@y.com", &["a@[127.0.0.1]", "b@y.com"]),
            (
                "a@[IPv6:2001:db8::1], b@y.com",
                &["a@[IPv6:2001:db8::1]", "b@y.com"],
            ),
            // Real quoted-strings may carry brackets/commas as
            // data and still open and close normally.
            (
                "\"[Ops] Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"[a,b]\"@example.com, c@y.com",
                &["\"[a,b]\"@example.com", "c@y.com"],
            ),
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: an unterminated display-name tag
    /// must not swallow the rest of the field. A ','/';'
    /// inside a tag is tag data only while the tag is still
    /// the entry being read (`[Ops, Team] Maya <...>`); once
    /// a complete angle-addr has closed, the next separator
    /// ends that entry however the tag was left, exactly as
    /// an unterminated '<' or domain literal resyncs at a
    /// separator. The broken entry keeps whatever reading it
    /// already had (a lenient tag name parses, a comma in
    /// the name or trailing tag junk is refused); its
    /// neighbours must survive either way.
    #[test]
    fn issue912_unterminated_display_tag_resyncs_after_angle_addr() {
        let cases: &[(&str, &[&str])] = &[
            // Missing ']' before a complete angle-addr: the
            // separator after '>' still separates.
            (
                "[EXTERNAL Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com>; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "x@w.com, [EXTERNAL Maya <maya@example.com>, sam@example.com",
                &["x@w.com", "maya@example.com", "sam@example.com"],
            ),
            (
                "Team: [tag Maya <maya@example.com>, sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            // Broken entry refused as before, neighbour kept:
            // comma inside the would-be display name, and
            // trailing unterminated tag after the angle-addr.
            (
                "[Ops, Team <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com> [tag, sam@example.com",
                &["sam@example.com"],
            ),
            // A separator inside a tag that closes before
            // the angle-addr is still tag data, including in
            // an entry after a completed angle-addr entry.
            (
                "[Ops, Team] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com>, [Ops, Team] Bob <bob@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Closed tags and quoted brackets are unchanged.
            (
                "[EXTERNAL] Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"[Ops, Team] Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // No separator after the broken entry: the
            // unterminated tail is still not trusted, and
            // completed neighbours are kept.
            ("[EXTERNAL Maya <maya@example.com>", &[]),
            (
                "sam@example.com, [EXTERNAL Maya <maya@example.com>",
                &["sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: the unterminated-tag resync
    /// above only fires after a closed angle-addr. The same
    /// tag after a bare mailbox (`maya@example.com
    /// [EXTERNAL, sam@example.com`) still swallows the rest
    /// of the field: the ','/';' is treated as tag data,
    /// the bracket never closes, and the whole tail --
    /// valid neighbours included -- is dropped. A separator
    /// inside a tag that follows a complete mailbox token
    /// must end that entry instead: the broken entry keeps
    /// its existing reading (a trailing tag after a bare
    /// mailbox is refused, closed or not), and its
    /// neighbours survive. A separator inside a tag before
    /// any mailbox (a display-name tag) is still tag data.
    #[test]
    fn issue912_unterminated_tag_after_bare_mailbox_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Missing ']' after a bare mailbox: the separator
            // inside the tag still separates.
            (
                "maya@example.com [EXTERNAL, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "x@w.com, maya@example.com [EXTERNAL, sam@example.com, lee@example.com",
                &["x@w.com", "sam@example.com", "lee@example.com"],
            ),
            (
                "Team: maya@example.com [tag; sam@example.com; lee@example.com",
                &["sam@example.com", "lee@example.com"],
            ),
            // Domain-literal and quoted-local bare mailboxes
            // are complete mailbox tokens too.
            (
                "maya@[127.0.0.1] [tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"a,b\"@example.com [tag, sam@example.com",
                &["sam@example.com"],
            ),
            // A closed tag before the mailbox does not matter;
            // the mailbox token before the open tag does.
            (
                "[EXTERNAL] maya@example.com [tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Closed tags after a bare mailbox keep their
            // existing reading: that entry is refused, its
            // neighbours survive either way.
            (
                "maya@example.com [Ops, Team], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [tag], sam@example.com",
                &["sam@example.com"],
            ),
            // A separator inside a tag before any mailbox is
            // still tag data, including in the entry after a
            // resync (the resync state must reset).
            (
                "[Ops, Team] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya Chen [Ops, Team] <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [tag, [Ops, Team] Bob <bob@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // No separator after the broken entry: the
            // unterminated tail is still not trusted, and
            // completed neighbours are kept.
            ("maya@example.com [EXTERNAL", &[]),
            (
                "sam@example.com, maya@example.com [EXTERNAL",
                &["sam@example.com"],
            ),
            // Plain bare mailboxes and closed tags are
            // unchanged.
            (
                "maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL] Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: an unterminated comment or quote
    /// opened after a complete entry must not swallow the
    /// rest of the field. Unlike an unterminated '<' or tag,
    /// a ','/';' inside a comment/quote can be legitimate
    /// data, so resync is only sound once the comment/quote
    /// is known never to close: addresses inside a closed
    /// comment/quote are data and must never be extracted.
    /// The broken entry keeps its existing reading (a bare
    /// mailbox before a comment parses, as with a closed
    /// comment; trailing comment/quote material after an
    /// angle-addr, or a quote after a bare mailbox, is
    /// refused, as closed); its neighbours survive. With no
    /// complete entry before the opener, or no separator
    /// inside the unterminated tail, the tail stays
    /// untrusted exactly as the corpus above pins.
    #[test]
    fn issue912_unterminated_comment_or_quote_after_complete_entry_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Unterminated comment after a bare mailbox: the
            // mailbox and the neighbours after the separator
            // inside the comment all survive.
            (
                "maya@example.com (tag, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com (tag; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "x@w.com, maya@example.com (tag, sam@example.com, lee@example.com",
                &[
                    "x@w.com",
                    "maya@example.com",
                    "sam@example.com",
                    "lee@example.com",
                ],
            ),
            (
                "Team: maya@example.com (tag; sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@[127.0.0.1] (tag, sam@example.com",
                &["maya@[127.0.0.1]", "sam@example.com"],
            ),
            (
                "\"a,b\"@example.com (tag, sam@example.com",
                &["\"a,b\"@example.com", "sam@example.com"],
            ),
            // A second unterminated comment in the recovered
            // tail resyncs the same way.
            (
                "maya@example.com (tag, sam@example.com (note, lee@example.com",
                &["maya@example.com", "sam@example.com", "lee@example.com"],
            ),
            // Trailing comment/quote after an angle-addr and
            // a quote after a bare mailbox keep their closed
            // reading: that entry is refused, neighbours kept.
            (
                "Maya <maya@example.com> (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com> \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com \"tag; sam@example.com",
                &["sam@example.com"],
            ),
            // Junk before the mailbox: entry refused as
            // closed, neighbour recovered.
            (
                "Maya maya@example.com (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Closed comment/quote data is never extracted,
            // however address-shaped it is.
            (
                "maya@example.com (see sam@example.com, lee@example.com), bob@example.com",
                &["maya@example.com", "bob@example.com"],
            ),
            (
                "maya@example.com \"tag, sam@example.com\", bob@example.com",
                &["bob@example.com"],
            ),
            (
                "maya@example.com (tag (inner, sam@example.com), lee@example.com), bob@example.com",
                &["maya@example.com", "bob@example.com"],
            ),
            // Escaped separators are data; an escaped
            // backslash does not escape the separator after it.
            (
                r"maya@example.com (tag\, still, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r"maya@example.com (tag\\, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (r"maya@example.com (tag\, sam@example.com", &[]),
            (r#"maya@example.com "tag\, sam@example.com"#, &[]),
            (
                r#"maya@example.com "tag\\, sam@example.com"#,
                &["sam@example.com"],
            ),
            // A separator inside a nested comment is nested
            // data; one at the outer level resyncs.
            ("maya@example.com (tag (inner, sam@example.com", &[]),
            (
                "maya@example.com (tag (inner) , sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // No complete entry before the opener: the
            // unterminated tail stays untrusted (corpus rule).
            ("(tag, sam@example.com", &[]),
            ("Maya (tag, sam@example.com", &[]),
            ("\"tag, sam@example.com", &[]),
            ("Maya \"tag, sam@example.com", &[]),
            // No separator inside the tail: dropped whole.
            ("maya@example.com (tag", &[]),
            ("maya@example.com \"tag", &[]),
            // A closed comment/quote must not leave a stale
            // resync point for a later unterminated tail.
            (
                "maya@example.com (tag), (unterminated, sam@example.com",
                &["maya@example.com"],
            ),
            (
                "maya@example.com \"tag\", \"unterminated, sam@example.com",
                &[],
            ),
            // Plain entries and closed comments are unchanged.
            (
                "maya@example.com (Maya), sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Seeded placement: however many completed entries
        // precede it, the entries after the separator inside
        // the unterminated comment survive.
        let mut state: u64 = 0x9120_2026_1811;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..64 {
            let before = (next() % 5) as usize;
            let after = 1 + (next() % 5) as usize;
            let mut raw = String::new();
            let mut expected: Vec<String> = Vec::new();
            for i in 0..before {
                raw.push_str(&format!("pre{i}@example.com, "));
                expected.push(format!("pre{i}@example.com"));
            }
            raw.push_str("maya@example.com (tag");
            expected.push("maya@example.com".to_string());
            for i in 0..after {
                raw.push_str(&format!(", post{i}@example.com"));
                expected.push(format!("post{i}@example.com"));
            }
            assert_eq!(emails(&raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a complete bare mailbox followed
    /// by closed trailing material (a display tag and/or a
    /// quoted string) is still a complete entry, so an
    /// unterminated comment/quote/tag opened after that
    /// material must resync and keep its neighbours, exactly
    /// as one opened directly after the mailbox does. The
    /// broken entry keeps its closed reading (trailing tag /
    /// quoted material after a bare mailbox is refused); a
    /// quoted local part containing a space is a complete
    /// mailbox too. With no complete mailbox before the
    /// trailing material, the unterminated tail stays
    /// untrusted exactly as the corpus above pins.
    #[test]
    fn issue912_complete_entry_before_trailing_constructs_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Closed trailing tag / quoted string, then an
            // unterminated comment or quote: entry refused as
            // closed, neighbours recovered.
            (
                "maya@example.com [EXTERNAL] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL] \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com \"Maya Chen\" (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@[127.0.0.1] [EXTERNAL] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [[Ops] Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL] \"tag\" (note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r#"maya@example.com "ta\"g" (tag, sam@example.com"#,
                &["sam@example.com"],
            ),
            // Closed trailing material, then an unterminated
            // display tag: same resync as a tag opened
            // directly after the mailbox.
            (
                "maya@example.com \"tag\" [Ops, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL] \"tag\" [Ops, sam@example.com",
                &["sam@example.com"],
            ),
            // A quoted local part containing a space is a
            // complete mailbox: it parses before a comment,
            // and a tag after it resyncs.
            (
                "\"a b\"@example.com (tag, sam@example.com",
                &["\"a b\"@example.com", "sam@example.com"],
            ),
            (
                "\"a b\"@example.com [Ops, sam@example.com",
                &["sam@example.com"],
            ),
            // No complete mailbox before the trailing
            // material: the unterminated tail stays untrusted.
            ("Maya [EXTERNAL] (tag, sam@example.com", &[]),
            ("\"Maya Chen\" (tag, sam@example.com", &[]),
            ("[EXTERNAL] (tag, sam@example.com", &[]),
            // Closed comment data is never extracted, and a
            // closed comment after trailing material is
            // unchanged.
            (
                "maya@example.com [EXTERNAL] (see sam@example.com, lee@example.com), bob@example.com",
                &["bob@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL] (tag), sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [EXTERNAL], sam@example.com",
                &["sam@example.com"],
            ),
            // No separator inside the unterminated tail:
            // dropped whole.
            ("maya@example.com [EXTERNAL] (tag", &[]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Seeded placement: whichever closed trailing
        // construct follows the mailbox, the entries after
        // the separator inside the unterminated comment
        // survive and the broken entry stays refused.
        let trailing = ["[EXTERNAL]", "\"tag\"", "[EXTERNAL] \"tag\""];
        let mut state: u64 = 0x9120_2026_1841;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..64 {
            let before = (next() % 5) as usize;
            let after = 1 + (next() % 5) as usize;
            let tag = trailing[(next() % trailing.len() as u64) as usize];
            let mut raw = String::new();
            let mut expected: Vec<String> = Vec::new();
            for i in 0..before {
                raw.push_str(&format!("pre{i}@example.com, "));
                expected.push(format!("pre{i}@example.com"));
            }
            raw.push_str(&format!("maya@example.com {tag} (note"));
            for i in 0..after {
                raw.push_str(&format!(", post{i}@example.com"));
                expected.push(format!("post{i}@example.com"));
            }
            assert_eq!(emails(&raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a closed trailing display tag
    /// whose quoted, escaped, or parenthesised content
    /// contains a bracket character is still closed trailing
    /// material after a complete bare mailbox, so an
    /// unterminated comment/quote opened after it must resync
    /// and keep its neighbours, exactly as after a plain tag.
    /// The broken entry keeps its closed reading (refused);
    /// with no complete mailbox before the tag, the
    /// unterminated tail stays untrusted.
    #[test]
    fn issue912_trailing_tag_with_bracket_content_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // ']' inside quotes / parens / an escape in the tag.
            (
                "maya@example.com [Ops \"x]y\"] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops (x]y)] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"maya@example.com [Ops \] Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Same tag, then an unterminated quote instead.
            (
                "maya@example.com [Ops \"x]y\"] \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Bracket content in a tag after other trailing
            // material, and before other trailing material.
            (
                "maya@example.com \"tag\" [Ops \"x]y\"] (note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops \"x]y\"] \"tag\" (note, sam@example.com",
                &["sam@example.com"],
            ),
            // '[' inside quotes in the tag: already resyncs
            // via the tag path, pinned so it stays that way.
            (
                "maya@example.com [Ops \"x[y\"] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // An unbalanced quote in the tag still counts as
            // closed trailing material, as before.
            (
                "maya@example.com [Ops \"x] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // No complete mailbox before the tag: untrusted.
            ("Maya [Ops \"x]y\"] (tag, sam@example.com", &[]),
            ("[Ops \"x]y\"] (tag, sam@example.com", &[]),
            // Closed comment data after such a tag is never
            // extracted.
            (
                "maya@example.com [Ops \"x]y\"] (see sam@example.com, lee@example.com), bob@example.com",
                &["bob@example.com"],
            ),
            // No separator inside the unterminated tail:
            // dropped whole.
            ("maya@example.com [Ops \"x]y\"] (tag", &[]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Seeded placement: whichever bracket-bearing tag
        // follows the mailbox, the entries after the
        // separator inside the unterminated comment survive
        // and the broken entry stays refused.
        let trailing = ["[Ops \"x]y\"]", "[Ops (x]y)]", r"[Ops \] Team]"];
        let mut state: u64 = 0x9120_2026_1911;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..64 {
            let before = (next() % 5) as usize;
            let after = 1 + (next() % 5) as usize;
            let tag = trailing[(next() % trailing.len() as u64) as usize];
            let mut raw = String::new();
            let mut expected: Vec<String> = Vec::new();
            for i in 0..before {
                raw.push_str(&format!("pre{i}@example.com, "));
                expected.push(format!("pre{i}@example.com"));
            }
            raw.push_str(&format!("maya@example.com {tag} (note"));
            for i in 0..after {
                raw.push_str(&format!(", post{i}@example.com"));
                expected.push(format!("post{i}@example.com"));
            }
            assert_eq!(emails(&raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a separator inside a *closed*
    /// trailing display tag after a bare mailbox is tag data,
    /// not a list separator. Splitting there discards the
    /// entry's completeness, so an unterminated comment,
    /// quote, or tag opened after the closed tag then
    /// swallows its neighbours. The broken entry keeps its
    /// closed reading (trailing tag after a bare mailbox, or
    /// after an angle-addr, is refused); neighbours survive.
    /// A tag that never closes still resyncs at its first
    /// separator, and with no complete entry before the tag
    /// the unterminated tail stays untrusted.
    #[test]
    fn issue912_closed_trailing_tag_with_separator_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Closed tag containing a separator, then an
            // unterminated comment or quote.
            (
                "maya@example.com [Ops, Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops; Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops, Team] \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "x@w.com, maya@example.com [Ops, Team] (tag, sam@example.com, lee@example.com",
                &["x@w.com", "sam@example.com", "lee@example.com"],
            ),
            // Nested closed tag, and a closed tag after an
            // angle-addr.
            (
                "maya@example.com [Ops, [Team, Core]] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com> [Ops, Team] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Closed separator tag, then an unterminated tag.
            (
                "maya@example.com [Ops, Team] [note, sam@example.com",
                &["sam@example.com"],
            ),
            // The tag never closes: resync at its first
            // separator, exactly as before.
            (
                "maya@example.com [Ops, sam@example.com, lee@example.com",
                &["sam@example.com", "lee@example.com"],
            ),
            (
                "maya@example.com [Ops; sam@example.com; lee@example.com",
                &["sam@example.com", "lee@example.com"],
            ),
            (
                "maya@example.com [tag, [Ops, Team] Bob <bob@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // An unterminated tag before a closed angle-addr
            // keeps that entry's reading at the separator.
            (
                "[EXTERNAL Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Closed tag with a separator and a plain
            // neighbour is unchanged; closed comment data
            // after it is never extracted.
            (
                "maya@example.com [Ops, Team], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com [Ops, Team] (see sam@example.com, lee@example.com), bob@example.com",
                &["bob@example.com"],
            ),
            // No complete entry before the tag: untrusted.
            ("Maya [Ops, Team] (tag, sam@example.com", &[]),
            ("[Ops, Team] (tag, sam@example.com", &[]),
            // No separator inside the unterminated tail:
            // dropped whole.
            ("maya@example.com [Ops, Team] (tag", &[]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Seeded placement: whichever separator the closed
        // trailing tag contains, the entries after the
        // separator inside the unterminated comment survive
        // and the broken entry stays refused.
        let trailing = ["[Ops, Team]", "[Ops; Team]", "[Ops, [Team, Core]]"];
        let mut state: u64 = 0x9120_2026_2041;
        let mut next = move || foundation::checksum::xorshift64_next(&mut state);
        for _ in 0..64 {
            let before = (next() % 5) as usize;
            let after = 1 + (next() % 5) as usize;
            let tag = trailing[(next() % trailing.len() as u64) as usize];
            let mut raw = String::new();
            let mut expected: Vec<String> = Vec::new();
            for i in 0..before {
                raw.push_str(&format!("pre{i}@example.com, "));
                expected.push(format!("pre{i}@example.com"));
            }
            raw.push_str(&format!("maya@example.com {tag} (note"));
            for i in 0..after {
                raw.push_str(&format!(", post{i}@example.com"));
                expected.push(format!("post{i}@example.com"));
            }
            assert_eq!(emails(&raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a comment, quote, or display tag
    /// opened inside an unclosed angle-addr, after a complete
    /// mailbox whose '>' never arrives, must not swallow the
    /// neighbours after it. The broken entry itself stays
    /// dropped whole (its '>' is missing, so it is not
    /// trusted); only the entries after the first separator
    /// inside the unterminated tail are recovered. A mailbox
    /// that is not yet complete before the opener earns no
    /// resync point, and closed comment/quote/tag data inside
    /// the angle-addr is never extracted.
    #[test]
    fn issue912_unterminated_tail_inside_angle_addr_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Comment / quote / tag openers inside the
            // unclosed angle-addr.
            (
                "Maya <maya@example.com (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com [Ops, sam@example.com",
                &["sam@example.com"],
            ),
            // A closed tag inside the angle-addr does not
            // make the mailbox incomplete again.
            (
                "Maya <maya@example.com [Ops] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // ';' separators resync the same way.
            (
                "Maya <maya@example.com (tag; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com \"tag; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com [Ops; sam@example.com",
                &["sam@example.com"],
            ),
            // Neighbours before and after survive.
            (
                "lee@example.com, Maya <maya@example.com (tag, sam@example.com, bob@example.com",
                &["lee@example.com", "sam@example.com", "bob@example.com"],
            ),
            // No display name, quoted local part, and domain
            // literal are all complete mailboxes after '<'.
            (
                "<maya@example.com (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <\"a b\"@example.com (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@[127.0.0.1] (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Group member: the group ';' and what follows
            // the resync separator both survive.
            (
                "Team: Maya <maya@example.com (tag, sam@example.com;",
                &["sam@example.com"],
            ),
            (
                "Team: Maya <maya@example.com (tag, sam@example.com;, lee@example.com",
                &["sam@example.com", "lee@example.com"],
            ),
            // Closed comment inside the angle-addr is
            // unchanged: the entry parses, the comment data
            // is not extracted, the neighbour survives.
            (
                "Maya <maya@example.com (tag, sam@example.com)>, bob@example.com",
                &["maya@example.com", "bob@example.com"],
            ),
            // Closed quote / tag inside the angle-addr
            // harvest no phantom address from their data.
            (
                "Maya <maya@example.com \"tag, sam@example.com\">, bob@example.com",
                &["bob@example.com"],
            ),
            (
                "Maya <maya@example.com [Ops, sam@example.com]>, bob@example.com",
                &["bob@example.com"],
            ),
            // Incomplete mailbox before the opener: no
            // resync point, the tail stays untrusted.
            ("Maya <maya@example (tag, sam@example.com", &[]),
            ("Maya <maya@example \"tag, sam@example.com", &[]),
            ("Maya <maya@example [Ops, sam@example.com", &[]),
            // No separator inside the unterminated tail:
            // dropped whole, completed neighbours kept.
            ("Maya <maya@example.com (tag", &[]),
            (
                "lee@example.com, Maya <maya@example.com (tag",
                &["lee@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }
    /// Issue #912 follow-up: a display tag opened before a
    /// bare mailbox and never closed
    /// (`[EXTERNAL maya@example.com, sam@example.com`) must
    /// not swallow the neighbours after its first separator.
    /// The angle-addr spelling already resyncs
    /// (`[EXTERNAL Maya <maya@example.com>, ...`); the bare
    /// spelling lost the whole field. The broken entry
    /// itself keeps its closed reading (a tag-wrapped bare
    /// mailbox is refused, closed or not); only the entries
    /// after the separator are recovered. A tag that closes
    /// makes its separators tag data again, and a mailbox
    /// that is not yet complete before the separator earns
    /// no resync point.
    #[test]
    fn issue912_unterminated_tag_before_bare_mailbox_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Bare mailbox inside the unterminated tag.
            (
                "[EXTERNAL maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL maya@example.com; sam@example.com",
                &["sam@example.com"],
            ),
            // Display name and nested tag before the mailbox.
            (
                "[EXTERNAL Maya maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[[EXTERNAL] maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            // Quoted local part and domain literal are
            // complete mailboxes inside the tag.
            (
                "[EXTERNAL \"a b\"@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL maya@[127.0.0.1], sam@example.com",
                &["sam@example.com"],
            ),
            // Neighbours before and after survive; an
            // angle-addr neighbour in the tail parses whole.
            (
                "lee@example.com, [EXTERNAL maya@example.com, sam@example.com, bob@example.com",
                &["lee@example.com", "sam@example.com", "bob@example.com"],
            ),
            (
                "[EXTERNAL maya@example.com, Bob <bob@example.com>, sam@example.com",
                &["bob@example.com", "sam@example.com"],
            ),
            // Group member: the group ';' inside the tag is
            // the resync separator.
            (
                "Team: [EXTERNAL maya@example.com; sam@example.com;",
                &["sam@example.com"],
            ),
            // A separator before the mailbox completes is
            // tag data; the first separator after it resyncs.
            (
                "[EXTERNAL Maya, maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            // The tag closes: its separators were tag data,
            // never extracted, and the entry stays refused.
            ("[EXTERNAL maya@example.com, sam@example.com]", &[]),
            (
                "[EXTERNAL maya@example.com], sam@example.com",
                &["sam@example.com"],
            ),
            // Incomplete mailbox before the separator: no
            // resync point, the tail stays untrusted.
            ("[EXTERNAL maya@example, sam@example.com", &[]),
            ("[EXTERNAL maya, sam@example.com", &[]),
            // No separator inside the unterminated tag:
            // dropped whole, completed neighbours kept.
            ("[EXTERNAL maya@example.com", &[]),
            (
                "lee@example.com, [EXTERNAL maya@example.com",
                &["lee@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }
    /// Issue #912 follow-up: tag words after a bare mailbox
    /// inside an unterminated tag, and comment material
    /// attached directly to that mailbox, must not swallow
    /// neighbours after the first separator. The broken
    /// entry itself stays refused; only neighbours recover.
    #[test]
    fn issue912_unterminated_tag_words_after_bare_mailbox_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Tag words after the bare mailbox inside the
            // unterminated tag: comment-shaped, plain, and
            // closed-comment spellings.
            ("[EXTERNAL maya@example.com (note, sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL maya@example.com (note; sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL maya@example.com note, sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL maya@example.com (note) , sam@example.com", &["sam@example.com"]),
            // Quote-shaped words: may already pass on base via
            // entry_is_complete's cut-at-quote fallback; pinned
            // either way.
            ("[EXTERNAL maya@example.com \"note, sam@example.com", &["sam@example.com"]),
            // Display name before and words after the mailbox;
            // quoted local part and domain literal with words.
            ("[EXTERNAL Maya maya@example.com note, sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL \"a b\"@example.com note, sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL maya@[127.0.0.1] note, sam@example.com", &["sam@example.com"]),
            // Neighbours before and after survive; an angle-addr
            // neighbour in the tail parses whole.
            (
                "lee@example.com, [EXTERNAL maya@example.com note, sam@example.com, bob@example.com",
                &["lee@example.com", "sam@example.com", "bob@example.com"],
            ),
            (
                "[EXTERNAL maya@example.com note, Bob <bob@example.com>, sam@example.com",
                &["bob@example.com", "sam@example.com"],
            ),
            // Group member: the group ';' inside the tag is the
            // resync separator.
            ("Team: [EXTERNAL maya@example.com note; sam@example.com;", &["sam@example.com"]),
            // A separator before the mailbox completes is tag
            // data; the first separator after it (words and all)
            // resyncs.
            ("[EXTERNAL Maya, maya@example.com note, sam@example.com", &["sam@example.com"]),
            // The tag closes: its separators were tag data, never
            // extracted, and the entry stays refused.
            ("[EXTERNAL maya@example.com note, sam@example.com]", &[]),
            ("[EXTERNAL maya@example.com note], sam@example.com", &["sam@example.com"]),
            // Incomplete mailbox before the words: no resync
            // point, the tail stays untrusted.
            ("[EXTERNAL maya@example note, sam@example.com", &[]),
            ("[EXTERNAL maya note, sam@example.com", &[]),
            // No separator inside the unterminated tag: dropped
            // whole, completed neighbours kept.
            ("[EXTERNAL maya@example.com note", &[]),
            (
                "lee@example.com, [EXTERNAL maya@example.com note",
                &["lee@example.com"],
            ),
            // Comment attached directly to the mailbox, closed
            // and unterminated: no whitespace token is the mailbox.
            ("[EXTERNAL maya@example.com(note), sam@example.com", &["sam@example.com"]),
            ("[EXTERNAL maya@example.com(note, sam@example.com", &["sam@example.com"]),
            // Guards: attached comment on an incomplete mailbox
            // earns no resync; a tag that closes stays refused.
            ("[EXTERNAL maya@example(note), sam@example.com", &[]),
            ("[EXTERNAL maya@example.com(note), sam@example.com]", &[]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }
    /// Issue #912 follow-up: an unterminated angle-addr inside
    /// an unterminated tag, including comment, quoted, and
    /// bracket material attached directly to the angle
    /// mailbox, must not swallow neighbours after the first
    /// separator. The broken entry itself stays refused; a
    /// tag or angle that later closes makes its separators
    /// data again.
    #[test]
    fn issue912_unterminated_angle_inside_unterminated_tag_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Unterminated angle-addr inside the unterminated
            // tag, with and without tag words after the mailbox:
            // the '<' depth must not block the deferred recording.
            ("[EXTERNAL Maya <maya@example.com, sam@example.com", &["sam@example.com"]),
            (
                "[EXTERNAL Maya <maya@example.com note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com note; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@[127.0.0.1] note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <\"a b\"@example.com note, sam@example.com",
                &["sam@example.com"],
            ),
            // Neighbours before and after survive; an angle-addr
            // neighbour in the tail parses whole; group member.
            (
                "lee@example.com, [EXTERNAL Maya <maya@example.com note, sam@example.com, bob@example.com",
                &["lee@example.com", "sam@example.com", "bob@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com note, Bob <bob@example.com>, sam@example.com",
                &["bob@example.com", "sam@example.com"],
            ),
            (
                "Team: [EXTERNAL Maya <maya@example.com note; sam@example.com;",
                &["sam@example.com"],
            ),
            // Guards: incomplete mailbox in the angle earns no
            // resync; the tag closing clears the recording; the
            // angle closing after the separator makes it angle
            // data (only the later neighbour is recovered); no
            // separator drops the entry whole.
            ("[EXTERNAL Maya <maya@example note, sam@example.com", &[]),
            ("[EXTERNAL Maya <maya@example.com note, sam@example.com]", &[]),
            (
                "[EXTERNAL Maya <maya@example.com, sam@example.com>, lee@example.com",
                &["lee@example.com"],
            ),
            ("[EXTERNAL Maya <maya@example.com note", &[]),
            // Comment attached directly to the angle mailbox,
            // closed and unterminated, and on a domain literal:
            // neither the '<' stripping nor the '(' stripping
            // alone leaves a valid candidate; composed they do.
            (
                "[EXTERNAL Maya <maya@example.com(note), sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com(note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@[127.0.0.1](note), sam@example.com",
                &["sam@example.com"],
            ),
            // Quoted local part with attached comment: may
            // already pass under the quoted-prefix check;
            // pinned either way.
            (
                "[EXTERNAL Maya <\"a b\"@example.com(note), sam@example.com",
                &["sam@example.com"],
            ),
            // Guards: incomplete mailbox earns no resync; the
            // tag closing clears the recording; the angle
            // closing after the separator makes it angle data.
            ("[EXTERNAL Maya <maya@example(note), sam@example.com", &[]),
            ("[EXTERNAL Maya <maya@example.com(note), sam@example.com]", &[]),
            (
                "[EXTERNAL Maya <maya@example.com(note), sam@example.com>, lee@example.com",
                &["lee@example.com"],
            ),
            // Quoted material attached directly to the angle
            // mailbox, closed and unterminated, and on a domain
            // literal and a quoted local part: the cut-at-quote
            // fallback that covers the bare spelling leaves a
            // '<'-carrying token here, and neither the '<'
            // stripping nor a '(' stripping leaves a valid
            // candidate; stripping at the quote does.
            (
                "[EXTERNAL Maya <maya@example.com\"note\", sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com\"note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@[127.0.0.1]\"note\", sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <\"a b\"@example.com\"note\", sam@example.com",
                &["sam@example.com"],
            ),
            // Guards: incomplete mailbox earns no resync; the
            // tag closing clears the recording; the angle
            // closing after the separator makes it angle data;
            // the bare attached-quote spelling already resyncs
            // on base via the cut-at-quote fallback.
            ("[EXTERNAL Maya <maya@example\"note\", sam@example.com", &[]),
            ("[EXTERNAL Maya <maya@example.com\"note\", sam@example.com]", &[]),
            (
                "[EXTERNAL Maya <maya@example.com\"note\", sam@example.com>, lee@example.com",
                &["lee@example.com"],
            ),
            ("[EXTERNAL maya@example.com\"note\", sam@example.com", &["sam@example.com"]),
            // Bracket material attached directly to the angle
            // mailbox, closed and unterminated, and on a domain
            // literal and a quoted local part: the attached '['
            // sets tag_after_mailbox (the entry read complete
            // via the '<' branch), which the depth>0 resync
            // excludes, and neither the '<' stripping nor a
            // '('/quote stripping leaves a valid candidate;
            // stripping at the bracket does.
            (
                "[EXTERNAL Maya <maya@example.com[note], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@example.com[note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya@[127.0.0.1][note], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <\"a b\"@example.com[note], sam@example.com",
                &["sam@example.com"],
            ),
            // Guards: incomplete mailbox earns no resync; the
            // tag closing clears the recording; the angle
            // closing after the separator makes it angle data;
            // the bare attached-bracket spelling already
            // resyncs on base via tag_after_mailbox at depth 0.
            ("[EXTERNAL Maya <maya@example[note], sam@example.com", &[]),
            ("[EXTERNAL Maya <maya@example.com[note], sam@example.com]", &[]),
            (
                "[EXTERNAL Maya <maya@example.com[note], sam@example.com>, lee@example.com",
                &["lee@example.com"],
            ),
            ("[EXTERNAL maya@example.com[note], sam@example.com", &["sam@example.com"]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: words after a complete mailbox
    /// token (`maya@example.com note`) make the entry itself
    /// refused, but they do not make a following unterminated
    /// comment/quote trusted: the same entry with an
    /// unterminated display tag (`maya@example.com note
    /// [tag, ...`) already resyncs at the separator and
    /// recovers its neighbours, and with a closed comment
    /// the separator after it is a list separator. An
    /// unterminated comment/quote opened after such an entry
    /// (bare, in an unterminated angle-addr, or after a
    /// closed display tag) must resync the same way instead
    /// of swallowing the rest of the field. The broken entry
    /// itself stays refused; a comment/quote that closes
    /// keeps its separators as data, and with no complete
    /// mailbox token before the words the tail stays
    /// untrusted.
    #[test]
    fn issue912_unterminated_comment_or_quote_after_mailbox_words_resyncs() {
        let cases: &[(&str, &[&str])] = &[
            // Words after a bare mailbox, then an unterminated
            // comment or quote: entry refused as closed,
            // neighbours recovered.
            (
                "maya@example.com note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com note \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "lee@example.com, maya@example.com note (tag, sam@example.com, bob@example.com",
                &["lee@example.com", "sam@example.com", "bob@example.com"],
            ),
            (
                "Bob <bob@example.com>, maya@example.com note \"tag, sam@example.com",
                &["bob@example.com", "sam@example.com"],
            ),
            // Nested comment / escaped quote inside the
            // unterminated tail: resync at the outer separator.
            (
                "maya@example.com note (nested (inner), sam@example.com",
                &["sam@example.com"],
            ),
            (
                r#"maya@example.com note "ta\"g, sam@example.com"#,
                &["sam@example.com"],
            ),
            // Words after the mailbox inside an unterminated
            // angle-addr, and after a closed display tag.
            (
                "Maya <maya@example.com note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya@example.com note \"tag; sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL] maya@example.com note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Domain-literal and quoted-local mailboxes, and
            // comment material attached to the mailbox, are
            // complete mailbox tokens too.
            (
                "maya@[127.0.0.1] note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"a b\"@example.com note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <\"a b\"@example.com note \"tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com(note)note (tag, sam@example.com",
                &["sam@example.com"],
            ),
            // Group member: ';' is the resync separator.
            (
                "Team: maya@example.com note (tag; sam@example.com;",
                &["sam@example.com"],
            ),
            // Pins: the spellings that already resync, and a
            // plain separator after the words.
            (
                "maya@example.com (tag, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com note [tag, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com note (tag), sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@example.com note, sam@example.com",
                &["sam@example.com"],
            ),
            // Guards: a comment/quote that closes keeps its
            // separators as data, never extracted.
            ("maya@example.com note (tag, sam@example.com)", &[]),
            ("maya@example.com note \"tag, sam@example.com\"", &[]),
            // Guards: no complete mailbox token before the
            // words earns no resync; no separator drops the
            // tail whole.
            ("maya@example note (tag, sam@example.com", &[]),
            ("note (tag, sam@example.com", &[]),
            ("\"maya@example.com\" note (tag, sam@example.com", &[]),
            ("maya@example.com note (tag", &[]),
        ];
        let failures: Vec<(&str, Vec<String>, &[&str])> = cases
            .iter()
            .filter_map(|(raw, expected)| {
                let got = emails(raw);
                (got != *expected).then_some((*raw, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
    }

    /// Issue #912 follow-up: a display tag beside a quoted
    /// phrase. `[EXTERNAL] Maya <...>` already parses (the
    /// tag rides in the display name) and `"Chen, Maya"
    /// <...>` already parses, but the combination
    /// `[EXTERNAL] "Chen, Maya" <...>` -- the spelling
    /// external-mail banners actually produce next to a
    /// quoted name -- was refused, losing that entry. The
    /// same held for a group label: `Team:` and
    /// `"Team, Ops":` parse, `[EXTERNAL] Team:` and
    /// `[EXTERNAL] "Team, Ops":` did not, losing the first
    /// member. A display name / group label is an RFC 5322
    /// phrase (atoms and quoted-strings); the tag is the
    /// same bracket material this parser already accepts
    /// beside an atom phrase, so phrase words may mix
    /// atoms, quoted-strings, and bracket tags. Guards: a
    /// phrase with no angle-addr is still not a mailbox, a
    /// trailing tag after `>` is still refused, an
    /// unterminated tag/quote keeps its existing reading,
    /// and a label carrying a real address or angle-addr
    /// is still data, never a group.
    #[test]
    fn issue912_display_tag_beside_quoted_phrase_parses() {
        let cases: &[(&str, &[&str])] = &[
            // Tag before/after/between quoted-name words.
            (
                "[EXTERNAL] \"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Chen, Maya\" [EXTERNAL] <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL][Ops] \"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya [EXTERNAL] \"Chen\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL] \"Chen \\\"Maya\\\"\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL] \"\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Phrase of mixed atom/quoted words (RFC 5322
            // display-name is a phrase, not one word).
            (
                "\"Chen\" \"Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Chen\" Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya \"Chen\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Neighbours and group membership survive.
            (
                "lee@example.com, [EXTERNAL] \"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["lee@example.com", "maya@example.com", "sam@example.com"],
            ),
            (
                "Team: [EXTERNAL] \"Chen, Maya\" <maya@example.com>; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Tag beside a group label, quoted or not.
            (
                "[EXTERNAL] Team: maya@example.com, sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Team [Ops]: maya@example.com, sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "[EXTERNAL] \"Team, Ops\": maya@example.com; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Team, Ops\" [EXTERNAL]: maya@example.com; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Team\" Ops: maya@example.com; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "lee@example.com, [EXTERNAL] Team: maya@example.com; sam@example.com",
                &["lee@example.com", "maya@example.com", "sam@example.com"],
            ),
            // Pins: the spellings that already parse.
            (
                "[EXTERNAL] Maya <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Team, Ops\": maya@example.com; sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Guards: phrase without angle-addr is not a
            // mailbox; trailing tag after `>` refused;
            // unterminated tag/quote keep existing readings.
            (
                "[EXTERNAL] \"Chen, Maya\" maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"Chen, Maya\" <maya@example.com> [EXTERNAL], sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL \"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL] \"Chen, Maya <maya@example.com>, sam@example.com",
                &[],
            ),
            // Guards: a label carrying a real address or an
            // angle-addr, or an unbalanced bracket, is data,
            // never a group label.
            ("a@x.com: b@y.com;", &[]),
            (
                "[EXTERNAL] a@x.com: maya@example.com; sam@example.com",
                &["sam@example.com"],
            ),
            ("\"Team, Ops\" <maya@example.com>: sam@example.com;", &[]),
            (
                "Team]: maya@example.com; sam@example.com",
                &["sam@example.com"],
            ),
        ];
        let failures: Vec<(&str, Vec<String>, &[&str])> = cases
            .iter()
            .filter_map(|(raw, expected)| {
                let got = emails(raw);
                (got != *expected).then_some((*raw, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
        // The tag rides in the display name, as it already
        // does beside an atom name; quoted words unescape
        // and join as phrase words.
        let tagged = Address::parse("[EXTERNAL] \"Chen, Maya\" <maya@example.com>").unwrap();
        assert_eq!(tagged.name.as_deref(), Some("[EXTERNAL] Chen, Maya"));
        let phrase = Address::parse("\"Chen\" \"Maya\" <maya@example.com>").unwrap();
        assert_eq!(phrase.name.as_deref(), Some("Chen Maya"));
    }

    /// Issue #912 follow-up: RFC 2047 encoded-words in an
    /// address phrase must be decoded after the address
    /// syntax is parsed, not before. Decoding the whole
    /// header first turns decoded specials into list syntax:
    /// a name encoding `Chen, Maya` split at the decoded
    /// comma (losing half the name), `Müller; José` and
    /// `Ops: Team` were refused for the decoded `;`/`:` in
    /// the phrase, and a name encoding `<evil@example.com>`
    /// lost the real mailbox entirely. An encoded-word is
    /// one phrase word on the wire (its payload carries no
    /// raw specials), so parse first and decode the display
    /// name afterwards: decoded specials are name data,
    /// never separators, group labels, or mailboxes.
    /// Guards: plain encoded names, a tag beside an encoded
    /// name, malformed encoded-words staying literal, and
    /// encoded material inside a comment keep their
    /// existing readings.
    #[test]
    fn issue912_encoded_word_name_decoded_after_address_parse() {
        // (field, header value, [(email, display name)])
        let cases: &[(&str, &str, &[(&str, &str)])] = &[
            // Decoded comma/semicolon/colon are name data.
            (
                "To",
                "=?UTF-8?Q?Chen=2C_Maya?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            (
                "To",
                "[EXTERNAL] =?UTF-8?Q?Chen=2C_Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "[EXTERNAL] Chen, Maya"),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "From",
                "=?UTF-8?Q?M=C3=BCller=3B_Jos=C3=A9?= <jose@example.com>",
                &[("jose@example.com", "Müller; José")],
            ),
            (
                "Cc",
                "=?UTF-8?Q?Ops=3A_Team?= <ops@example.com>, sam@example.com",
                &[("ops@example.com", "Ops: Team"), ("sam@example.com", "")],
            ),
            // B-encoding and adjacent encoded-words (the
            // separator between them is dropped, RFC 2047),
            // including across a folded header line.
            (
                "To",
                "=?UTF-8?B?Q2hlbiwgTWF5YQ==?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=2C?= =?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=2C?=\r\n\t=?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            // Hostile decoded material fabricates nothing:
            // no extra mailbox, no header line; the real
            // mailbox keeps the decoded text as its name.
            (
                "From",
                "=?UTF-8?Q?=3Cevil=40example.com=3E?= <maya@example.com>",
                &[("maya@example.com", "<evil@example.com>")],
            ),
            (
                "To",
                "=?UTF-8?Q?Maya=2C_evil=40example.com?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "Maya, evil@example.com"),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "From",
                "=?UTF-8?Q?Maya=0D=0ABcc=3A_evil=40example.com?= <maya@example.com>",
                &[("maya@example.com", "Maya Bcc: evil@example.com")],
            ),
            // Pins: plain encoded name, encoded tag beside a
            // quoted phrase, encoded word beside a quoted
            // phrase, malformed encoded-word stays literal,
            // encoded material in a comment stays dropped.
            (
                "From",
                "=?UTF-8?Q?Maya_Chen?= <maya@example.com>",
                &[("maya@example.com", "Maya Chen")],
            ),
            (
                "To",
                "=?UTF-8?Q?=5BEXTERNAL=5D?= \"Chen, Maya\" <maya@example.com>",
                &[("maya@example.com", "[EXTERNAL] Chen, Maya")],
            ),
            (
                "Cc",
                "=?UTF-8?Q?Chen?= \"Maya, Dr.\" <maya@example.com>",
                &[("maya@example.com", "Chen Maya, Dr.")],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=ZZ?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "=?UTF-8?Q?Chen=ZZ?="),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "To",
                "(=?UTF-8?Q?note=2C_x?=) maya@example.com, sam@example.com",
                &[("maya@example.com", ""), ("sam@example.com", "")],
            ),
        ];
        let failures: Vec<(&str, &str, Vec<(String, String)>, &[(&str, &str)])> = cases
            .iter()
            .filter_map(|(field, value, expected)| {
                let parsed = parse_mime_message(&format!("{field}: {value}\r\n\r\nbody\r\n"));
                let got: Vec<(String, String)> = match *field {
                    "From" => parsed.from.into_iter().collect(),
                    "Cc" => parsed.cc,
                    _ => parsed.to,
                }
                .into_iter()
                .map(|a| (a.email, a.name.unwrap_or_default()))
                .collect();
                let expected_owned: Vec<(String, String)> = expected
                    .iter()
                    .map(|(email, name)| (email.to_string(), name.to_string()))
                    .collect();
                (got != expected_owned).then_some((*field, *value, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
    }

    /// Issue #912 follow-up: RFC 2047 section 5 says an
    /// encoded-word MUST NOT appear within a quoted-string,
    /// so `"=?UTF-8?Q?Maya_Chen?="` is a display name whose
    /// literal text is that string, not `Maya Chen`.
    /// Decoding the whole unquoted phrase (the previous
    /// slice) erased the quoted/atom distinction and
    /// displayed a name no compliant reader would show --
    /// a sender could quote an encoded-word naming someone
    /// else beside their own mailbox and be displayed as
    /// that person here while other readers show the raw
    /// text. Decode only atom phrase words; quoted words
    /// stay literal. Pins: unquoted encoded-words still
    /// decode (adjacent ones still join without the
    /// separator), an encoded word beside a plain quoted
    /// phrase still decodes, and a plain quoted phrase is
    /// unchanged.
    #[test]
    fn issue912_encoded_word_inside_quoted_string_stays_literal() {
        // (field, header value, [(email, display name)])
        let cases: &[(&str, &str, &[(&str, &str)])] = &[
            (
                "From",
                "\"=?UTF-8?Q?Maya_Chen?=\" <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Maya_Chen?=")],
            ),
            (
                "To",
                "\"=?UTF-8?Q?Chen=2C_Maya?=\" <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "=?UTF-8?Q?Chen=2C_Maya?="),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "From",
                "\"=?UTF-8?B?Q2hlbiwgTWF5YQ==?=\" <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?B?Q2hlbiwgTWF5YQ==?=")],
            ),
            // Only the quoted word stays literal; the atom
            // encoded-word beside it still decodes.
            (
                "Cc",
                "=?UTF-8?Q?Chen?= \"=?UTF-8?Q?Maya?=\" <maya@example.com>",
                &[("maya@example.com", "Chen =?UTF-8?Q?Maya?=")],
            ),
            (
                "To",
                "\"Chen, =?UTF-8?Q?Maya?=\" <maya@example.com>",
                &[("maya@example.com", "Chen, =?UTF-8?Q?Maya?=")],
            ),
            (
                "To",
                "[EXTERNAL] \"=?UTF-8?Q?Maya?=\" <maya@example.com>",
                &[("maya@example.com", "[EXTERNAL] =?UTF-8?Q?Maya?=")],
            ),
            // Two quoted encoded-words are two literal
            // words: the separator between them is kept,
            // unlike adjacent atom encoded-words.
            (
                "To",
                "\"=?UTF-8?Q?Chen?=\" \"=?UTF-8?Q?Maya?=\" <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Chen?= =?UTF-8?Q?Maya?=")],
            ),
            // A quoted-pair inside the quoted-string is
            // unescaped, but the result is still literal.
            (
                "From",
                "\"=?UTF-8?Q?Chen\\=2C_Maya?=\" <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Chen=2C_Maya?=")],
            ),
            // Pins: atom encoded-words decode, adjacent
            // atom encoded-words join without a space, and
            // plain quoted phrases are unchanged.
            (
                "From",
                "=?UTF-8?Q?Maya_Chen?= <maya@example.com>",
                &[("maya@example.com", "Maya Chen")],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=2C?= =?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            (
                "Cc",
                "=?UTF-8?Q?Chen?= \"Maya, Dr.\" <maya@example.com>",
                &[("maya@example.com", "Chen Maya, Dr.")],
            ),
            (
                "To",
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
        ];
        let failures: Vec<(&str, &str, Vec<(String, String)>, &[(&str, &str)])> = cases
            .iter()
            .filter_map(|(field, value, expected)| {
                let parsed = parse_mime_message(&format!("{field}: {value}\r\n\r\nbody\r\n"));
                let got: Vec<(String, String)> = match *field {
                    "From" => parsed.from.into_iter().collect(),
                    "Cc" => parsed.cc,
                    _ => parsed.to,
                }
                .into_iter()
                .map(|a| (a.email, a.name.unwrap_or_default()))
                .collect();
                let expected_owned: Vec<(String, String)> = expected
                    .iter()
                    .map(|(email, name)| (email.to_string(), name.to_string()))
                    .collect();
                (got != expected_owned).then_some((*field, *value, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
    }

    /// Issue #912 follow-up: RFC 2047 section 5 says an
    /// encoded-word within a phrase MUST be separated from
    /// any adjacent word, text, or special by
    /// linear-white-space, and the phrase grammar is
    /// `1*(encoded-word / word)` -- an encoded-word is a
    /// whole phrase word, never a substring of one. So
    /// `Maya=?UTF-8?Q?_Chen?=` is one literal atom word,
    /// not `Maya Chen`, and two encoded-words glued with
    /// no separator are literal too. Decoding the joined
    /// atom run as unstructured text (the previous slice)
    /// decoded those substrings anyway, displaying a name
    /// no compliant reader would show -- the same spoofing
    /// gap as the quoted-string case, one spelling over.
    /// Decode only an atom word that is exactly one
    /// encoded-word; glued material stays literal. Pins:
    /// a separated encoded-word still decodes, adjacent
    /// separated encoded-words still join without the
    /// separator, and a malformed encoded-word beside a
    /// valid one keeps both its literal text and the
    /// separator between them.
    #[test]
    fn issue912_encoded_word_glued_to_phrase_word_stays_literal() {
        // (field, header value, [(email, display name)])
        let cases: &[(&str, &str, &[(&str, &str)])] = &[
            // Glued prefix / suffix text: one literal word.
            (
                "From",
                "Maya=?UTF-8?Q?_Chen?= <maya@example.com>",
                &[("maya@example.com", "Maya=?UTF-8?Q?_Chen?=")],
            ),
            (
                "From",
                "=?UTF-8?Q?Maya_?=Chen <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Maya_?=Chen")],
            ),
            (
                "To",
                "Dr.=?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "Dr.=?UTF-8?Q?_Maya?="),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "To",
                "=?UTF-8?Q?Maya?=. <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "=?UTF-8?Q?Maya?=."),
                    ("sam@example.com", ""),
                ],
            ),
            // Two encoded-words with no separator between
            // them are not a pair of phrase words.
            (
                "From",
                "=?UTF-8?Q?Chen?==?UTF-8?Q?Maya?= <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Chen?==?UTF-8?Q?Maya?=")],
            ),
            // Glued inside a bracket display tag, and
            // B-encoding glued to a prefix.
            (
                "To",
                "[=?UTF-8?Q?EXTERNAL?=] Maya <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "[=?UTF-8?Q?EXTERNAL?=] Maya"),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "From",
                "x=?UTF-8?B?TWF5YQ==?= <maya@example.com>",
                &[("maya@example.com", "x=?UTF-8?B?TWF5YQ==?=")],
            ),
            // Neighbours and group membership survive; a
            // glued word beside a quoted phrase stays
            // literal while the quoted word reads normally.
            (
                "To",
                "Team: Maya=?UTF-8?Q?_Chen?= <maya@example.com>, sam@example.com; lee@example.com",
                &[
                    ("maya@example.com", "Maya=?UTF-8?Q?_Chen?="),
                    ("sam@example.com", ""),
                    ("lee@example.com", ""),
                ],
            ),
            (
                "Cc",
                "Maya=?UTF-8?Q?_Chen?= \"Dr.\" <maya@example.com>",
                &[("maya@example.com", "Maya=?UTF-8?Q?_Chen?= Dr.")],
            ),
            // Pins: separated encoded-words decode, adjacent
            // separated ones join without the separator, a
            // tag beside a separated encoded-word is kept,
            // and a malformed encoded-word beside a valid
            // one stays literal with its separator.
            (
                "From",
                "=?UTF-8?Q?Maya_Chen?= <maya@example.com>",
                &[("maya@example.com", "Maya Chen")],
            ),
            (
                "To",
                "Maya =?UTF-8?Q?Chen?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Maya Chen"), ("sam@example.com", "")],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=2C?= =?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[("maya@example.com", "Chen, Maya"), ("sam@example.com", "")],
            ),
            (
                "To",
                "[EXTERNAL] =?UTF-8?Q?Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "[EXTERNAL] Maya"),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen=ZZ?= =?UTF-8?Q?Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "=?UTF-8?Q?Chen=ZZ?= Maya"),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "To",
                "=?UTF-8?Q?Chen?= =?UTF-8?Q?Maya=ZZ?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", "Chen =?UTF-8?Q?Maya=ZZ?="),
                    ("sam@example.com", ""),
                ],
            ),
            (
                "From",
                "\"=?UTF-8?Q?Maya_Chen?=\" <maya@example.com>",
                &[("maya@example.com", "=?UTF-8?Q?Maya_Chen?=")],
            ),
        ];
        let failures: Vec<(&str, &str, Vec<(String, String)>, &[(&str, &str)])> = cases
            .iter()
            .filter_map(|(field, value, expected)| {
                let parsed = parse_mime_message(&format!("{field}: {value}\r\n\r\nbody\r\n"));
                let got: Vec<(String, String)> = match *field {
                    "From" => parsed.from.into_iter().collect(),
                    "Cc" => parsed.cc,
                    _ => parsed.to,
                }
                .into_iter()
                .map(|a| (a.email, a.name.unwrap_or_default()))
                .collect();
                let expected_owned: Vec<(String, String)> = expected
                    .iter()
                    .map(|(email, name)| (email.to_string(), name.to_string()))
                    .collect();
                (got != expected_owned).then_some((*field, *value, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
    }

    /// Issue #912 follow-up: CFWS around the `@` of an
    /// addr-spec is RFC 5322 grammar, not damage: dot-atom,
    /// quoted-string, and domain-literal all carry optional
    /// CFWS, so `maya @ example.com`,
    /// `maya (note) @ (note) example.com`, and
    /// `"a b" @ [127.0.0.1]` are one mailbox each, stored
    /// in the usual spaceless form. Dropping them lost a
    /// real mailbox (and, inside an unterminated display
    /// tag, its neighbours too, because the completeness
    /// check only recognised a one-token mailbox). Only
    /// whitespace directly beside the `@` (outside any
    /// quoted-string) is CFWS: a space inside the local
    /// part or domain, around a dot, or a second `@` is
    /// still refused, a comment inside a token still
    /// never joins it (`maya@exam(note)ple.com`), and a
    /// comment glued directly to the `@` keeps the
    /// refusal pinned by
    /// `issue912_list_comment_never_joins_tokens`.
    #[test]
    fn issue912_cfws_around_at_sign_parses() {
        let cases: &[(&str, &[&str])] = &[
            // Bare, angle-addr, group member, neighbours.
            ("maya @ example.com", &["maya@example.com"]),
            (
                "maya@example.com, sam @ example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya Chen <maya @ example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Team: maya @ example.com, sam@example.com;",
                &["maya@example.com", "sam@example.com"],
            ),
            ("maya\t@\texample.com", &["maya@example.com"]),
            ("maya @example.com", &["maya@example.com"]),
            ("maya@ example.com", &["maya@example.com"]),
            // A comment separated by whitespace is CFWS
            // on either side of `@`; one glued directly
            // to the `@` keeps its pinned refusal.
            (
                "maya (note) @ (note) example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya(note)@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@(note)example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya <maya (note) @ example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // Quoted local part and domain literal carry
            // CFWS the same way; `@` inside the quotes is
            // data and is never touched.
            (
                "\"a b\" @ example.com, sam@example.com",
                &["\"a b\"@example.com", "sam@example.com"],
            ),
            (
                "\"a @ b\" @ example.com, sam@example.com",
                &["\"a @ b\"@example.com", "sam@example.com"],
            ),
            (
                "maya @ [127.0.0.1], sam@example.com",
                &["maya@[127.0.0.1]", "sam@example.com"],
            ),
            (
                "\"a b\" @ [127.0.0.1], sam@example.com",
                &["\"a b\"@[127.0.0.1]", "sam@example.com"],
            ),
            // Unterminated trailing material after a CFWS
            // mailbox resyncs like after any complete entry:
            // the mailbox (or its neighbours) survive.
            (
                "maya @ example.com (unterminated, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya @ example.com [EXTERNAL, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL maya @ example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL maya @ example.com note, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL Maya <maya @ example.com note, sam@example.com",
                &["sam@example.com"],
            ),
            // Pins: the spaceless spellings are unchanged.
            (
                "maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"a @ b\"@example.com, sam@example.com",
                &["\"a @ b\"@example.com", "sam@example.com"],
            ),
            // Guards: whitespace anywhere else is not CFWS
            // around `@`, so these stay refused and only
            // the neighbour survives.
            ("maya @ exam ple.com, sam@example.com", &["sam@example.com"]),
            (
                "maya chen @ example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya . chen @ example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya @ example . com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya @ @ example.com, sam@example.com",
                &["sam@example.com"],
            ),
            ("@ example.com, sam@example.com", &["sam@example.com"]),
            ("maya @, sam@example.com", &["sam@example.com"]),
            (
                "maya @ example.com extra, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya maya @ example.com, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "maya@exam(note)ple.com, sam@example.com",
                &["sam@example.com"],
            ),
            ("maya @ example.com\r\nBcc: evil@example.com", &[]),
        ];
        let failures: Vec<(&str, Vec<String>, &[&str])> = cases
            .iter()
            .filter_map(|(raw, expected)| {
                let got = emails(raw);
                (got != *expected).then_some((*raw, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
        // Single-address path agrees, name intact, and the
        // stored mailbox is the spaceless form `full()`
        // renders and reparses.
        let named = Address::parse("Maya Chen <maya @ example.com>").unwrap();
        assert_eq!(named.name.as_deref(), Some("Maya Chen"));
        assert_eq!(named.email, "maya@example.com");
        assert_eq!(named.full(), "Maya Chen <maya@example.com>");
        assert_eq!(
            Address::parse("maya (note) @ example.com").unwrap().email,
            "maya@example.com"
        );
        // `is_valid_email` stays the strict stored-form
        // check; CFWS is address syntax, not a mailbox.
        assert!(!is_valid_email("maya @ example.com"));
    }

    /// Issue #912 follow-up: specials inside a well-formed
    /// RFC 2047 encoded-word are encoded-text data, not
    /// address-list syntax. Encoded-text is printable ASCII
    /// other than '?' or SPACE, so a Q payload may carry a
    /// raw ',', ';', ':', '<', '>', '(', ')' or '"' (other
    /// readers decode `=?UTF-8?Q?Chen,_Maya?=` as the name
    /// "Chen, Maya"). The list scanner, comment stripper,
    /// angle scan, and phrase parser all treated those
    /// bytes as syntax: a comma/colon/semicolon mangled
    /// the name to the fragment after it, '<' lost the
    /// entry to the unterminated-angle resync, and '(' or
    /// '"' opened a comment/quote that never closed and
    /// swallowed every neighbour. A malformed lookalike
    /// (bad encoding letter, bad Q escape, space in the
    /// payload, no terminator, over the 75-char limit) is
    /// not an encoded-word: it earns no protection, its
    /// separators stay syntax, and neighbours still
    /// survive. Glued material and quoted encoded-words
    /// keep their pinned literal/refused readings.
    #[test]
    fn issue912_encoded_word_specials_are_data_not_list_syntax() {
        let cases: &[(&str, &[(&str, Option<&str>)])] = &[
            (
                "=?UTF-8?Q?Chen,_Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Chen, Maya")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Ops:_Team?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Ops: Team")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Chen;_Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Chen; Maya")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Maya<Chen?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya<Chen")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Maya>Chen?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya>Chen")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Maya_(Chen?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya (Chen")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Maya_(Ops)?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya (Ops)")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Maya_\"Chen?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya \"Chen")),
                    ("sam@example.com", None),
                ],
            ),
            // Beside atom words, in a group, as a group
            // label, and adjacent encoded-words still join
            // without the separator between them.
            (
                "Maya =?UTF-8?Q?Chen,_Ops?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Maya Chen, Ops")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "Team: =?UTF-8?Q?Chen,_Maya?= <maya@example.com>, sam@example.com;",
                &[
                    ("maya@example.com", Some("Chen, Maya")),
                    ("sam@example.com", None),
                ],
            ),
            (
                "=?UTF-8?Q?Team,_Ops?= : maya@example.com, sam@example.com;",
                &[("maya@example.com", None), ("sam@example.com", None)],
            ),
            (
                "=?UTF-8?Q?Chen,?= =?UTF-8?Q?_Maya?= <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("Chen, Maya")),
                    ("sam@example.com", None),
                ],
            ),
            // Quoted encoded-word stays literal, specials
            // and all (pinned by the quoted-string rule).
            (
                "\"=?UTF-8?Q?Chen,_Maya?=\" <maya@example.com>, sam@example.com",
                &[
                    ("maya@example.com", Some("=?UTF-8?Q?Chen,_Maya?=")),
                    ("sam@example.com", None),
                ],
            ),
            // Glued to a phrase word on either side: not a
            // separated encoded-word, and the unquoted
            // comma makes the phrase invalid, so the entry
            // is refused and only the neighbour survives.
            (
                "Maya=?UTF-8?Q?Chen,_Ops?= <maya@example.com>, sam@example.com",
                &[("sam@example.com", None)],
            ),
            (
                "=?UTF-8?Q?Chen,_Maya?=Chen <maya@example.com>, sam@example.com",
                &[("sam@example.com", None)],
            ),
        ];
        let failures: Vec<(&str, Vec<(String, Option<String>)>)> = cases
            .iter()
            .filter_map(|(raw, expected)| {
                let got: Vec<(String, Option<String>)> = parse_address_list(raw)
                    .into_iter()
                    .map(|a| (a.email, a.name))
                    .collect();
                let expected: Vec<(String, Option<String>)> = expected
                    .iter()
                    .map(|(email, name)| (email.to_string(), name.map(str::to_string)))
                    .collect();
                (got != expected).then_some((*raw, got))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
        // Malformed lookalikes earn no protection: their
        // separators stay list syntax and neighbours
        // survive either way.
        for raw in [
            "=?UTF-8?X?Chen,_Maya?= <maya@example.com>, sam@example.com",
            "=?UTF-8?Q?Chen,_Maya=ZZ?= <maya@example.com>, sam@example.com",
            "=?UTF-8?Q?Chen, Maya?= <maya@example.com>, sam@example.com",
            "=?UTF-8?Q?Chen,_Maya <maya@example.com>, sam@example.com",
            "=?UTF-8/?Q?Chen,_Maya?= <maya@example.com>, sam@example.com",
        ] {
            assert_eq!(
                emails(raw),
                ["maya@example.com", "sam@example.com"],
                "input {raw:?}"
            );
        }
        // Over the RFC 2047 75-char encoded-word limit:
        // not an encoded-word, same neighbour survival.
        let overlong = format!(
            "=?UTF-8?Q?{},{}?= <maya@example.com>, sam@example.com",
            "a".repeat(40),
            "b".repeat(40)
        );
        assert_eq!(emails(&overlong), ["maya@example.com", "sam@example.com"]);
        // Single-address path agrees, and the decoded
        // comma name renders quoted so it reparses whole.
        let named = Address::parse("=?UTF-8?Q?Chen,_Maya?= <maya@example.com>").unwrap();
        assert_eq!(named.name.as_deref(), Some("Chen, Maya"));
        assert_eq!(named.full(), "\"Chen, Maya\" <maya@example.com>");
        assert_eq!(
            Address::parse("=?UTF-8?Q?Maya_(Chen?= <maya@example.com>")
                .unwrap()
                .name
                .as_deref(),
            Some("Maya (Chen")
        );
        assert_eq!(
            Address::parse("=?UTF-8?Q?Ops:_Team?= <maya@example.com>")
                .unwrap()
                .name
                .as_deref(),
            Some("Ops: Team")
        );
    }

    /// Issue #912 follow-up: an unquoted `@` or `\\` in a
    /// display-name atom word is not phrase syntax (RFC 5322
    /// atext excludes both; a backslash only escapes inside a
    /// quoted-string or comment). Reading
    /// `ceo@example.com <attacker@evil.com>` as a mailbox
    /// whose display name is the CEO's address is a spoof no
    /// compliant reader agrees on, and the group-label
    /// reading already refuses both characters for exactly
    /// this reason. The entry is refused, neighbours in the
    /// list survive, and the spellings that legitimately
    /// carry an `@` in a name -- a quoted-string and an
    /// encoded-word -- stay literal/decoded name data.
    #[test]
    fn issue912_unquoted_at_or_backslash_in_display_name_refused() {
        let refused: &[(&str, &[&str])] = &[
            (
                "ceo@example.com <attacker@evil.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya @ Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"Maya\Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"Maya\ <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL@corp] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Team: ceo@example.com <attacker@evil.com>, sam@example.com;",
                &["sam@example.com"],
            ),
        ];
        for (raw, expected) in refused {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        assert!(Address::parse("ceo@example.com <attacker@evil.com>").is_none());
        assert!(Address::parse(r"Maya\Chen <maya@example.com>").is_none());
        // Quoted and encoded spellings carry the same text as
        // name data, exactly as before.
        let quoted = Address::parse("\"ceo@example.com\" <attacker@evil.com>")
            .expect("quoted display name is literal name data");
        assert_eq!(quoted.name.as_deref(), Some("ceo@example.com"));
        assert_eq!(quoted.email, "attacker@evil.com");
        let encoded = Address::parse("=?UTF-8?Q?ceo=40example.com?= <attacker@evil.com>")
            .expect("encoded-word display name decodes after address parse");
        assert_eq!(encoded.name.as_deref(), Some("ceo@example.com"));
        assert_eq!(encoded.email, "attacker@evil.com");
        // Ordinary atom punctuation and bracket tags still parse.
        for (raw, name) in [
            ("[EXTERNAL] Maya <maya@example.com>", "[EXTERNAL] Maya"),
            ("Dr. Maya Chen <maya@example.com>", "Dr. Maya Chen"),
            ("Maya O'Brien <maya@example.com>", "Maya O'Brien"),
            ("Maya-Chen <maya@example.com>", "Maya-Chen"),
        ] {
            let parsed = Address::parse(raw).expect(raw);
            assert_eq!(parsed.name.as_deref(), Some(name), "input {raw:?}");
            assert_eq!(parsed.email, "maya@example.com", "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: a raw control character in a
    /// display-name phrase is not phrase syntax. RFC 5322
    /// atom text and quoted-string qtext are printable
    /// ASCII (plus FWS space/tab and the crate's existing
    /// non-ASCII name leniency); CR, LF, NUL, DEL, VT, FF,
    /// and ESC appear in neither. The header layer already
    /// splits a field on bare CR/LF and only rejoins a
    /// folding line that starts with space/tab, a group
    /// label already refuses controls, and a mailbox
    /// refuses them anywhere -- but the display phrase
    /// accepted them and let sanitizing collapse them to
    /// a space, so `"Maya\r\nBcc: evil@example.com"
    /// <maya@example.com>` and `Maya\r\nChen
    /// <maya@example.com>` read here as one named mailbox
    /// where every other reader sees a header boundary
    /// or invalid text. That is the header-injection
    /// shape the corpus already refuses after a bare
    /// mailbox (`a@x.com\r\nBcc: evil@x.com`), one
    /// spelling over. The entry is refused, neighbours
    /// survive, and the legitimate spellings stay: tab
    /// as phrase whitespace (atom separator and inside a
    /// quoted-string, where it is FWS), a quoted comma, a
    /// non-ASCII name, and an encoded-word whose decoded
    /// CRLF is name data sanitized after decoding (its
    /// wire spelling carries no raw control).
    #[test]
    fn issue912_control_in_display_name_phrase_refused() {
        let cases: &[(&str, &[&str])] = &[
            // Raw CRLF / CR / LF in an atom phrase, a
            // quoted phrase, a bracket tag, and a group
            // member: refused, neighbour survives.
            (
                "Maya\r\nChen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya\nChen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya\rChen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"Maya\r\nBcc: evil@example.com\" <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "[EXTERNAL\r\n] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Team: Maya\r\nChen <maya@example.com>, sam@example.com;",
                &["sam@example.com"],
            ),
            // Other controls are not atom/qtext either:
            // NUL, DEL, VT, FF, ESC, including a
            // quoted-pair escaping one (a quoted-pair is
            // backslash plus VCHAR/WSP, never a control).
            (
                "Maya\u{0}Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya\u{7f}Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya\u{b}Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "Maya\u{c}Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"Maya\\\u{1b}[31mChen\" <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "\"Maya\\\r\nChen\" <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // Pins: tab is phrase whitespace, a quoted
            // comma and a non-ASCII name still parse, and
            // a control in a group label keeps its
            // existing refusal.
            (
                "Maya\tChen <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Maya\tChen\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "José Müller <jose@example.com>, sam@example.com",
                &["jose@example.com", "sam@example.com"],
            ),
            (
                "Te\r\nam: maya@example.com, sam@example.com;",
                &["sam@example.com"],
            ),
        ];
        let failures: Vec<(&str, Vec<String>, &[&str])> = cases
            .iter()
            .filter_map(|(raw, expected)| {
                let got = emails(raw);
                (got != *expected).then_some((*raw, got, *expected))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {} seed cases failed: {failures:?}",
            failures.len(),
            cases.len()
        );
        // Single-address path agrees.
        assert!(Address::parse("Maya\r\nChen <maya@example.com>").is_none());
        assert!(Address::parse("\"Maya\r\nBcc: evil@example.com\" <maya@example.com>").is_none());
        assert!(Address::parse("Maya\u{0}Chen <maya@example.com>").is_none());
        // Tab-separated and tab-in-quotes names keep
        // their reading, sanitized to one space.
        for raw in [
            "Maya\tChen <maya@example.com>",
            "\"Maya\tChen\" <maya@example.com>",
        ] {
            let parsed = Address::parse(raw).expect(raw);
            assert_eq!(parsed.name.as_deref(), Some("Maya Chen"), "input {raw:?}");
            assert_eq!(parsed.email, "maya@example.com", "input {raw:?}");
        }
        // Decoded controls are name data, not raw
        // controls: the encoded-word spelling parses and
        // sanitizing keeps the CRLF out of the name.
        let decoded = Address::parse("=?UTF-8?Q?Maya=0D=0AChen?= <maya@example.com>")
            .expect("encoded-word name decodes after address parse");
        assert_eq!(decoded.name.as_deref(), Some("Maya Chen"));
        assert_eq!(decoded.email, "maya@example.com");
    }

    /// Issue #912 follow-up: a duplicated singleton header
    /// is not a header another reader would agree on.
    /// RFC 5322 allows at most one `From`, `Reply-To`,
    /// `To`, `Cc`, `Subject`, `Date`, and `Message-ID`
    /// (and MIME at most one `Content-Type` per part), but
    /// `get_header` read first-wins, so which sender,
    /// recipient list, subject, or body type a message
    /// had depended on which copy a reader happened to
    /// pick -- the classic duplicate-header spoof, where
    /// one parser authenticates/displays the first `From`
    /// and another acts on the second. The duplicated
    /// field is now refused whole (neither copy trusted,
    /// in either order, even when the copies agree),
    /// while the raw headers stay in `headers` as
    /// evidence, unrelated singletons still parse, and
    /// legitimately repeatable headers
    /// (`Autocrypt-Gossip`, `Received`) keep every copy.
    #[test]
    fn issue912_duplicate_singleton_headers_refused_not_first_wins() {
        // The shared accessor itself: exactly one copy
        // reads, zero or two-plus refuse, and the name
        // match is over parse_headers' lowercased names,
        // so case variants of one field still collide.
        let (headers, _) = parse_headers(
            "From: ceo@example.com\r\nFROM: attacker@evil.com\r\n\
             Reply-To: help@example.com\r\nSubject: hi\r\n\r\nbody",
        );
        assert_eq!(get_header(&headers, "from"), None);
        assert_eq!(get_header(&headers, "reply-to"), Some("help@example.com"));
        assert_eq!(get_header(&headers, "subject"), Some("hi"));
        assert_eq!(get_header(&headers, "cc"), None);
        assert_eq!(
            headers.iter().filter(|h| h.name == "from").count(),
            2,
            "both copies stay as evidence"
        );

        // Duplicate From in either order: no sender is
        // trusted and no authentication verdict is built
        // on one copy, but the rest of the message reads.
        for raw in [
            "From: ceo@example.com\r\nFrom: attacker@evil.com\r\n\
             To: me@example.com\r\nSubject: hi\r\n\r\nbody",
            "From: attacker@evil.com\r\nFrom: ceo@example.com\r\n\
             To: me@example.com\r\nSubject: hi\r\n\r\nbody",
            // Identical copies are still two fields where
            // the grammar allows one.
            "From: ceo@example.com\r\nFrom: ceo@example.com\r\n\
             To: me@example.com\r\nSubject: hi\r\n\r\nbody",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(parsed.from, None, "input {raw:?}");
            assert!(parsed.authentication.is_none(), "input {raw:?}");
            assert_eq!(emails("me@example.com"), ["me@example.com"]);
            assert_eq!(parsed.to.len(), 1, "input {raw:?}");
            assert_eq!(parsed.subject, "hi", "input {raw:?}");
            assert_eq!(parsed.body_text, "body", "input {raw:?}");
        }

        // Duplicate recipient lists: neither list is the
        // recipient list, so no recipient is read from
        // either copy; the single From still parses.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nTo: me@example.com\r\nTo: victim@example.com\r\n\
             Cc: x@example.com\r\nCc: y@example.com\r\n\r\nbody",
        );
        assert_eq!(
            parsed.from.as_ref().map(|a| a.email.as_str()),
            Some("a@example.com")
        );
        assert!(parsed.to.is_empty(), "duplicate To: {:?}", parsed.to);
        assert!(parsed.cc.is_empty(), "duplicate Cc: {:?}", parsed.cc);

        // Duplicate Subject/Date/Message-ID refuse the
        // same way instead of reading the first copy.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nSubject: one\r\nSubject: two\r\n\
             Date: Thu, 1 Jan 1970 00:00:00 +0000\r\n\
             Date: Fri, 2 Jan 1970 00:00:00 +0000\r\n\
             Message-ID: <one@example.com>\r\nMessage-ID: <two@example.com>\r\n\r\nbody",
        );
        assert_eq!(parsed.subject, "");
        assert_eq!(parsed.date_unix, None);
        assert_eq!(parsed.message_id, None);

        // Duplicate Content-Type in either order is
        // refused whole and quarantined, not defaulted
        // to text/plain: the body is never read as the
        // HTML (or plain text) one copy claimed, and
        // the bytes survive as an unknown-type file.
        for raw in [
            "From: a@example.com\r\nContent-Type: text/plain\r\n\
             Content-Type: text/html\r\n\r\n<b>hi</b>",
            "From: a@example.com\r\nContent-Type: text/html\r\n\
             Content-Type: text/plain\r\n\r\n<b>hi</b>",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(
                parsed.content_type, "application/octet-stream",
                "input {raw:?}"
            );
            assert_eq!(parsed.body_text, "", "input {raw:?}");
            assert_eq!(parsed.body_html, None, "input {raw:?}");
            assert_eq!(parsed.attachments.len(), 1, "input {raw:?}");
            assert_eq!(parsed.attachments[0].data, b"<b>hi</b>", "input {raw:?}");
        }

        // Pins: singletons that occur once read exactly
        // as before, and repeatable headers keep every
        // copy through their own paths.
        let parsed = parse_mime_message(
            "From: Maya <maya@example.com>\r\nTo: me@example.com\r\n\
             Subject: hi\r\nReceived: from one.example\r\nReceived: from two.example\r\n\
             Autocrypt-Gossip: addr=a@example.com; keydata=AA==\r\n\
             Autocrypt-Gossip: addr=b@example.com; keydata=BB==\r\n\r\nbody",
        );
        assert_eq!(
            parsed.from.as_ref().map(|a| a.email.as_str()),
            Some("maya@example.com")
        );
        assert_eq!(parsed.to.len(), 1);
        assert_eq!(parsed.subject, "hi");
        assert_eq!(
            parsed
                .headers
                .iter()
                .filter(|h| h.name == "received")
                .count(),
            2
        );
        assert_eq!(parsed.autocrypt_gossip.len(), 2);
    }

    /// Issue #912 follow-up: a backslash-escaped quote or
    /// paren outside any quoted-string/comment
    /// (`Maya \"Chen\" <...>`, `Maya \(Chen) <...>`) is not
    /// phrase syntax -- the display-name phrase already
    /// refuses the backslash, so that entry is dropped
    /// either way. But the list scanner still read the
    /// `\"` as opening a quoted-string (and `\(` as
    /// opening a comment): the next `\"` was then an
    /// escaped quote inside it, the construct never
    /// closed, no resync point was recorded (the entry
    /// was not complete yet), and every neighbour after
    /// it was swallowed with the broken entry. An escaped
    /// quote/paren there is data, never a construct
    /// opener, so the broken entry is refused at its own
    /// separator and its neighbours survive. Real
    /// quoted-strings/comments (escapes inside them
    /// included), a `\\` pair before a real quote, an
    /// escaped separator after a complete entry, and a
    /// backslash before a group colon keep their
    /// existing readings.
    #[test]
    fn issue912_escaped_quote_paren_outside_construct_is_data() {
        let cases: &[(&str, &[&str])] = &[
            // Escaped quote/paren in a would-be display
            // name: entry refused, neighbours survive.
            (
                r#"Maya \"Chen, Maya\" <maya@example.com>, sam@example.com"#,
                &["sam@example.com"],
            ),
            (
                r#"Maya \"Chen <maya@example.com>, sam@example.com"#,
                &["sam@example.com"],
            ),
            (
                r"Maya \(Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"Maya \(Chen, Maya\) <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r#"x@w.com, Maya \"Chen <maya@example.com>; sam@example.com"#,
                &["x@w.com", "sam@example.com"],
            ),
            (
                r#"Team: Maya \"Chen <maya@example.com>, sam@example.com;"#,
                &["sam@example.com"],
            ),
            // Odd backslash run: `\\` is a pair, the
            // remaining `\"` is still escaped data.
            (
                r#"Maya \\\"Chen <maya@example.com>, sam@example.com"#,
                &["sam@example.com"],
            ),
            // Pins: real quoted-strings and comments,
            // escapes inside them, and a `\\` pair before
            // a real quote are unchanged.
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r#""Chen \"Maya\"" <maya@example.com>, sam@example.com"#,
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r#""Chen \\" <maya@example.com>, sam@example.com"#,
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r"(a\)) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r"(a\\) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                r#"Maya \\"Chen, Maya" <maya@example.com>, sam@example.com"#,
                &["sam@example.com"],
            ),
            // An escaped separator after a complete
            // entry, and a backslash before a group
            // colon, suppress nothing, as before.
            (r"a@x.com\, b@y.com", &["b@y.com"]),
            (r"Team\: a@x.com; b@y.com", &["b@y.com"]),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Parity with the single-address path: the broken
        // entry itself is refused there too, never
        // fabricated into a mailbox.
        assert!(Address::parse(r#"Maya \"Chen\" <maya@example.com>"#).is_none());
        assert!(Address::parse(r"Maya \(Chen) <maya@example.com>").is_none());
    }

    /// Issue #912 follow-up: a backslash-escaped separator
    /// outside any quoted-string/comment (`Maya \, Chen
    /// <maya@example.com>`) is not list syntax -- the
    /// display-name phrase already refuses the backslash,
    /// so that entry is dropped either way. But the list
    /// scanner still split at the escaped `,`/`;`, and
    /// the fragment after it (`Chen <maya@example.com>`,
    /// or a nameless `<attacker@evil.example>`) then
    /// parsed as a mailbox the field never contained as
    /// an entry. An escaped separator before the entry
    /// is complete is data, so the broken entry is
    /// refused whole at its real separator and its
    /// neighbours survive. After a complete entry the
    /// existing separator reading stands (the
    /// `a@x.com\, b@y.com` pin above), a `\\` pair before
    /// a separator leaves that separator real, and
    /// separators inside quoted-strings/comments/tags
    /// keep their existing readings.
    #[test]
    fn issue912_escaped_separator_outside_construct_is_data() {
        let cases: &[(&str, &[&str])] = &[
            // Escaped comma/semicolon in a would-be display
            // name: entry refused whole, neighbours survive,
            // no truncated-name fragment is fabricated.
            (
                r"Maya \, Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"Maya \; Chen <maya@example.com>; sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"CEO \, <attacker@evil.example>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                r"x@w.com, Maya \, Chen <maya@example.com>, sam@example.com",
                &["x@w.com", "sam@example.com"],
            ),
            // Inside a group the escaped separator is data
            // too; the real group separators still split.
            (
                r"Team: Maya \, Chen <maya@example.com>, sam@example.com;",
                &["sam@example.com"],
            ),
            (
                r"Team: Maya \; Chen <maya@example.com>; sam@example.com;",
                &["sam@example.com"],
            ),
            // Odd backslash run: `\\` is a pair, the
            // remaining `\,` is still escaped data.
            (
                r"Maya \\\, Chen <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            // Pins: a `\\` pair before a separator leaves
            // that separator real, so the fragment after
            // it is its own entry as before.
            (
                r"Maya \\, Chen <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // After a complete entry an escaped separator
            // still splits, as before: the broken entry
            // is refused, the neighbour survives.
            (r"a@x.com\, b@y.com", &["b@y.com"]),
            (r"a@x.com\; b@y.com", &["b@y.com"]),
            (
                r"Maya <maya@example.com>\, sam@example.com",
                &["sam@example.com"],
            ),
            // Separators inside quoted-strings, comments,
            // and display tags are unchanged.
            (
                "\"Chen, Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "(a,b) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            // The tag comma does not split the entry; the
            // phrase still refuses the unquoted comma in
            // the tag, so only the neighbour survives.
            (
                "[Ops, Team] Maya <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
        ];
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Parity with the single-address path: the broken
        // entry itself is refused there too, never
        // fabricated into a mailbox.
        assert!(Address::parse(r"Maya \, Chen <maya@example.com>").is_none());
        assert!(Address::parse(r"Maya \; Chen <maya@example.com>").is_none());
    }

    /// Issue #912 follow-up: refusing a duplicated
    /// `Content-Disposition` must not fabricate the
    /// inline reading. `get_header` already refuses
    /// both copies of the singleton, but
    /// `collect_parts` read that refusal as `""` --
    /// no disposition -- so a `text/html` part one
    /// copy called an attachment (and another reader,
    /// first- or last-wins, would keep as a file) was
    /// rendered as the message's body HTML, with no
    /// attachment at all: the refusal silently picked
    /// the inline side. A duplicated disposition is
    /// quarantined as an attachment instead, in
    /// either order and even when the copies agree
    /// (the duplicate-singleton rule): the bytes are
    /// preserved as a file under no copy's filename,
    /// never rendered or walked. A single inline or
    /// attachment disposition keeps its reading.
    #[test]
    fn issue912_duplicate_content_disposition_quarantined_not_inline() {
        // Duplicate disposition on an HTML part, in
        // either order and agreeing: never body HTML,
        // always one attachment carrying the bytes.
        for raw in [
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Disposition: attachment; filename=\"evil.html\"\r\n\
             Content-Disposition: inline\r\n\r\n<b>hi</b>\r\n--B--\r\n",
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Disposition: inline\r\n\
             Content-Disposition: attachment; filename=\"evil.html\"\r\n\r\n\
             <b>hi</b>\r\n--B--\r\n",
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Disposition: inline\r\n\
             Content-Disposition: inline\r\n\r\n<b>hi</b>\r\n--B--\r\n",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(parsed.body_text, "see attached", "input {raw:?}");
            assert_eq!(parsed.body_html, None, "input {raw:?}");
            assert_eq!(parsed.attachments.len(), 1, "input {raw:?}");
            let att = &parsed.attachments[0];
            // Neither copy's filename is trusted.
            assert_eq!(att.filename, "attachment", "input {raw:?}");
            assert_eq!(att.content_type, "text/html", "input {raw:?}");
            assert_eq!(att.data, b"<b>hi</b>", "input {raw:?}");
        }

        // Duplicate disposition on a multipart part:
        // the part is preserved whole as an attachment,
        // never walked into body text one copy's
        // inline reading would have produced.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: multipart/alternative; boundary=C\r\n\
             Content-Disposition: attachment\r\n\
             Content-Disposition: inline\r\n\r\n\
             --C\r\nContent-Type: text/plain\r\n\r\ninner text\r\n--C--\r\n--B--\r\n",
        );
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.body_html, None);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].content_type, "multipart/alternative");
        assert!(
            String::from_utf8_lossy(&parsed.attachments[0].data).contains("inner text"),
            "multipart bytes preserved: {:?}",
            parsed.attachments[0].data
        );

        // Pins: a single disposition keeps its exact
        // reading -- inline HTML renders, attachment
        // HTML is a file under its filename.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: text/html\r\n\
             Content-Disposition: inline\r\n\r\n<b>hi</b>",
        );
        assert_eq!(parsed.body_html.as_deref(), Some("<b>hi</b>"));
        assert!(parsed.attachments.is_empty());
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: text/html\r\n\
             Content-Disposition: attachment; filename=\"page.html\"\r\n\r\n<b>hi</b>",
        );
        assert_eq!(parsed.body_html, None);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "page.html");
        assert_eq!(parsed.attachments[0].data, b"<b>hi</b>");
    }

    /// Issue #912 follow-up: the sibling of the
    /// duplicated-`Content-Disposition` quarantine.
    /// `get_header` refuses both copies of a duplicated
    /// `Content-Type` / `Content-Transfer-Encoding` too,
    /// but `collect_parts` read those refusals as the
    /// defaults -- `text/plain` (or `message/rfc822`
    /// inside a digest) and no transfer decoding -- so
    /// a part one copy called an `application/*`
    /// attachment, a multipart, or base64 HTML was
    /// presented as trusted body text/HTML with no
    /// attachment at all, while a first-/last-wins
    /// reader kept it as a file, walked it, or decoded
    /// it differently. A part whose type or encoding
    /// header is duplicated is quarantined as an
    /// attachment instead, in either order and even
    /// when the copies agree: bytes preserved raw as a
    /// file, never rendered, walked, or expanded, and
    /// no copy's type/name parameters trusted. Absent
    /// headers keep their RFC defaults and single
    /// copies keep their exact readings.
    #[test]
    fn issue912_duplicate_content_type_or_encoding_quarantined_not_defaulted() {
        // Duplicate Content-Type on a part, either order
        // and agreeing: never body, always one
        // attachment of unknown type; the neighbour
        // text part still reads and no copy's `name`
        // parameter is trusted as the filename.
        for raw in [
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html; name=\"evil.html\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n<b>hi</b>\r\n--B--\r\n",
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: application/octet-stream\r\n\
             Content-Type: text/html; name=\"evil.html\"\r\n\r\n<b>hi</b>\r\n--B--\r\n",
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Type: text/html\r\n\r\n<b>hi</b>\r\n--B--\r\n",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(parsed.body_text, "see attached", "input {raw:?}");
            assert_eq!(parsed.body_html, None, "input {raw:?}");
            assert_eq!(parsed.attachments.len(), 1, "input {raw:?}");
            let att = &parsed.attachments[0];
            assert_eq!(att.filename, "attachment", "input {raw:?}");
            assert_eq!(
                att.content_type, "application/octet-stream",
                "input {raw:?}"
            );
            assert_eq!(att.data, b"<b>hi</b>", "input {raw:?}");
        }

        // Duplicate Content-Type at the top level is
        // not the absent-header text/plain default
        // either: no body is fabricated from either
        // copy and the message type is unknown.
        for raw in [
            "From: a@example.com\r\nContent-Type: text/plain\r\n\
             Content-Type: text/html\r\n\r\n<b>hi</b>",
            "From: a@example.com\r\nContent-Type: text/html\r\n\
             Content-Type: text/plain\r\n\r\n<b>hi</b>",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(
                parsed.content_type, "application/octet-stream",
                "input {raw:?}"
            );
            assert_eq!(parsed.body_text, "", "input {raw:?}");
            assert_eq!(parsed.body_html, None, "input {raw:?}");
            assert_eq!(parsed.attachments.len(), 1, "input {raw:?}");
            assert_eq!(parsed.attachments[0].data, b"<b>hi</b>", "input {raw:?}");
        }

        // Duplicate Content-Type naming a multipart:
        // preserved whole as an attachment, never
        // walked into the body one copy implied.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: multipart/alternative; boundary=C\r\n\
             Content-Type: text/plain\r\n\r\n\
             --C\r\nContent-Type: text/plain\r\n\r\ninner text\r\n--C--\r\n--B--\r\n",
        );
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.body_html, None);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].content_type,
            "application/octet-stream"
        );
        assert!(
            String::from_utf8_lossy(&parsed.attachments[0].data).contains("inner text"),
            "multipart bytes preserved: {:?}",
            parsed.attachments[0].data
        );

        // Duplicate Content-Transfer-Encoding on an
        // HTML part, either order: the raw bytes are
        // not rendered as body HTML one copy's 7bit
        // reading would produce, nor decoded under the
        // other copy's base64; they are preserved as a
        // file and the neighbour still reads.
        for raw in [
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Transfer-Encoding: base64\r\n\
             Content-Transfer-Encoding: 7bit\r\n\r\n<b>hi</b>\r\n--B--\r\n",
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
             --B\r\nContent-Type: text/html\r\n\
             Content-Transfer-Encoding: 7bit\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n<b>hi</b>\r\n--B--\r\n",
        ] {
            let parsed = parse_mime_message(raw);
            assert_eq!(parsed.body_text, "see attached", "input {raw:?}");
            assert_eq!(parsed.body_html, None, "input {raw:?}");
            assert_eq!(parsed.attachments.len(), 1, "input {raw:?}");
            let att = &parsed.attachments[0];
            assert_eq!(att.content_type, "text/html", "input {raw:?}");
            assert_eq!(att.data, b"<b>hi</b>", "input {raw:?}");
        }

        // A quarantined part is never expanded by a
        // filename-driven path either: a duplicated
        // type beside `winmail.dat` stays a plain
        // preserved file, with no TNEF verdict built
        // on a type neither copy established.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: text/plain\r\n\
             Content-Type: application/ms-tnef\r\n\
             Content-Disposition: attachment; filename=\"winmail.dat\"\r\n\r\nrawbytes",
        );
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "winmail.dat");
        assert_eq!(parsed.attachments[0].data, b"rawbytes");
        assert_eq!(parsed.tnef_summary, None);

        // Pins: absent Content-Type keeps the RFC
        // text/plain default, a single type/encoding
        // pair decodes and renders exactly as before,
        // and a single attachment type stays a named
        // file.
        let parsed = parse_mime_message("From: a@example.com\r\n\r\nhello");
        assert_eq!(parsed.content_type, "text/plain");
        assert_eq!(parsed.body_text, "hello");
        assert!(parsed.attachments.is_empty());
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: text/html\r\n\
             Content-Transfer-Encoding: base64\r\n\r\nPGI+aGk8L2I+",
        );
        assert_eq!(parsed.body_html.as_deref(), Some("<b>hi</b>"));
        assert!(parsed.attachments.is_empty());
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: application/octet-stream\r\n\
             Content-Disposition: attachment; filename=\"data.bin\"\r\n\r\nrawbytes",
        );
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "data.bin");
        assert_eq!(
            parsed.attachments[0].content_type,
            "application/octet-stream"
        );
        assert_eq!(parsed.attachments[0].data, b"rawbytes");
    }

    /// Issue #912 follow-up: an unrecognized
    /// `Content-Transfer-Encoding` must not render raw.
    /// RFC 2045 section 6.4: an entity with an
    /// unrecognized transfer encoding is treated as
    /// `application/octet-stream` regardless of its
    /// declared `Content-Type`. `decode_transfer`'s
    /// fallthrough passed the encoded bytes through
    /// untouched, so a `text/html` part labelled
    /// `x-uuencode` (or a misspelling like `7-bit`) was
    /// rendered as the message's body HTML, while an
    /// RFC reader -- and this crate's own strict
    /// `decode_transfer_bytes` -- refuses the encoding
    /// and keeps the part as a file: exactly the
    /// reader differential an attacker hides behind.
    /// Quarantine it like a duplicated singleton:
    /// bytes preserved raw as an octet-stream
    /// attachment, never rendered, walked, or
    /// expanded. Absent and recognized encodings
    /// (7bit/8bit/binary/quoted-printable/base64,
    /// any case, CFWS comments around the token)
    /// keep their exact readings.
    #[test]
    fn issue912_unknown_transfer_encoding_quarantined_not_rendered_raw() {
        // Unknown spellings on an HTML part: never
        // body HTML, always one octet-stream
        // attachment carrying the raw bytes; the
        // neighbour text part still reads.
        for encoding in ["x-uuencode", "7-bit", "x-unknown", ""] {
            let raw = format!(
                "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
                 --B\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n\
                 --B\r\nContent-Type: text/html\r\n\
                 Content-Transfer-Encoding: {encoding}\r\n\r\n<b>hi</b>\r\n--B--\r\n"
            );
            let parsed = parse_mime_message(&raw);
            assert_eq!(parsed.body_text, "see attached", "encoding {encoding:?}");
            assert_eq!(parsed.body_html, None, "encoding {encoding:?}");
            assert_eq!(parsed.attachments.len(), 1, "encoding {encoding:?}");
            let att = &parsed.attachments[0];
            assert_eq!(
                att.content_type, "application/octet-stream",
                "encoding {encoding:?}"
            );
            assert_eq!(att.data, b"<b>hi</b>", "encoding {encoding:?}");
        }

        // Top level: the message type is octet-stream
        // too, not the declared text/plain, and no
        // body is fabricated from the encoded bytes.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: text/plain\r\n\
             Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 hi\r\n",
        );
        assert_eq!(parsed.content_type, "application/octet-stream");
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.body_html, None);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].content_type,
            "application/octet-stream"
        );
        assert_eq!(parsed.attachments[0].data, b"begin 644 hi\r\n");

        // A multipart under an unknown encoding is
        // preserved whole as an attachment, never
        // walked into the body its declared type
        // implied.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: multipart/mixed; boundary=B\r\n\r\n\
             --B\r\nContent-Type: multipart/alternative; boundary=C\r\n\
             Content-Transfer-Encoding: x-uuencode\r\n\r\n\
             --C\r\nContent-Type: text/plain\r\n\r\ninner text\r\n--C--\r\n--B--\r\n",
        );
        assert_eq!(parsed.body_text, "");
        assert_eq!(parsed.body_html, None);
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(
            parsed.attachments[0].content_type,
            "application/octet-stream"
        );
        assert!(
            String::from_utf8_lossy(&parsed.attachments[0].data).contains("inner text"),
            "multipart bytes preserved: {:?}",
            parsed.attachments[0].data
        );

        // An explicitly attached file under an unknown
        // encoding keeps its filename and raw bytes;
        // only its type is demoted to octet-stream.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nContent-Type: application/pdf; name=\"x.pdf\"\r\n\
             Content-Disposition: attachment; filename=\"x.pdf\"\r\n\
             Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 x.pdf\r\n",
        );
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "x.pdf");
        assert_eq!(
            parsed.attachments[0].content_type,
            "application/octet-stream"
        );
        assert_eq!(parsed.attachments[0].data, b"begin 644 x.pdf\r\n");

        // Pins: absent and every recognized encoding
        // render/decode exactly as before, including
        // case and CFWS-comment spellings.
        for (header, body) in [
            ("", "hello"),
            ("Content-Transfer-Encoding: 7bit\r\n", "hello"),
            ("Content-Transfer-Encoding: 8BIT\r\n", "hello"),
            ("Content-Transfer-Encoding: binary\r\n", "hello"),
            ("Content-Transfer-Encoding: quoted-printable\r\n", "hel=6Co"),
            ("Content-Transfer-Encoding: base64\r\n", "aGVsbG8="),
            (
                "Content-Transfer-Encoding: Base64 (generated by X)\r\n",
                "aGVsbG8=",
            ),
        ] {
            let raw =
                format!("From: a@example.com\r\nContent-Type: text/plain\r\n{header}\r\n{body}");
            let parsed = parse_mime_message(&raw);
            assert_eq!(parsed.content_type, "text/plain", "header {header:?}");
            assert_eq!(parsed.body_text, "hello", "header {header:?}");
            assert!(parsed.attachments.is_empty(), "header {header:?}");
        }
    }

    /// Issue #912 follow-up: folding whitespace and bare
    /// line breaks in an address list. The header layer
    /// unfolds a folded `To:` before the list parser sees
    /// it, but the list parser is also called on typed /
    /// pasted compose input and by callers that did not
    /// unfold, and there a proper fold (CRLF/CR/LF plus
    /// space/tab) dropped every entry after it -- a whole
    /// folded group read as no recipients at all. Worse,
    /// a *bare* line break after a comma was read as
    /// ordinary entry text, so `maya@example.com,\r\nBcc:
    /// evil@example.com` extracted the injected address
    /// as a group member: the header-injection shape the
    /// corpus already refuses without the comma, one
    /// spelling over. Folding now unfolds to a space
    /// wherever it appears (entry separator, display
    /// name atom or quoted-string, group label or
    /// member, comment, angle-addr CFWS, quoted local
    /// part), a bare break refuses its entry whole and
    /// extracts nothing after it as part of this field,
    /// and an escaped folding sequence (a quoted-pair is
    /// backslash plus VCHAR/WSP, never a line break)
    /// refuses likewise. Neighbours of a refused entry
    /// survive.
    #[test]
    fn issue912_folding_unfolds_bare_line_break_refuses() {
        let cases: &[(&str, &[&str])] = &[
            // Proper folds: CRLF, LF, and CR spellings,
            // space and tab continuations, fold before or
            // after the separator.
            (
                "maya@example.com,\r\n sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com,\n\tsam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com,\r sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com ,\r\n sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "maya@example.com; \r\n sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            ("\r\n maya@example.com", &["maya@example.com"]),
            ("maya@example.com\r\n ", &["maya@example.com"]),
            // Folded display names, group labels and
            // members, comments, angle CFWS, quoted
            // local parts.
            (
                "Maya\r\n Chen <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"Chen,\r\n Maya\" <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            ("Team:\r\n a@x.com,\r\n b@y.com;", &["a@x.com", "b@y.com"]),
            ("Team\r\n Ops: a@x.com;", &["a@x.com"]),
            ("Team\r\n\tOps: a@x.com;", &["a@x.com"]),
            (
                "Team: a@x.com;\r\n sam@example.com",
                &["a@x.com", "sam@example.com"],
            ),
            (
                "(note\r\n more) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya <maya@\r\n example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "Maya <\r\n maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"],
            ),
            (
                "\"a\r\n b\"@example.com, sam@example.com",
                &["\"a  b\"@example.com", "sam@example.com"],
            ),
            (
                "maya@[127.0.0.1],\r\n sam@example.com",
                &["maya@[127.0.0.1]", "sam@example.com"],
            ),
            // Bare line breaks: a header boundary, never
            // field data. The injected address after one
            // is not extracted in any spelling, and a
            // blank line ends the field the same way.
            (
                "maya@example.com,\r\nBcc: evil@x.com",
                &["maya@example.com"],
            ),
            ("maya@example.com,\nBcc: evil@x.com", &["maya@example.com"]),
            ("maya@example.com,\rBcc: evil@x.com", &["maya@example.com"]),
            (
                "maya@example.com,\r\n\r\n sam@example.com",
                &["maya@example.com"],
            ),
            (
                "maya@example.com,\n\n sam@example.com",
                &["maya@example.com"],
            ),
            ("maya@example.com\r\nBcc: evil@x.com", &[]),
            ("maya@example.com\r\n", &[]),
            ("Maya <maya@example.com>\r\n", &[]),
            ("Team: a@x.com\r\n;, sam@example.com", &["sam@example.com"]),
            (
                "(note\nmore) maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            // An escaped fold is not a quoted-pair.
            (
                "\"Maya\\\r\n Chen\" <maya@example.com>, sam@example.com",
                &["sam@example.com"],
            ),
            (
                "(note\\\r\n more) maya@example.com, sam@example.com",
                &["sam@example.com"],
            ),
            // A bare break after the final separator
            // drops only the empty tail entry.
            ("maya@example.com,\r\n", &["maya@example.com"]),
        ];
        assert!(cases.len() >= 30, "corpus shrank: {}", cases.len());
        for (raw, expected) in cases {
            assert_eq!(emails(raw), *expected, "input {raw:?}");
        }
        // Folded names read as the unfolded name.
        let list = parse_address_list(
            "Maya\r\n Chen <maya@example.com>, \"Chen,\r\n Maya\" <chen@example.com>",
        );
        assert_eq!(list[0].name.as_deref(), Some("Maya Chen"));
        assert_eq!(list[1].name.as_deref(), Some("Chen, Maya"));
        // Single-address path agrees in both directions.
        let folded =
            Address::parse("Maya\r\n Chen <maya@example.com>").expect("folded display name parses");
        assert_eq!(folded.name.as_deref(), Some("Maya Chen"));
        assert_eq!(
            Address::parse("maya@\r\n example.com")
                .expect("folded CFWS beside @ parses")
                .email,
            "maya@example.com"
        );
        assert!(Address::parse("maya@example.com\r\nBcc: evil@x.com").is_none());
        assert!(Address::parse("\"Maya\\\r\n Chen\" <maya@example.com>").is_none());
        // The folded-header pipeline still reads whole:
        // parse_headers unfolds, the list parser agrees.
        let parsed = parse_mime_message(
            "From: a@example.com\r\nTo: maya@example.com,\r\n sam@example.com\r\n\
             Subject: hi\r\n\r\nbody",
        );
        assert_eq!(
            parsed
                .to
                .iter()
                .map(|a| a.email.as_str())
                .collect::<Vec<_>>(),
            ["maya@example.com", "sam@example.com"]
        );
    }

    /// Issue #912 follow-up: every raw control character
    /// (C0 except tab, plus DEL) in every position an
    /// address list offers -- display-name atom,
    /// quoted-string, comment, group label and its edge,
    /// before/inside/after a mailbox -- refuses that
    /// entry cleanly, never panics, and never reaches a
    /// stored name or email; the neighbour survives.
    /// Comment text was the gap: a control inside a
    /// comment was silently dropped with the comment and
    /// the entry parsed, where the single-address path
    /// and every other position already refused. A
    /// whitespace control (VT/FF/NEL) at a group label's
    /// edge likewise read as a clean label through a
    /// Unicode trim. Tab stays legitimate phrase /
    /// comment whitespace everywhere.
    #[test]
    fn issue912_control_chars_refuse_every_position() {
        let controls: Vec<char> = (0u8..=0x1f)
            .map(char::from)
            .chain(std::iter::once('\u{7f}'))
            .filter(|c| *c != '\t')
            .collect();
        for c in controls {
            let refused: Vec<String> = [
                format!("Maya{c}Chen <maya@example.com>, sam@example.com"),
                format!("\"Maya{c}Chen\" <maya@example.com>, sam@example.com"),
                format!("(note{c}) maya@example.com, sam@example.com"),
                format!("maya@example.com (note{c}), sam@example.com"),
                format!("Maya (note{c}) <maya@example.com>, sam@example.com"),
                format!("Te{c}am: maya@example.com, sam@example.com;"),
                format!("{c}Bcc: evil@x.com, sam@example.com"),
                format!("{c}maya@example.com, sam@example.com"),
                format!("maya{c}@example.com, sam@example.com"),
                format!("maya@exam{c}ple.com, sam@example.com"),
                format!("maya@example.com{c}, sam@example.com"),
            ]
            .into_iter()
            .collect();
            for raw in &refused {
                let parsed = parse_address_list(raw);
                assert_eq!(
                    parsed.iter().map(|a| a.email.as_str()).collect::<Vec<_>>(),
                    ["sam@example.com"],
                    "control {c:?} in {raw:?}"
                );
                assert!(
                    parsed.iter().all(|a| !a.email.contains(c)
                        && a.name.as_deref().is_none_or(|n| !n.contains(c))),
                    "control {c:?} stored from {raw:?}"
                );
            }
            // Single-address path agrees for the comment
            // and name positions.
            assert!(
                Address::parse(&format!("(note{c}) maya@example.com")).is_none(),
                "control {c:?} in comment"
            );
            assert!(
                Address::parse(&format!("Maya{c}Chen <maya@example.com>")).is_none(),
                "control {c:?} in display name"
            );
        }
        // Tab pins: phrase whitespace, quoted-string
        // whitespace, comment whitespace, group-label
        // whitespace.
        for (raw, expected) in [
            (
                "Maya\tChen <maya@example.com>, sam@example.com",
                &["maya@example.com", "sam@example.com"][..],
            ),
            (
                "(note\tmore) maya@example.com, sam@example.com",
                &["maya@example.com", "sam@example.com"][..],
            ),
            ("Team\tOps: a@x.com;", &["a@x.com"][..]),
        ] {
            assert_eq!(emails(raw), expected, "input {raw:?}");
        }
    }

    /// Issue #912 follow-up: oversized and deeply nested
    /// shapes refuse or truncate cleanly at the
    /// documented bounds, never panic or hang, and a
    /// completed neighbour is never swallowed by the
    /// oversized tail. The scan bound is 64Ki chars and
    /// the field cap is `MAX_ADDRESSES_PER_FIELD`;
    /// group nesting is capped at 32 labels (deeper
    /// labels are data, so the member is refused and
    /// the neighbour after the group survives), and a
    /// display name is stored sanitized to the existing
    /// 200-non-space-char cap.
    #[test]
    fn issue912_oversized_and_deep_nesting_refuse_cleanly() {
        // A neighbour before an oversized hostile tail
        // survives; nothing is extracted from past the
        // scan bound.
        let tail = format!("maya@example.com, {}", "x".repeat(200_000));
        assert_eq!(emails(&tail), ["maya@example.com"]);
        let buried = format!("{}, sam@example.com", "x".repeat(200_000));
        assert!(emails(&buried).is_empty());
        // Oversized quoted name / comment / group label
        // inside the bound still parse whole; the stored
        // name is capped and carries no control.
        let long_quoted = format!(
            "\"{}\" <maya@example.com>, sam@example.com",
            "Chen, ".repeat(2_000)
        );
        let parsed = parse_address_list(&long_quoted);
        assert_eq!(
            parsed.iter().map(|a| a.email.as_str()).collect::<Vec<_>>(),
            ["maya@example.com", "sam@example.com"]
        );
        let name = parsed[0].name.as_deref().expect("long quoted name stored");
        assert!(name.chars().filter(|c| *c != ' ').count() <= 200);
        assert!(!name.chars().any(|c| c.is_control()));
        let long_comment = format!(
            "({}) maya@example.com, sam@example.com",
            "note, ".repeat(2_000)
        );
        assert_eq!(
            emails(&long_comment),
            ["maya@example.com", "sam@example.com"]
        );
        // An address inside deep comment nesting is
        // comment text, never extracted; the neighbour
        // after the closed comment survives. Past the
        // scan bound the neighbour is past the bound
        // too, so the field reads empty rather than
        // fabricating either address.
        let deep = format!(
            "{}maya@example.com{}, sam@example.com",
            "(".repeat(1_000),
            ")".repeat(1_000)
        );
        assert_eq!(emails(&deep), ["sam@example.com"]);
        let too_deep = format!(
            "{}maya@example.com{}, sam@example.com",
            "(".repeat(40_000),
            ")".repeat(40_000)
        );
        assert!(emails(&too_deep).is_empty());
        // Group nesting: 32 labels parse, deeper labels
        // are data and the member refuses cleanly.
        for depth in [1usize, 16, 32] {
            let raw = format!(
                "{}a@x.com{}, b@y.com",
                "G: ".repeat(depth),
                ";".repeat(depth)
            );
            assert_eq!(emails(&raw), ["a@x.com", "b@y.com"], "depth {depth}");
        }
        for depth in [33usize, 500] {
            let raw = format!(
                "{}a@x.com{}, b@y.com",
                "G: ".repeat(depth),
                ";".repeat(depth)
            );
            assert_eq!(emails(&raw), ["b@y.com"], "depth {depth}");
        }
        // A field of nothing but separators, controls,
        // and folds is empty, not a hang.
        assert!(emails(&",;\r\n ".repeat(10_000)).is_empty());
        assert!(emails(&"\u{0},".repeat(10_000)).is_empty());
    }
}

#[cfg(test)]
mod chief1441_tests {
    use super::*;

    #[test]
    fn chief1441_base64_streaming_exact() {
        for (input, expected) in [
            ("", &b""[..]),
            ("QQ==", b"A"),
            ("QUE=", b"AA"),
            ("QUFB", b"AAA"),
            ("QQ", b"A"),
            ("QUE", b"AA"),
            (" Q U\nF B\r\n", b"AAA"),
            ("+/+/", &[0xfb, 0xff, 0xbf]),
        ] {
            assert_eq!(base64_decode(input).unwrap(), expected, "{input:?}");
            assert_eq!(
                base64_decoded_len(input),
                Some(expected.len() as u64),
                "{input:?}"
            );
        }
        // Padding shape, data after padding, lone tail,
        // non-canonical trailing bits, non-alphabet bytes.
        for bad in [
            "Q", "QQ=Q", "QQ===", "QQ==QQ", "QR==", "QUF=", "QUFB=", "Q*==", "éé==",
        ] {
            assert!(base64_decode(bad).is_none(), "{bad:?}");
            assert_eq!(base64_decoded_len(bad), None, "{bad:?}");
        }
        // Round-trip across group boundaries.
        let data: Vec<u8> = (0..=255u8).collect();
        assert_eq!(base64_decode(&base64_encode(&data)).unwrap(), data);
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"A"), "QQ==");
    }

    #[test]
    fn chief1441_quoted_printable_runs_and_escapes_exact() {
        // Long space run before data is data, emitted whole.
        let run = format!("{}x", " ".repeat(10_000));
        assert_eq!(decode_quoted_printable(&run, false), run.as_bytes());
        // Transport padding before a break / at end is dropped.
        assert_eq!(
            decode_quoted_printable("a   \nb  ", false),
            b"a\nb".to_vec()
        );
        assert_eq!(
            decode_quoted_printable("a\t\t\r\nb", false),
            b"a\r\nb".to_vec()
        );
        // Escapes: hex both cases, the historical `=+f`
        // acceptance, and literal fallbacks.
        assert_eq!(decode_quoted_printable("=41=4a=4A", false), b"AJJ".to_vec());
        assert_eq!(decode_quoted_printable("=+f", false), vec![0x0f]);
        assert_eq!(decode_quoted_printable("=ZZ", false), b"=ZZ".to_vec());
        assert_eq!(decode_quoted_printable("=4", false), b"=4".to_vec());
        assert_eq!(decode_quoted_printable("a_b", true), b"a b".to_vec());
        assert_eq!(decode_quoted_printable("a_b", false), b"a_b".to_vec());
    }

    #[test]
    fn chief1441_encoded_word_bounds_exact() {
        assert_eq!(decode_header_value("=?utf-8?B?SGVsbG8=?="), "Hello");
        assert_eq!(decode_header_value("=?utf-8?Q?caf=C3=A9?="), "café");
        // Unterminated prefixes stay literal and do not
        // swallow a later valid word.
        let hostile = format!("{}=?utf-8?Q?ok?=", "=?a?B?".repeat(2_000));
        let decoded = decode_header_value(&hostile);
        assert!(
            decoded.ends_with("ok"),
            "{}",
            &decoded[decoded.len() - 20..]
        );
        assert!(decoded.starts_with("=?a?B?"));
        // Oversized charset / payload stay literal.
        let big_charset = format!("=?{}?Q?x?=", "a".repeat(65));
        assert_eq!(decode_header_value(&big_charset), big_charset);
        let big_payload = format!("=?utf-8?Q?{}?=", "a".repeat(4_097));
        assert_eq!(decode_header_value(&big_payload), big_payload);
        // No encoded word: capped at 64K chars, scalar-safe.
        let plain = "é".repeat(70_000);
        assert_eq!(decode_header_value(&plain).chars().count(), 64 * 1024);
    }

    #[test]
    fn chief1441_references_tail_and_header_caps_exact() {
        let raw: Vec<String> = (0..500).map(|i| format!("<r{i}@example.com>")).collect();
        let ids = parse_id_list(&raw.join(" "));
        assert_eq!(ids.len(), MAX_REFERENCES);
        assert_eq!(ids.first().unwrap(), "r436@example.com");
        assert_eq!(ids.last().unwrap(), "r499@example.com");
        // Invalid tokens do not consume ring slots.
        let ids = parse_id_list("<a@example.com> ju\u{1}nk <b@example.com>");
        assert_eq!(ids, ["a@example.com", "b@example.com"]);
        // Folded header value cap counts chars, as before:
        // multibyte folding is kept whole up to the char cap.
        let folded = format!("Subject: x\r\n {}\r\n\r\nbody", "é".repeat(70_000));
        let (headers, _) = parse_headers(&folded);
        assert_eq!(headers[0].value.chars().count(), 64 * 1024);
        // Sanitize cap: invisible tail after the cap is
        // not scanned into the output, spaces collapse.
        assert_eq!(sanitize_display_text("a  b\u{200b}c", 10), "a bc");
        let capped = format!("{}{}", "x".repeat(10), "\u{200b}".repeat(100_000));
        assert_eq!(sanitize_display_text(&capped, 10), "x".repeat(10));
        assert_eq!(sanitize_display_text("hello world", 0), "");
    }
}
