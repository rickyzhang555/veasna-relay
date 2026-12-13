//! Relay admin (PROTOCOL.md, `admin`): what a holder's admins see and the frames they use.
//!
//! An admin is a device whose iroh endpoint key the holder pinned (a relay links one with a
//! one-time invite; a Mini LAN Agent uses its own admins). Admins see the holder's stats, the
//! **mail usage of each account** (counts, sizes and ages, never envelopes, envelope ids,
//! senders or passes) and run maintenance actions. Every action is written to an audit log.
//!
//! This module has the shared shapes only; each holder answers the frames itself.

use serde::{Deserialize, Serialize};

/// Most usage rows in one answer.
pub const MAX_USAGE_PAGE: usize = 200;
/// Most audit entries in one answer.
pub const MAX_AUDIT_PAGE: usize = 500;

/// Mail usage of one registered mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxUsage {
    /// The mailbox tag (hex).
    pub mailbox: String,
    /// The account's root public key (hex): who the mailbox belongs to.
    pub root: String,
    /// Envelopes held and their bytes.
    pub mail: usize,
    pub bytes: usize,
    /// When the oldest and newest mail held arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub newest_ms: Option<i64>,
    pub registered_ms: i64,
    /// Last registration or fetch.
    pub last_seen_ms: i64,
    /// When the registration lapses unless used again.
    pub expires_ms: i64,
    /// This mailbox's quota.
    pub max_mail: usize,
    pub max_bytes: usize,
    pub secured: bool,
    /// How many contact passes it lists (the passes themselves are never shown).
    pub passes: usize,
    pub visitor: bool,
    /// A device of this account pinned a post-quantum key here.
    pub pq_pinned: bool,
    /// The owner holds a badge (badge quota).
    pub badge: bool,
    /// The owner's reputation level, when the holder keeps the ledger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
}

/// Totals and limits of a mailbox store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxTotals {
    pub mailboxes: usize,
    pub max_mailboxes: usize,
    pub mail: usize,
    pub bytes: usize,
    pub max_bytes: usize,
    pub visitors: usize,
    pub badged: usize,
    pub blocked_roots: usize,
}

/// How usage rows are ordered (largest or newest first).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageSort {
    #[default]
    Bytes,
    Mail,
    /// Oldest mail first (mail waiting longest).
    Oldest,
    /// Most recently seen first.
    LastSeen,
    /// Newest registration first.
    Registered,
}

/// Sorts usage rows and cuts one page (`limit` at most [`MAX_USAGE_PAGE`]).
/// Ties keep a stable order by mailbox tag.
pub fn page_usage(
    mut rows: Vec<MailboxUsage>,
    sort: UsageSort,
    offset: usize,
    limit: usize,
) -> Vec<MailboxUsage> {
    rows.sort_by(|a, b| {
        let o = match sort {
            UsageSort::Bytes => b.bytes.cmp(&a.bytes),
            UsageSort::Mail => b.mail.cmp(&a.mail),
            UsageSort::Oldest => a
                .oldest_ms
                .unwrap_or(i64::MAX)
                .cmp(&b.oldest_ms.unwrap_or(i64::MAX)),
            UsageSort::LastSeen => b.last_seen_ms.cmp(&a.last_seen_ms),
            UsageSort::Registered => b.registered_ms.cmp(&a.registered_ms),
        };
        o.then_with(|| a.mailbox.cmp(&b.mailbox))
    });
    rows.into_iter()
        .skip(offset)
        .take(limit.clamp(1, MAX_USAGE_PAGE))
        .collect()
}

/// One admin of a holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInfo {
    /// The admin device's endpoint id (hex).
    pub id: String,
    pub label: String,
    pub added_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<i64>,
    /// This is the device asking.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub you: bool,
}

/// One audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at_ms: i64,
    /// The admin's endpoint id (hex), or `"cli"` for the host's command line.
    pub admin: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// One blocked endpoint or account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// Endpoint id or account root (hex).
    pub id: String,
    pub at_ms: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub by: String,
}

/// What is blocked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocks {
    #[serde(default)]
    pub endpoints: Vec<Block>,
    #[serde(default)]
    pub roots: Vec<Block>,
}

/// One point of the stats history. Counters (`bytes_*`, `denied`, `over_capacity`,
/// `refused`, `put`) are what happened during the sample's interval; the rest is the value
/// at its end (the largest seen, for `connections`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsSample {
    pub at_ms: i64,
    pub connections: usize,
    pub endpoints: usize,
    pub sessions: usize,
    pub mailboxes: usize,
    pub mail: usize,
    pub mail_bytes: usize,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub denied: u64,
    pub over_capacity: u64,
    pub put: u64,
    pub refused: u64,
    /// Devices online here (the largest seen, in an hour sample). Older relays leave it 0.
    #[serde(default)]
    pub online_devices: usize,
    /// Accounts (mailboxes) with a device online here. Older relays leave it 0.
    #[serde(default)]
    pub online_accounts: usize,
}

/// Which history an admin asks for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum History {
    #[default]
    None,
    /// One sample a minute, last 24 hours.
    Day,
    /// One sample an hour, last 30 days.
    Month,
}

/// A maintenance action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminAction {
    /// Delete a mailbox's mail (`target`: mailbox tag). The mail is lost.
    ClearMailbox,
    /// Drop a registration with its mail (`target`: mailbox tag).
    DropMailbox,
    /// Refuse an endpoint id on the relay (`target`: endpoint id hex).
    BlockEndpoint,
    UnblockEndpoint,
    /// Refuse an account's mailbox (`target`: root hex); drops its mailbox.
    BlockRoot,
    UnblockRoot,
    /// Re-read the endpoint lists and served files now.
    Reload,
    /// Drop expired mail and lapsed registrations now.
    Prune,
    /// Make a one-time invite for another admin (`label`); answered with the link.
    Invite,
    /// Remove an admin (`target`: their endpoint id hex).
    Revoke,
}

impl AdminAction {
    pub fn as_str(self) -> &'static str {
        match self {
            AdminAction::ClearMailbox => "clear_mailbox",
            AdminAction::DropMailbox => "drop_mailbox",
            AdminAction::BlockEndpoint => "block_endpoint",
            AdminAction::UnblockEndpoint => "unblock_endpoint",
            AdminAction::BlockRoot => "block_root",
            AdminAction::UnblockRoot => "unblock_root",
            AdminAction::Reload => "reload",
            AdminAction::Prune => "prune",
            AdminAction::Invite => "invite",
            AdminAction::Revoke => "revoke",
        }
    }
}

/// Admin frames on an `imcloud/relay/1` session. Each request gets one answer: its `_ok`
/// frame or an `error` (`forbidden` for anyone who isn't an admin, whatever the frame).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum AdminFrame {
    /// Client → holder: redeem a one-time invite; the caller's endpoint becomes an admin.
    AdminRedeem {
        code: String,
        #[serde(default)]
        label: String,
    },
    /// Holder → client: the caller is an admin now.
    AdminLinked {
        admin: AdminInfo,
        endpoint_id: String,
        #[serde(default)]
        public_url: String,
        version: String,
    },
    /// Client → holder: stats now, with history when asked.
    AdminStats {
        #[serde(default)]
        history: History,
    },
    AdminStatsOk {
        stats: serde_json::Value,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        history: Vec<StatsSample>,
    },
    /// Client → holder: one page of mail usage per account.
    AdminUsage {
        #[serde(default)]
        sort: UsageSort,
        #[serde(default)]
        offset: usize,
        #[serde(default = "default_page")]
        limit: usize,
    },
    AdminUsageOk {
        total: usize,
        offset: usize,
        items: Vec<MailboxUsage>,
    },
    /// Client → holder: the newest audit entries (before `before_ms` when set).
    AdminAudit {
        #[serde(default = "default_page")]
        limit: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_ms: Option<i64>,
    },
    AdminAuditOk {
        entries: Vec<AuditEntry>,
    },
    /// Client → holder: admins and blocks.
    AdminAdmins {},
    AdminAdminsOk {
        admins: Vec<AdminInfo>,
        blocks: Blocks,
    },
    /// Client → holder: run an action.
    AdminAction {
        action: AdminAction,
        #[serde(default)]
        target: String,
        #[serde(default)]
        label: String,
    },
    AdminActionOk {
        action: AdminAction,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        target: String,
        /// Items affected (envelopes cleared, registrations dropped, entries changed).
        #[serde(default)]
        changed: u64,
        /// Bytes freed, for clear and drop.
        #[serde(default, skip_serializing_if = "is_zero")]
        bytes: u64,
        /// `invite`: the one-time link.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        invite: String,
    },
}

fn default_page() -> usize {
    MAX_USAGE_PAGE
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// Whether a frame's `t` is an admin frame.
pub fn is_admin_frame(v: &serde_json::Value) -> bool {
    v.get("t")
        .and_then(|t| t.as_str())
        .is_some_and(|t| t.starts_with("admin_"))
}

/// The link form of an invite: `veasna://relay-admin?relay=<url>&id=<endpoint hex>&code=<hex>`.
pub fn invite_link(public_url: &str, endpoint_id_hex: &str, code_hex: &str) -> String {
    format!(
        "veasna://relay-admin?relay={}&id={endpoint_id_hex}&code={code_hex}",
        percent_encode(public_url)
    )
}

/// Parses an invite link (`veasna://` or `imcloud://`): (relay URL, endpoint id hex, code hex).
pub fn parse_invite_link(link: &str) -> Option<(String, String, String)> {
    let rest = link
        .trim()
        .strip_prefix("veasna://relay-admin?")
        .or_else(|| link.trim().strip_prefix("imcloud://relay-admin?"))?;
    let (mut relay, mut id, mut code) = (None, None, None);
    for pair in rest.split('&') {
        let (k, v) = pair.split_once('=')?;
        match k {
            "relay" => relay = Some(percent_decode(v)?),
            "id" => id = crate::hex::key32(v),
            "code" => code = crate::hex::key32(v),
            _ => {}
        }
    }
    Some((relay?, id?, code?))
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(tag: &str, bytes: usize, oldest: Option<i64>) -> MailboxUsage {
        MailboxUsage {
            mailbox: tag.into(),
            root: String::new(),
            mail: bytes / 10,
            bytes,
            oldest_ms: oldest,
            newest_ms: oldest,
            registered_ms: 0,
            last_seen_ms: 0,
            expires_ms: 0,
            max_mail: 0,
            max_bytes: 0,
            secured: true,
            passes: 0,
            visitor: false,
            pq_pinned: false,
            badge: false,
            level: None,
        }
    }

    #[test]
    fn pages_sort_and_clamp() {
        let rows = vec![row("a", 10, Some(5)), row("b", 30, None), row("c", 20, Some(1))];
        let by_bytes: Vec<_> = page_usage(rows.clone(), UsageSort::Bytes, 0, 10)
            .into_iter()
            .map(|r| r.mailbox)
            .collect();
        assert_eq!(by_bytes, ["b", "c", "a"]);
        let oldest: Vec<_> = page_usage(rows.clone(), UsageSort::Oldest, 0, 10)
            .into_iter()
            .map(|r| r.mailbox)
            .collect();
        assert_eq!(oldest, ["c", "a", "b"]);
        assert_eq!(page_usage(rows.clone(), UsageSort::Bytes, 1, 1)[0].mailbox, "c");
        assert_eq!(page_usage(rows, UsageSort::Bytes, 0, 0).len(), 1);
    }

    #[test]
    fn invite_link_round_trip() {
        let id = "ab".repeat(32);
        let code = "cd".repeat(32);
        let link = invite_link("https://relay.example.com/relay", &id, &code);
        assert!(link.starts_with("veasna://relay-admin?relay=https%3A%2F%2Frelay.example.com%2Frelay&"));
        assert_eq!(
            parse_invite_link(&link),
            Some(("https://relay.example.com/relay".into(), id.clone(), code.clone()))
        );
        let other = link.replace("veasna://", "imcloud://");
        assert!(parse_invite_link(&other).is_some());
        assert!(parse_invite_link("veasna://relay-admin?relay=x&id=zz&code=yy").is_none());
    }

    #[test]
    fn frames_use_snake_case_tags() {
        let v = serde_json::to_value(AdminFrame::AdminAction {
            action: AdminAction::ClearMailbox,
            target: "t".into(),
            label: String::new(),
        })
        .unwrap();
        assert_eq!(v["t"], "admin_action");
        assert_eq!(v["action"], "clear_mailbox");
        assert!(is_admin_frame(&v));
        let f: AdminFrame = serde_json::from_value(serde_json::json!({"t":"admin_usage"})).unwrap();
        assert_eq!(
            f,
            AdminFrame::AdminUsage {
                sort: UsageSort::Bytes,
                offset: 0,
                limit: MAX_USAGE_PAGE
            }
        );
        let f: AdminFrame = serde_json::from_value(serde_json::json!({"t":"admin_admins"})).unwrap();
        assert_eq!(f, AdminFrame::AdminAdmins {});
    }
}
