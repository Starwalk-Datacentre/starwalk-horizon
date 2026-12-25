//! The closed list of what a backup holds (C9 10.1). A name that is not on it is a refusal, and so is a size
//! past the limit of its name.

use sw_horizon::{inbox, registry};

/// The largest database of a backup.
const DATABASE: u64 = 4 * 1024 * 1024 * 1024;

/// What an inbox file holds besides the parts of its frame, at most.
const FRAMING: u64 = 64;

/// One thing that a backup or a snapshot holds.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Item {
    /// `/etc/starwalk/horizon.conf`.
    Config,
    /// The key of the access CA, only in a backup.
    AccessKey,
    /// The key of the agent CA, only in a backup.
    AgentKey,
    /// The root of the access CA.
    AccessCa,
    /// The root of the agent CA.
    AgentCa,
    /// The denylist.
    Denylist,
    /// The issuer's state.
    IssuerState,
    /// The issuer's record of a node's serials.
    Serials(String),
    /// The registry's record of a node.
    Node(String),
    /// The position held for a node.
    Position(String),
    /// A frame from a node that is not yet in `view.db`, by its file name.
    Inbox(String),
    /// People, proposals and sign ins.
    AppDb,
    /// Reports, receipts and logs.
    ViewDb,
}

impl Item {
    /// The name in the file.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Item::Config => "config".to_owned(),
            Item::AccessKey => "key/access-ca".to_owned(),
            Item::AgentKey => "key/agent-ca".to_owned(),
            Item::AccessCa => "public/access-ca.pem".to_owned(),
            Item::AgentCa => "public/agent-ca.pem".to_owned(),
            Item::Denylist => "public/denylist".to_owned(),
            Item::IssuerState => "issuer/state".to_owned(),
            Item::Serials(node) => format!("issuer/nodes/{node}"),
            Item::Node(node) => format!("agent/{node}"),
            Item::Position(node) => format!("listener/{node}"),
            Item::Inbox(file) => format!("inbox/{file}"),
            Item::AppDb => "web/app.db".to_owned(),
            Item::ViewDb => "view/view.db".to_owned(),
        }
    }

    /// The item of a name, or `None` for any name that is not on the list.
    #[must_use]
    pub fn parse(name: &str) -> Option<Item> {
        let fixed = [
            Item::Config,
            Item::AccessKey,
            Item::AgentKey,
            Item::AccessCa,
            Item::AgentCa,
            Item::Denylist,
            Item::IssuerState,
            Item::AppDb,
            Item::ViewDb,
        ];
        if let Some(item) = fixed.into_iter().find(|item| item.name() == name) {
            return Some(item);
        }
        let node = |prefix: &str| {
            name.strip_prefix(prefix)
                .filter(|node| registry::is_name(node))
                .map(str::to_owned)
        };
        if let Some(node) = node("issuer/nodes/") {
            return Some(Item::Serials(node));
        }
        if let Some(found) = node("agent/") {
            return Some(Item::Node(found));
        }
        if let Some(found) = node("listener/") {
            return Some(Item::Position(found));
        }
        name.strip_prefix("inbox/")
            .filter(|file| {
                inbox::Name::parse(file).is_some_and(|parsed| parsed.file_name() == **file)
            })
            .map(|file| Item::Inbox(file.to_owned()))
    }

    /// The most bytes of this item.
    #[must_use]
    pub fn limit(&self) -> u64 {
        match self {
            Item::Config => 2048,
            Item::AccessKey | Item::AgentKey => 4096,
            Item::AccessCa | Item::AgentCa => 16 * 1024,
            Item::Denylist => u64::try_from(sw_docs::denylist::SCHEMA.max_bytes).unwrap_or(0),
            Item::IssuerState | Item::Node(_) => 1024,
            Item::Serials(_) => 512,
            Item::Position(_) => 128,
            // The limit of the type of the frame (C5 4), with its framing. That of version 2: a server of
            // version 1 stays under it.
            Item::Inbox(file) => inbox::Name::parse(file)
                .and_then(|name| u64::try_from(name.carries.kind().spec_2().max_total).ok())
                .map_or(0, |total| total + FRAMING),
            Item::AppDb | Item::ViewDb => DATABASE,
        }
    }

    /// Whether this is one of the two CA keys, which only a backup holds, and only encrypted.
    #[must_use]
    pub fn is_key(&self) -> bool {
        matches!(self, Item::AccessKey | Item::AgentKey)
    }
}

#[cfg(test)]
mod tests {
    use super::Item;

    #[test]
    fn only_the_listed_names() {
        for item in [
            Item::Config,
            Item::AgentKey,
            Item::Serials("web-1".to_owned()),
            Item::Node("edge-1".to_owned()),
            Item::Position("app-1".to_owned()),
            Item::Inbox("01797603000-000001-report-web-1".to_owned()),
        ] {
            let name = item.name();
            assert_eq!(Item::parse(&name), Some(item), "{name}");
        }
        for name in [
            "",
            "horizon.conf",
            "../config",
            "agent/",
            "agent/web/1",
            "agent/..",
            "listener/.web-1",
            "inbox/bad",
            "inbox/00001797603000-000001-report-web-1",
            "inbox/.01797603000-000001-report-web-1.new",
            "sealed/access-ca-key",
            "public/access-ca.pem ",
            "web/app.db-journal",
        ] {
            assert_eq!(Item::parse(name), None, "{name}");
        }
    }

    #[test]
    fn a_queued_frame_is_held_to_its_own_limit() {
        let limit = |kind: &str| Item::Inbox(format!("01797603000-000001-{kind}-web-1")).limit();
        assert_eq!(limit("report"), sw_horizon::inbox::MOST_FILE);
        assert_eq!(limit("receipt"), 73_728 + 64);
        assert_eq!(limit("logs"), 278_528 + 64);
        assert_eq!(limit("facts"), 278_528 + 64);
        assert_eq!(limit("answer"), 1024 + 64);
        assert_eq!(limit("work"), 0);
    }
}
