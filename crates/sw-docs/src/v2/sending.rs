//! How `sw` sends approvals to Horizon, and how Horizon lists what waits (contract C8 5): `starwalk-sending`, and
//! `starwalk-proposals` in version 2. A list of version 1 is not read: Horizon is updated before `sw` (C1 8).

use sw_text::{Document, Field, Fields, Refusal, Schema, Section, SectionKind, Type, Value};

use super::approval::MAX_LISTED;
use super::{Action, only_yes, word};
use crate::common::{digest, in_range, opt_digest, put_opt, rule, text, time, uint};

const SENDING: [Field<'static>; 6] = [
    Field::required("approvals", Type::UINT),
    Field::optional("files", Type::BOOL),
    Field::optional("list", Type::BOOL),
    Field::optional("signature", Type::BOOL),
    Field::optional("draft", Type::BOOL),
    Field::optional("changes", Type::DIGEST),
];

/// The format of the first part of `POST /api/v1/proposals`.
pub const SENDING_SCHEMA: Schema<'static> = Schema::new("starwalk-sending", 1, &SENDING, &[]);

/// `starwalk-sending`: which parts follow. They stand in the order of the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sending {
    /// How many approvals, 1 to 24. With two or more there is a list (C2 4.2), and with one there is none.
    pub approvals: u32,
    /// Whether one part has the files of all approvals.
    pub files: bool,
    /// Whether one part is a signature: over the list when there is one, else over the approval.
    pub signature: bool,
    /// Whether the last part is the draft of the app. Only with one approval.
    pub draft: bool,
    /// The list of changes that the approval carries out. Only with one approval.
    pub changes: Option<[u8; 32]>,
}

impl Sending {
    /// Whether a list follows.
    #[must_use]
    pub const fn list(&self) -> bool {
        self.approvals > 1
    }

    /// How many parts follow.
    #[must_use]
    pub fn parts(&self) -> u32 {
        [self.files, self.list(), self.signature, self.draft]
            .into_iter()
            .map(u32::from)
            .fold(self.approvals, u32::saturating_add)
    }

    fn check(&self) -> Result<(), Refusal> {
        let most = u32::try_from(MAX_LISTED).map_err(|_| Refusal::Internal)?;
        in_range(self.approvals, 1, most)?;
        rule(!self.list() || (!self.draft && self.changes.is_none()))
    }

    /// Reads what follows.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Sending, Refusal> {
        let doc = sw_text::parse(bytes, &SENDING_SCHEMA)?;
        let sending = Sending {
            approvals: uint(&doc, "approvals")?,
            files: only_yes(&doc, "files")?,
            signature: only_yes(&doc, "signature")?,
            draft: only_yes(&doc, "draft")?,
            changes: opt_digest(&doc, "changes"),
        };
        sending.check()?;
        rule(only_yes(&doc, "list")? == sending.list())?;
        Ok(sending)
    }

    /// Writes it.
    ///
    /// # Errors
    /// `bad_format` for a number of approvals that is out of range, or a draft or changes beside a list.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("approvals", Value::Uint(self.approvals));
        for (key, there) in [
            ("files", self.files),
            ("list", self.list()),
            ("signature", self.signature),
            ("draft", self.draft),
        ] {
            put_opt(&mut doc, key, there.then_some(Value::Bool(true)));
        }
        put_opt(&mut doc, "changes", self.changes.map(Value::Digest));
        sw_text::write(&doc, &SENDING_SCHEMA)
    }
}

/// What a request is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Of {
    /// An app.
    App {
        /// Its name.
        name: String,
        /// Its environment.
        environment: String,
    },
    /// A container in Docker.
    Docker {
        /// Its id.
        container: [u8; 32],
        /// The environment that the policy gives Docker.
        environment: String,
    },
    /// The server itself: its lock ends.
    Server,
}

impl Of {
    /// Whether an approval can ask this of it (C2 3.1).
    #[must_use]
    pub const fn takes(&self, action: Action) -> bool {
        match (self, action) {
            // Only a click has these two (C2 9.2).
            (_, Action::Lock | Action::SelfOff) => false,
            (Of::Server, Action::Unlock) => true,
            (Of::Server, _) | (_, Action::Unlock) => false,
            (Of::App { .. }, _) => true,
            (Of::Docker { .. }, action) => {
                matches!(action, Action::Start | Action::Stop | Action::Restart)
            }
        }
    }
}

/// One request of `starwalk-proposals`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The name of its section. A writer names it for the first 8 characters of the id. A reader takes what it finds:
    /// whether the two agree is for the reader that shows the list to check.
    pub section: String,
    /// The approval's id.
    pub id: String,
    /// The server.
    pub node: String,
    /// What it is about.
    pub of: Of,
    /// What it asks for.
    pub action: Action,
    /// Who asked.
    pub proposer: String,
    /// When it was made.
    pub created: u64,
    /// When it ends.
    pub expires: u64,
    /// The SHA-256 of the approval.
    pub digest: [u8; 32],
    /// For one that came with others: the SHA-256 of their list.
    pub list: Option<[u8; 32]>,
    /// How many signatures Horizon holds for it.
    pub signatures: u32,
}

/// `starwalk-proposals`: what waits, in order of `created`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposals {
    /// When the list was made.
    pub time: u64,
    /// The requests.
    pub items: Vec<Proposal>,
}

const PROPOSAL: [Field<'static>; 12] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::optional("app", Type::NAME),
    Field::optional("docker", Type::DOCKERID),
    Field::optional("environment", Type::NAME),
    Field::required("action", Type::NAME),
    Field::required("proposer", Type::NAME),
    Field::required("created", Type::TIME),
    Field::required("expires", Type::TIME),
    Field::required("digest", Type::DIGEST),
    Field::optional("list", Type::DIGEST),
    Field::required("signatures", Type::UINT),
];

/// The format of the list of what waits.
pub const PROPOSALS_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-proposals",
    2,
    &[Field::required("time", Type::TIME)],
    &[SectionKind::new("proposal", usize::MAX, &PROPOSAL)],
);

impl Proposal {
    /// The name that a writer gives its section: the first 8 characters of the id.
    #[must_use]
    pub fn short(id: &str) -> String {
        id.chars().take(8).collect()
    }

    fn read(section: &Section) -> Result<Proposal, Refusal> {
        let container = section.get("docker").and_then(Value::as_dockerid).copied();
        let of = match (
            section.string("app"),
            container,
            section.string("environment"),
        ) {
            (Some(name), None, Some(environment)) => Of::App {
                name: name.to_owned(),
                environment: environment.to_owned(),
            },
            (None, Some(container), Some(environment)) => Of::Docker {
                container,
                environment: environment.to_owned(),
            },
            (None, None, None) => Of::Server,
            _ => return Err(Refusal::BadFormat),
        };
        let action = word(section, "action")?;
        rule(of.takes(action))?;
        Ok(Proposal {
            section: section.name().to_owned(),
            id: text(section, "id")?,
            node: text(section, "node")?,
            of,
            action,
            proposer: text(section, "proposer")?,
            created: time(section, "created")?,
            expires: time(section, "expires")?,
            digest: digest(section, "digest")?,
            list: opt_digest(section, "list"),
            signatures: uint(section, "signatures")?,
        })
    }

    fn write(&self) -> Result<Section, Refusal> {
        rule(self.of.takes(self.action))?;
        let mut section = Section::new("proposal", &self.section);
        section.set("id", Value::Id(self.id.clone()));
        section.set("node", Value::Name(self.node.clone()));
        match &self.of {
            Of::App { name, environment } => {
                section.set("app", Value::Name(name.clone()));
                section.set("environment", Value::Name(environment.clone()));
            }
            Of::Docker {
                container,
                environment,
            } => {
                section.set("docker", Value::Dockerid(*container));
                section.set("environment", Value::Name(environment.clone()));
            }
            Of::Server => {}
        }
        section.set("action", Value::Name(self.action.as_str().to_owned()));
        section.set("proposer", Value::Name(self.proposer.clone()));
        section.set("created", Value::Time(self.created));
        section.set("expires", Value::Time(self.expires));
        section.set("digest", Value::Digest(self.digest));
        put_opt(&mut section, "list", self.list.map(Value::Digest));
        section.set("signatures", Value::Uint(self.signatures));
        Ok(section)
    }
}

impl Proposals {
    /// Reads the list. The section names, the order and the ids are the reader's to check: the format holds the keys,
    /// their types and what goes together, and a reader that shows a list does not trust it.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Proposals, Refusal> {
        let doc = sw_text::parse(bytes, &PROPOSALS_SCHEMA)?;
        Ok(Proposals {
            time: time(&doc, "time")?,
            items: doc
                .sections("proposal")
                .map(Proposal::read)
                .collect::<Result<_, _>>()?,
        })
    }

    /// Writes the list.
    ///
    /// # Errors
    /// `bad_format` if two entries have the same section name, or a value is not canonical.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        // A name twice would replace the section before it and lose a request.
        rule(super::all_differ(self.items.iter().map(|one| &one.section)))?;
        let mut doc = Document::new();
        doc.set("time", Value::Time(self.time));
        for item in &self.items {
            doc.add_section(item.write()?);
        }
        sw_text::write(&doc, &PROPOSALS_SCHEMA)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{Action, Of, Proposal, Proposals, Sending};
    use sw_text::Refusal;

    fn example(name: &str) -> Vec<u8> {
        let folder = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/examples/api"
        );
        std::fs::read(format!("{folder}/{name}")).unwrap()
    }

    #[test]
    fn the_examples_read_and_write_the_same() {
        let bytes = example("sending");
        let sending = Sending::parse(&bytes).unwrap();
        assert_eq!((sending.approvals, sending.parts()), (2, 5));
        assert_eq!(sending.to_bytes().unwrap(), bytes);
        let bytes = example("proposals");
        let list = Proposals::parse(&bytes).unwrap();
        assert_eq!(list.items.len(), 3);
        for one in &list.items {
            assert_eq!(one.section, Proposal::short(&one.id));
        }
        assert_eq!(list.to_bytes().unwrap(), bytes);
    }

    #[test]
    fn a_list_comes_with_two_and_a_draft_with_one() {
        let one = Sending {
            approvals: 1,
            files: true,
            signature: true,
            draft: true,
            changes: Some([7; 32]),
        };
        assert_eq!(one.parts(), 4);
        assert_eq!(Sending::parse(&one.to_bytes().unwrap()).unwrap(), one);
        for broken in [
            Sending {
                approvals: 0,
                ..one
            },
            Sending {
                approvals: 25,
                ..one
            },
            Sending {
                approvals: 2,
                changes: None,
                ..one
            },
            Sending {
                approvals: 2,
                draft: false,
                ..one
            },
        ] {
            assert_eq!(broken.to_bytes(), Err(Refusal::BadFormat));
        }
    }

    #[test]
    fn a_request_asks_only_what_goes_with_what_it_is_about() {
        let mut list = Proposals::parse(&example("proposals")).unwrap();
        list.items.truncate(1);
        let name = || "photos".to_owned();
        let app = Of::App {
            name: name(),
            environment: name(),
        };
        let docker = Of::Docker {
            container: [1; 32],
            environment: name(),
        };
        let mut taken = Vec::new();
        for (of, word) in [(app, "app"), (docker, "docker"), (Of::Server, "server")] {
            for action in Action::ALL {
                list.items[0].of = of.clone();
                list.items[0].action = *action;
                if list.to_bytes().is_ok() {
                    taken.push(format!("{word} {}", action.as_str()));
                }
            }
        }
        let of_apps = [
            "backup",
            "deploy",
            "move-back",
            "remove",
            "restart",
            "restore",
            "start",
            "stop",
            "undo",
            "update",
        ];
        let mut wanted: Vec<String> = of_apps.map(|word| format!("app {word}")).to_vec();
        wanted.extend(["restart", "start", "stop"].map(|word| format!("docker {word}")));
        wanted.push("server unlock".to_owned());
        assert_eq!(taken, wanted);
    }

    #[test]
    fn two_with_the_same_start_are_not_written() {
        let mut list = Proposals::parse(&example("proposals")).unwrap();
        let first = list.items[0].clone();
        list.items.push(first);
        assert_eq!(list.to_bytes(), Err(Refusal::BadFormat));
    }
}
