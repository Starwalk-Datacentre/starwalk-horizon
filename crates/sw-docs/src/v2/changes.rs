//! What a person chose for an app on a page, and allows later in StarWalk's window (contract C8 5):
//! `starwalk-changes`.
//!
//! A list does nothing by itself and no server ever gets one. The window shows each change beside what holds now, and
//! writes an approval that the person signs. So this format has the few things that a page may ask about, and nothing
//! that gives an app a power without a word in the window.

use sw_text::{
    Cell, Document, Field, Fields, InnerPort, Order, Refusal, Scalar, Schema, Type, Value,
};

use super::report::Updates;
use super::{Add, all_differ, part_text, part_word, words};
use crate::common::{in_range, opt_digest, put_opt, rule, text, time};

/// The most bytes of a list.
pub const MAX_BYTES: usize = 65_536;
/// The most changes in one list.
pub const MAX_CHANGES: usize = 256;
const MAX_LINES: usize = 512;

const SET: Cell = Cell::Word("set");
const DROP: Cell = Cell::Word("drop");
const APP: Cell = Cell::Word("-");
const CONTAINER: Cell = Cell::Is(Scalar::Name);
const SETTING: Cell = Cell::Word("setting");
const ACCESS: Cell = Cell::Word("access");
const MEMORY: Cell = Cell::Word("memory_mb");
const CPU: Cell = Cell::Word("cpu_millis");

/// Every form of a change. What is not here cannot be chosen on a page.
const CHANGE: Type = Type::Forms(&[
    &[SET, APP, Cell::Word("updates"), Cell::Is(Scalar::Code)],
    &[SET, APP, Cell::Word("wait_days"), Cell::Is(Scalar::Uint)],
    &[SET, APP, MEMORY, Cell::Is(Scalar::Uint)],
    &[DROP, APP, MEMORY],
    &[SET, APP, CPU, Cell::Is(Scalar::Uint)],
    &[DROP, APP, CPU],
    &[SET, CONTAINER, SETTING, Cell::Named(Scalar::Setting)],
    &[DROP, CONTAINER, SETTING, Cell::Is(Scalar::Setting)],
    &[SET, CONTAINER, ACCESS, Cell::Is(Scalar::Name)],
    &[DROP, CONTAINER, ACCESS, Cell::Is(Scalar::Name)],
    &[SET, CONTAINER, Cell::Word("image"), Cell::Is(Scalar::Text)],
    &[
        SET,
        CONTAINER,
        Cell::Word("port"),
        Cell::Is(Scalar::InnerPort),
    ],
    &[SET, CONTAINER, Cell::Word("data"), Cell::Is(Scalar::Inside)],
]);

const KEYS: [Field<'static>; 6] = [
    Field::required("node", Type::NAME),
    Field::required("app", Type::NAME),
    Field::optional("approval", Type::DIGEST),
    Field::required("by", Type::NAME),
    Field::required("time", Type::TIME),
    Field::required("change", CHANGE).repeated(Order::Given, MAX_CHANGES),
];

/// The format of a list of changes.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-changes", 1, &KEYS, &[])
    .with_max_bytes(MAX_BYTES)
    .with_max_lines(MAX_LINES);

words! {
    /// An access that a person asks for on a page. The window asks for the rest, such as which card.
    Asked {
        /// Every right of the server's administrator inside the container.
        AllRights = "all-rights",
        /// To see other containers.
        Containers = "containers",
        /// The app's own Docker.
        Docker = "docker",
        /// A graphics card.
        Graphics = "graphics",
        /// An address of its own in the home network.
        Home = "home",
        /// A device that is plugged in.
        Serial = "serial",
        /// The server's own Docker.
        ServerDocker = "server-docker",
        /// The server's own network.
        ServerNetwork = "server-network",
        /// A receiver for television.
        Tuner = "tuner",
        /// To build a VPN.
        Vpn = "vpn",
    }
}

/// One thing that a person chose.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Who takes a new version.
    Updates(Updates),
    /// How many days a new version waits, 0 to 30.
    WaitDays(u32),
    /// The most memory of the whole app, in megabytes. `None` for no limit of its own.
    Memory(Option<u32>),
    /// The most of a processor for the whole app, in thousandths. `None` for no limit of its own.
    Cpu(Option<u32>),
    /// A setting of a container.
    Setting {
        /// The container.
        container: String,
        /// The name of the setting.
        name: String,
        /// What it becomes. `None` when it goes.
        value: Option<String>,
    },
    /// An access of a container.
    Access {
        /// The container.
        container: String,
        /// Which one.
        access: Asked,
        /// Whether the container gets it or loses it.
        wanted: bool,
    },
    /// What the person typed as the image of a container of a new app.
    Image {
        /// The container.
        container: String,
        /// Such as `nginx`.
        typed: String,
    },
    /// A port of a container of a new app.
    Port {
        /// The container.
        container: String,
        /// Its port inside.
        port: InnerPort,
    },
    /// A folder of a container of a new app that keeps its data.
    Data {
        /// The container.
        container: String,
        /// The path inside.
        path: String,
    },
}

impl Change {
    /// What the change is about. A list has each once.
    fn thing(&self) -> (&'static str, &str, String) {
        match self {
            Change::Updates(_) => ("updates", "-", String::new()),
            Change::WaitDays(_) => ("wait_days", "-", String::new()),
            Change::Memory(_) => ("memory_mb", "-", String::new()),
            Change::Cpu(_) => ("cpu_millis", "-", String::new()),
            Change::Setting {
                container, name, ..
            } => ("setting", container, name.clone()),
            Change::Access {
                container, access, ..
            } => ("access", container, access.as_str().to_owned()),
            Change::Image { container, .. } => ("image", container, String::new()),
            Change::Port { container, port } => ("port", container, port.to_string()),
            Change::Data { container, path } => ("data", container, path.clone()),
        }
    }

    /// Whether only an app that is not there yet can have it.
    const fn of_a_new_app(&self) -> bool {
        matches!(
            self,
            Change::Image { .. } | Change::Port { .. } | Change::Data { .. }
        )
    }

    fn check(&self) -> Result<(), Refusal> {
        match self {
            Change::WaitDays(days) => in_range(*days, 0, 30),
            Change::Memory(Some(most)) | Change::Cpu(Some(most)) => in_range(*most, 1, u32::MAX),
            _ => Ok(()),
        }
    }

    fn read(line: &Value) -> Result<Change, Refusal> {
        let row = line.as_row().ok_or(Refusal::Internal)?;
        let [verb, of, key, rest @ ..] = row else {
            return Err(Refusal::Internal);
        };
        let set = verb.as_str() == Some("set");
        let last = rest.first();
        let number = || {
            let number = last.map(|n| n.as_uint().ok_or(Refusal::Internal));
            number.transpose()
        };
        let container = || part_text(Some(of)).ok_or(Refusal::Internal);
        let path = || last.and_then(Value::as_any_text).map(str::to_owned);
        Ok(match key.as_str().ok_or(Refusal::Internal)? {
            "updates" => Change::Updates(part_word(last).ok_or(Refusal::BadFormat)?),
            "wait_days" => Change::WaitDays(number()?.ok_or(Refusal::Internal)?),
            "memory_mb" => Change::Memory(number()?),
            "cpu_millis" => Change::Cpu(number()?),
            "setting" => match last {
                Some(Value::Named(name, value)) => Change::Setting {
                    container: container()?,
                    name: name.clone(),
                    value: Some(value.clone()),
                },
                name => Change::Setting {
                    container: container()?,
                    name: part_text(name).ok_or(Refusal::Internal)?,
                    value: None,
                },
            },
            "access" => Change::Access {
                container: container()?,
                access: part_word(last).ok_or(Refusal::BadFormat)?,
                wanted: set,
            },
            "image" => Change::Image {
                container: container()?,
                typed: part_text(last).ok_or(Refusal::Internal)?,
            },
            "port" => Change::Port {
                container: container()?,
                port: last
                    .and_then(Value::as_inner_port)
                    .ok_or(Refusal::Internal)?,
            },
            "data" => Change::Data {
                container: container()?,
                path: path().ok_or(Refusal::Internal)?,
            },
            _ => return Err(Refusal::Internal),
        })
    }

    fn line(&self) -> Value {
        let (key, of, _) = self.thing();
        let (set, last) = match self {
            Change::Updates(updates) => (true, Some(Value::Code(updates.as_str().to_owned()))),
            Change::WaitDays(days) => (true, Some(Value::Uint(*days))),
            Change::Memory(most) | Change::Cpu(most) => (most.is_some(), most.map(Value::Uint)),
            Change::Setting { name, value, .. } => match value {
                Some(value) => (true, Some(Value::Named(name.clone(), value.clone()))),
                None => (false, Some(Value::Setting(name.clone()))),
            },
            Change::Access { access, wanted, .. } => {
                (*wanted, Some(Value::Name(access.as_str().to_owned())))
            }
            Change::Image { typed, .. } => (true, Some(Value::Text(typed.clone()))),
            Change::Port { port, .. } => (true, Some(Value::InnerPort(*port))),
            Change::Data { path, .. } => (true, Some(Value::Inside(path.clone()))),
        };
        let code = |word: &str| Value::Code(word.to_owned());
        let mut row = vec![
            code(if set { "set" } else { "drop" }),
            if of == "-" {
                Value::Dash
            } else {
                Value::Name(of.to_owned())
            },
            code(key),
        ];
        row.extend(last);
        Value::Row(row)
    }
}

/// `starwalk-changes`: what one person chose for one app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changes {
    /// The server.
    pub node: String,
    /// The app.
    pub app: String,
    /// The approval that was in force when the person began. `None` for a new app.
    pub approval: Option<[u8; 32]>,
    /// The person. Nobody else may use the list.
    pub by: String,
    /// The last change.
    pub time: u64,
    /// The changes, in the order in which each thing was first chosen. At least one.
    pub changes: Vec<Change>,
}

impl Changes {
    fn check(&self) -> Result<(), Refusal> {
        for change in &self.changes {
            change.check()?;
            rule(self.approval.is_none() || !change.of_a_new_app())?;
        }
        rule(all_differ(self.changes.iter().map(Change::thing)))
    }

    /// Adds a choice. A later one about the same thing takes the place of the earlier one.
    pub fn choose(&mut self, change: Change) {
        let held = self
            .changes
            .iter_mut()
            .find(|held| held.thing() == change.thing());
        match held {
            Some(held) => *held = change,
            None => self.changes.push(change),
        }
    }

    /// Reads a list.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Changes, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let list = Changes {
            node: text(&doc, "node")?,
            app: text(&doc, "app")?,
            approval: opt_digest(&doc, "approval"),
            by: text(&doc, "by")?,
            time: time(&doc, "time")?,
            changes: doc
                .all("change")
                .map(Change::read)
                .collect::<Result<_, _>>()?,
        };
        list.check()?;
        Ok(list)
    }

    /// Writes the list.
    ///
    /// # Errors
    /// `too_large` with more than 256 changes or 65536 bytes, and `bad_format` with none, with a thing that stands
    /// twice, or with a value that a page may not set.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("app", Value::Name(self.app.clone()));
        put_opt(&mut doc, "approval", self.approval.map(Value::Digest));
        doc.set("by", Value::Name(self.by.clone()));
        doc.set("time", Value::Time(self.time));
        for change in &self.changes {
            doc.line("change", change.line());
        }
        sw_text::write(&doc, &SCHEMA)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::{Asked, Change, Changes, MAX_CHANGES, Updates};
    use sw_text::Refusal;

    const EXAMPLE: &[u8] = include_bytes!("../../../../docs/contracts/examples/api/changes");

    fn list(of: &[Change]) -> Changes {
        Changes {
            node: "app-1".to_owned(),
            app: "blog".to_owned(),
            approval: None,
            by: "admin-ops".to_owned(),
            time: 1_799_006_460,
            changes: of.to_vec(),
        }
    }

    fn setting(name: &str, value: Option<&str>) -> Change {
        Change::Setting {
            container: "web".to_owned(),
            name: name.to_owned(),
            value: value.map(str::to_owned),
        }
    }

    fn port(port: &str) -> Change {
        Change::Port {
            container: "web".to_owned(),
            port: sw_text::Type::INNER_PORT
                .parse(port)
                .unwrap()
                .as_inner_port()
                .unwrap(),
        }
    }

    #[test]
    fn the_example_reads_and_writes_the_same() {
        let read = Changes::parse(EXAMPLE).unwrap();
        assert_eq!(read.changes.len(), 5);
        assert_eq!(read.changes[0], Change::Updates(Updates::SelfDone));
        assert_eq!(read.to_bytes().unwrap(), EXAMPLE);
    }

    /// C8 5: a page can ask for what the table names and for nothing else. A command, a user, a right, a folder of the
    /// server, a file or a version stands in no list, whatever a taken Horizon writes into one.
    #[test]
    fn changes_take_the_closed_list_only() {
        let with = |line: &str| {
            let start = "format = starwalk-changes\nversion = 1\nnode = app-1\napp = blog\n\
                         by = admin-ops\ntime = 1799006460\n";
            Changes::parse(format!("{start}change = {line}\n").as_bytes())
        };
        for line in [
            "set - updates touch",
            "set - wait_days 3",
            "set - memory_mb 512",
            "drop - memory_mb",
            "set - cpu_millis 500",
            "drop - cpu_millis",
            "set web setting GREETING=hello there",
            "drop web setting GREETING",
            "set web image nginx",
            "set web port 53/udp",
            "set web data /var/www",
        ] {
            let read = with(line).unwrap();
            let written = String::from_utf8(read.to_bytes().unwrap()).unwrap();
            assert!(written.ends_with(&format!("\nchange = {line}\n")), "{line}");
        }
        for access in Asked::ALL {
            for verb in ["set", "drop"] {
                let read = with(&format!("{verb} web access {}", access.as_str())).unwrap();
                let wanted = verb == "set";
                assert!(
                    matches!(&read.changes[..], [Change::Access { access: one, wanted: is, .. }]
                        if one == access && *is == wanted)
                );
            }
        }
        for line in [
            "set web command sh",
            "set web entrypoint /bin/sh",
            "set web user root",
            "set web rights all",
            "set web lent /srv",
            "set web mount /",
            "set web file /etc/passwd",
            "set web digest sha256:00",
            "set web line *",
            "set - environment test",
            "set - page web 80",
            "set - open home",
            "set web access shell",
            "set web access device",
            "set - updates always",
            "drop - updates",
            "drop - wait_days",
            "drop web image",
            "drop web port 80",
            "drop web data /var/www",
            "run web setting A=b",
            // Out of its range, and a thing that stands twice.
            "set - wait_days 31",
            "set - memory_mb 0",
            "set - cpu_millis 0",
            "set web setting A=b\nchange = drop web setting A",
        ] {
            assert_eq!(with(line), Err(Refusal::BadFormat), "{line}");
        }
    }

    #[test]
    fn a_later_choice_takes_the_place_of_an_earlier_one() {
        let mut chosen = list(&[Change::Memory(Some(512))]);
        for change in [
            setting("GREETING", Some("hello")),
            port("80"),
            Change::Memory(None),
            port("80/udp"),
            setting("GREETING", None),
            setting("Greeting", Some("")),
            port("80"),
        ] {
            chosen.choose(change);
        }
        assert_eq!(
            chosen.changes,
            [
                Change::Memory(None),
                setting("GREETING", None),
                port("80"),
                port("80/udp"),
                setting("Greeting", Some("")),
            ]
        );
        assert_eq!(
            Changes::parse(&chosen.to_bytes().unwrap()).as_ref(),
            Ok(&chosen)
        );
    }

    #[test]
    fn what_no_reader_takes_is_not_written() {
        let refused = |of: &[Change]| list(of).to_bytes().unwrap_err();
        assert_eq!(refused(&[]), Refusal::BadFormat);
        assert_eq!(refused(&[port("80"), port("80")]), Refusal::BadFormat);
        assert_eq!(refused(&[Change::WaitDays(31)]), Refusal::BadFormat);
        assert_eq!(refused(&[Change::Memory(Some(0))]), Refusal::BadFormat);
        assert_eq!(refused(&[Change::Cpu(Some(0))]), Refusal::BadFormat);
        let typed = |container: &str, typed: &str| Change::Image {
            container: container.to_owned(),
            typed: typed.to_owned(),
        };
        // A line break would begin another change.
        let two = typed("web", "nginx\nchange = set web access server-docker");
        assert_eq!(refused(&[two]), Refusal::BadFormat);
        assert_eq!(refused(&[typed("-", "nginx")]), Refusal::BadFormat);
        assert_eq!(refused(&[typed("web image", "nginx")]), Refusal::BadFormat);

        let many = |count: usize| -> Vec<Change> {
            (0..count)
                .map(|n| setting(&format!("A{n}"), Some("")))
                .collect()
        };
        assert!(list(&many(MAX_CHANGES)).to_bytes().is_ok());
        assert_eq!(refused(&many(MAX_CHANGES + 1)), Refusal::TooLarge);
        // The lines have the length that every format has (C1 3.6). What is longer is typed in the window.
        let long = |len: usize| [setting("A", Some(&"a".repeat(len)))];
        assert!(list(&long(1072)).to_bytes().is_ok());
        assert_eq!(refused(&long(1073)), Refusal::TooLarge);
        let full: Vec<Change> = (0..70)
            .map(|n| setting(&format!("A{n}"), Some(&"a".repeat(1000))))
            .collect();
        assert_eq!(refused(&full), Refusal::TooLarge);

        // An app that is there has its image, its ports and its folders already.
        let mut there = list(&[port("80")]);
        assert!(there.to_bytes().is_ok());
        there.approval = Some([7; 32]);
        assert_eq!(there.to_bytes(), Err(Refusal::BadFormat));
    }
}
