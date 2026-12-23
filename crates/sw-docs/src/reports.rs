//! What a node signs (contract C6): `starwalk-receipt`, `starwalk-report` and `starwalk-logs`.
//!
//! The rules here are those that the bytes of one document decide. The chain of receipts, the
//! freshness of a report and the body of a logs answer are checked by `sw-journal`.

use sw_text::{Document, Field, Fields, Image, Refusal, Schema, Section, SectionKind, Type, Value};

use crate::common::{
    boolean, digest, image, in_range, one_of, opt_digest, port_opt, put_opt, rule, text, time,
    uint, version,
};

/// The refusal codes that a receipt may give: those of C1 7, C2 5 and C4 5.
pub const REFUSAL_CODES: [&str; 25] = [
    "too_large",
    "bad_format",
    "bad_version",
    "bad_signature",
    "unknown_signer",
    "expired",
    "not_yet",
    "clock",
    "busy",
    "internal",
    "key_type_denied",
    "wrong_node",
    "unknown_environment",
    "wrong_environment",
    "touch_required",
    "verify_required",
    "scope_denied",
    "not_enough_signers",
    "replayed",
    "old_generation",
    "generation_gap",
    "state_lost",
    "policy_denied",
    "old_version",
    "power_widened",
];

/// The codes that a receipt may give beside `ok` and the refusals (C6 5).
pub const OUTCOME_CODES: [&str; 7] = [
    "health_failed",
    "pull_failed",
    "digest_mismatch",
    "start_failed",
    "journal_reset",
    "policy_changed",
    "interrupted",
];

/// What became of an item (C6 5).
pub const RESULTS: [&str; 6] = [
    "applied",
    "refused",
    "rolled_back",
    "failed",
    "installed",
    "changed",
];

/// The most bytes in a receipt.
pub const RECEIPT_MAX_BYTES: usize = 16_384;

/// The most signature sections in a receipt.
pub const MAX_SIGNATURES: usize = 8;

/// The most bytes in a report.
pub const REPORT_MAX_BYTES: usize = 524_288;

/// The most apps in a report.
pub const MAX_APPS: usize = 200;

/// The most lines in a logs body.
pub const LOG_MAX_LINES: u32 = 1000;

/// The most bytes in a logs body.
pub const LOG_MAX_BYTES: u32 = 131_072;

/// What a receipt is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiptKind {
    /// An intent (C2).
    Intent,
    /// A policy bundle (C4).
    Bundle,
    /// A local event: a hand edit of the policy, a journal that was reset.
    Local,
}

impl ReceiptKind {
    /// The word as the documents write it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReceiptKind::Intent => "intent",
            ReceiptKind::Bundle => "bundle",
            ReceiptKind::Local => "local",
        }
    }
}

/// One `[signature n]` section of a receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptSignature {
    /// The fingerprint of the signing key, or of the key that a file that did not verify claims.
    pub key: Option<[u8; 32]>,
    /// The person, when a key of the policy verified the signature.
    pub person: Option<String>,
    /// The flags byte of a hardware key.
    pub flags: Option<u32>,
    /// The counter of a hardware key.
    pub counter: Option<u32>,
    /// `counted`, a refusal code, or `verified`.
    pub result: String,
}

/// `starwalk-receipt`: what the node decided about one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    /// The node.
    pub node: String,
    /// The journal epoch.
    pub epoch: u32,
    /// The place in the epoch, from 1.
    pub rseq: u32,
    /// The SHA-256 of the receipt before this one, zeros for the first of an epoch.
    pub prev: [u8; 32],
    /// When the helper decided.
    pub time: u64,
    /// Intent, bundle or local event.
    pub kind: ReceiptKind,
    /// The SHA-256 of the intent, the policy, or (for `local`) the policy file now in force.
    pub digest: [u8; 32],
    /// The intent's id. Only for an intent.
    pub reference: Option<String>,
    /// One of [`RESULTS`].
    pub result: String,
    /// `ok`, a refusal code or an outcome code.
    pub code: String,
    /// The policy in force after the decision.
    pub policy_version: u32,
    /// The app. Only for an intent.
    pub app: Option<String>,
    /// The generation. Only for an intent.
    pub generation: Option<u32>,
    /// What each signature file counted for, in the order they arrived.
    pub signatures: Vec<ReceiptSignature>,
}

const RECEIPT_TOP: [Field<'static>; 13] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("rseq", Type::UINT),
    Field::required("prev", Type::DIGEST),
    Field::required("time", Type::TIME),
    Field::required("kind", Type::CODE),
    Field::required("digest", Type::DIGEST),
    Field::optional("ref", Type::ID),
    Field::required("result", Type::CODE),
    Field::required("code", Type::CODE),
    Field::required("policy_version", Type::UINT),
    Field::optional("app", Type::NAME),
    Field::optional("generation", Type::UINT),
];
const RECEIPT_SIGNATURE: [Field<'static>; 5] = [
    Field::optional("key", Type::KEYFP),
    Field::optional("person", Type::NAME),
    Field::optional("flags", Type::UINT),
    Field::optional("counter", Type::UINT),
    Field::required("result", Type::CODE),
];
const RECEIPT_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new(
    "signature",
    MAX_SIGNATURES,
    &RECEIPT_SIGNATURE,
)];

/// The format of a receipt.
pub const RECEIPT_SCHEMA: Schema<'static> =
    Schema::new("starwalk-receipt", 1, &RECEIPT_TOP, &RECEIPT_SECTIONS)
        .with_max_bytes(RECEIPT_MAX_BYTES);

impl Receipt {
    /// Reads a receipt. The signature over it is checked first, by whoever holds the node's key.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Receipt, Refusal> {
        let doc = sw_text::parse(bytes, &RECEIPT_SCHEMA)?;
        let kind = match text(&doc, "kind")?.as_str() {
            "intent" => ReceiptKind::Intent,
            "bundle" => ReceiptKind::Bundle,
            "local" => ReceiptKind::Local,
            _ => return Err(Refusal::BadFormat),
        };
        let mut signatures = Vec::new();
        for (number, section) in doc.sections("signature").enumerate() {
            rule(section.name() == (number + 1).to_string())?;
            signatures.push(ReceiptSignature {
                key: section.get("key").and_then(Value::as_keyfp).copied(),
                person: section.string("person").map(str::to_owned),
                flags: section.uint("flags"),
                counter: section.uint("counter"),
                result: text(section, "result")?,
            });
        }
        let receipt = Receipt {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            rseq: uint(&doc, "rseq")?,
            prev: digest(&doc, "prev")?,
            time: time(&doc, "time")?,
            kind,
            digest: digest(&doc, "digest")?,
            reference: doc.string("ref").map(str::to_owned),
            result: text(&doc, "result")?,
            code: text(&doc, "code")?,
            policy_version: uint(&doc, "policy_version")?,
            app: doc.string("app").map(str::to_owned),
            generation: doc.uint("generation"),
            signatures,
        };
        receipt.check()?;
        Ok(receipt)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.rseq >= 1)?;
        one_of(&self.result, &RESULTS)?;
        rule(
            self.code == "ok"
                || REFUSAL_CODES.contains(&self.code.as_str())
                || OUTCOME_CODES.contains(&self.code.as_str()),
        )?;
        rule(
            self.kind == ReceiptKind::Intent
                || (self.reference.is_none() && self.app.is_none() && self.generation.is_none()),
        )?;
        rule(self.signatures.len() <= MAX_SIGNATURES)?;
        for signature in &self.signatures {
            rule(
                signature.result == "counted"
                    || signature.result == "verified"
                    || REFUSAL_CODES.contains(&signature.result.as_str()),
            )?;
        }
        Ok(())
    }

    /// Writes the receipt in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a value or a combination that the format does not allow, and `too_large`
    /// over 16384 bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("rseq", Value::Uint(self.rseq));
        doc.set("prev", Value::Digest(self.prev));
        doc.set("time", Value::Time(self.time));
        doc.set("kind", Value::Code(self.kind.as_str().to_owned()));
        doc.set("digest", Value::Digest(self.digest));
        put_opt(&mut doc, "ref", self.reference.clone().map(Value::Id));
        doc.set("result", Value::Code(self.result.clone()));
        doc.set("code", Value::Code(self.code.clone()));
        doc.set("policy_version", Value::Uint(self.policy_version));
        put_opt(&mut doc, "app", self.app.clone().map(Value::Name));
        put_opt(&mut doc, "generation", self.generation.map(Value::Uint));
        for (number, signature) in self.signatures.iter().enumerate() {
            let mut section = Section::new("signature", &(number + 1).to_string());
            put_opt(&mut section, "key", signature.key.map(Value::Keyfp));
            put_opt(
                &mut section,
                "person",
                signature.person.clone().map(Value::Name),
            );
            put_opt(&mut section, "flags", signature.flags.map(Value::Uint));
            put_opt(&mut section, "counter", signature.counter.map(Value::Uint));
            section.set("result", Value::Code(signature.result.clone()));
            doc.add_section(section);
        }
        sw_text::write(&doc, &RECEIPT_SCHEMA)
    }
}

/// One `[app <name>]` section of a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportApp {
    /// The app.
    pub name: String,
    /// Its environment.
    pub environment: String,
    /// The highest generation accepted for it.
    pub generation: u32,
    /// The image that is running.
    pub image: Image,
    /// `running`, `starting`, `failed` or `stopped`.
    pub state: String,
    /// Since when it has been in this state.
    pub since: u64,
    /// How often it was restarted.
    pub restarts: u32,
    /// The host port on the loopback, while the app has one.
    pub port: Option<u16>,
}

/// `starwalk-report`: the node's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The node.
    pub node: String,
    /// The journal epoch.
    pub epoch: u32,
    /// The report's number in the epoch, from 1.
    pub seq: u32,
    /// When it was made.
    pub time: u64,
    /// The newest receipt's `rseq`, 0 if none.
    pub rseq: u32,
    /// The digest of that receipt, zeros if none.
    pub rdigest: [u8; 32],
    /// The helper's version, which is the agent's too.
    pub agent_version: (u16, u16, u16),
    /// The policy in force, 0 if none.
    pub policy_version: u32,
    /// The SHA-256 of the policy file in force.
    pub policy_digest: [u8; 32],
    /// `bundle`, `local` or `none`.
    pub policy_source: String,
    /// The longest life of an intent under the policy in force, 60 to 86400 seconds. `None` with no policy, and from a
    /// helper of before revision 21.
    pub max_validity: Option<u32>,
    /// `ok`, `quarantine`, `policy_invalid` or `no_policy`.
    pub state: String,
    /// The kernel reports a synchronised clock.
    pub clock_synced: bool,
    /// When the node's TLS certificate ends, as the agent gives it.
    pub cert_expires: u64,
    /// Seconds.
    pub uptime: u32,
    /// The operating system.
    pub os: String,
    /// The kernel.
    pub kernel: String,
    /// The machine.
    pub arch: String,
    /// The container runtime.
    pub runtime: String,
    /// 0 to 100.
    pub cpu_percent: u32,
    /// 0 to 100.
    pub memory_percent: u32,
    /// 0 to 100.
    pub disk_percent: u32,
    /// The apps, up to 200.
    pub apps: Vec<ReportApp>,
}

const REPORT_TOP: [Field<'static>; 22] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("seq", Type::UINT),
    Field::required("time", Type::TIME),
    Field::required("rseq", Type::UINT),
    Field::required("rdigest", Type::DIGEST),
    Field::required("agent_version", Type::VERSION),
    Field::required("policy_version", Type::UINT),
    Field::required("policy_digest", Type::DIGEST),
    Field::required("policy_source", Type::CODE),
    Field::optional("max_validity", Type::UINT),
    Field::required("state", Type::CODE),
    Field::required("clock_synced", Type::BOOL),
    Field::required("cert_expires", Type::TIME),
    Field::required("uptime", Type::UINT),
    Field::required("os", Type::TEXT),
    Field::required("kernel", Type::TEXT),
    Field::required("arch", Type::TEXT),
    Field::required("runtime", Type::TEXT),
    Field::required("cpu_percent", Type::UINT),
    Field::required("memory_percent", Type::UINT),
    Field::required("disk_percent", Type::UINT),
];
const REPORT_APP: [Field<'static>; 7] = [
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::required("image", Type::IMAGE),
    Field::required("state", Type::CODE),
    Field::required("since", Type::TIME),
    Field::required("restarts", Type::UINT),
    Field::optional("port", Type::PORT),
];
const REPORT_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("app", MAX_APPS, &REPORT_APP)];

/// The format of a report.
pub const REPORT_SCHEMA: Schema<'static> =
    Schema::new("starwalk-report", 1, &REPORT_TOP, &REPORT_SECTIONS)
        .with_max_bytes(REPORT_MAX_BYTES);

impl Report {
    /// Reads a report.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Report, Refusal> {
        let doc = sw_text::parse(bytes, &REPORT_SCHEMA)?;
        let mut apps = Vec::new();
        for section in doc.sections("app") {
            apps.push(ReportApp {
                name: section.name().to_owned(),
                environment: text(section, "environment")?,
                generation: uint(section, "generation")?,
                image: image(section, "image")?,
                state: text(section, "state")?,
                since: time(section, "since")?,
                restarts: uint(section, "restarts")?,
                port: port_opt(section, "port"),
            });
        }
        let report = Report {
            node: text(&doc, "node")?,
            epoch: uint(&doc, "epoch")?,
            seq: uint(&doc, "seq")?,
            time: time(&doc, "time")?,
            rseq: uint(&doc, "rseq")?,
            rdigest: digest(&doc, "rdigest")?,
            agent_version: version(&doc, "agent_version")?,
            policy_version: uint(&doc, "policy_version")?,
            policy_digest: digest(&doc, "policy_digest")?,
            policy_source: text(&doc, "policy_source")?,
            max_validity: doc.uint("max_validity"),
            state: text(&doc, "state")?,
            clock_synced: boolean(&doc, "clock_synced")?,
            cert_expires: time(&doc, "cert_expires")?,
            uptime: uint(&doc, "uptime")?,
            os: text(&doc, "os")?,
            kernel: text(&doc, "kernel")?,
            arch: text(&doc, "arch")?,
            runtime: text(&doc, "runtime")?,
            cpu_percent: uint(&doc, "cpu_percent")?,
            memory_percent: uint(&doc, "memory_percent")?,
            disk_percent: uint(&doc, "disk_percent")?,
            apps,
        };
        report.check()?;
        Ok(report)
    }

    fn check(&self) -> Result<(), Refusal> {
        rule(self.seq >= 1)?;
        one_of(&self.policy_source, &["bundle", "local", "none"])?;
        one_of(
            &self.state,
            &["ok", "quarantine", "policy_invalid", "no_policy"],
        )?;
        if let Some(longest) = self.max_validity {
            in_range(longest, 60, 86_400)?;
        }
        in_range(self.cpu_percent, 0, 100)?;
        in_range(self.memory_percent, 0, 100)?;
        in_range(self.disk_percent, 0, 100)?;
        rule(self.apps.len() <= MAX_APPS)?;
        for app in &self.apps {
            one_of(&app.state, &["running", "starting", "failed", "stopped"])?;
        }
        Ok(())
    }

    /// Writes the report in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a value that the format does not allow or two apps of one name, and
    /// `too_large` over a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("epoch", Value::Uint(self.epoch));
        doc.set("seq", Value::Uint(self.seq));
        doc.set("time", Value::Time(self.time));
        doc.set("rseq", Value::Uint(self.rseq));
        doc.set("rdigest", Value::Digest(self.rdigest));
        let (a, b, c) = self.agent_version;
        doc.set("agent_version", Value::Version(a, b, c));
        doc.set("policy_version", Value::Uint(self.policy_version));
        doc.set("policy_digest", Value::Digest(self.policy_digest));
        doc.set("policy_source", Value::Code(self.policy_source.clone()));
        put_opt(&mut doc, "max_validity", self.max_validity.map(Value::Uint));
        doc.set("state", Value::Code(self.state.clone()));
        doc.set("clock_synced", Value::Bool(self.clock_synced));
        doc.set("cert_expires", Value::Time(self.cert_expires));
        doc.set("uptime", Value::Uint(self.uptime));
        doc.set("os", Value::Text(self.os.clone()));
        doc.set("kernel", Value::Text(self.kernel.clone()));
        doc.set("arch", Value::Text(self.arch.clone()));
        doc.set("runtime", Value::Text(self.runtime.clone()));
        doc.set("cpu_percent", Value::Uint(self.cpu_percent));
        doc.set("memory_percent", Value::Uint(self.memory_percent));
        doc.set("disk_percent", Value::Uint(self.disk_percent));
        for (number, app) in self.apps.iter().enumerate() {
            // A name twice would replace the section before it and lose an app.
            rule(!self.apps.iter().take(number).any(|a| a.name == app.name))?;
            let mut section = Section::new("app", &app.name);
            section.set("environment", Value::Name(app.environment.clone()));
            section.set("generation", Value::Uint(app.generation));
            section.set("image", Value::Image(app.image.clone()));
            section.set("state", Value::Code(app.state.clone()));
            section.set("since", Value::Time(app.since));
            section.set("restarts", Value::Uint(app.restarts));
            put_opt(&mut section, "port", app.port.map(Value::Port));
            doc.add_section(section);
        }
        sw_text::write(&doc, &REPORT_SCHEMA)
    }
}

/// `starwalk-logs`: the header of a logs answer. The body is bound to it through `body`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logs {
    /// The node.
    pub node: String,
    /// The id of the `READ` it answers.
    pub id: String,
    /// The app.
    pub app: String,
    /// When it was made.
    pub time: u64,
    /// Lines in the body.
    pub lines: u32,
    /// Bytes in the body.
    pub bytes: u32,
    /// There was more than the limit.
    pub truncated: bool,
    /// The SHA-256 of the body.
    pub body: [u8; 32],
}

const LOGS: [Field<'static>; 8] = [
    Field::required("node", Type::NAME),
    Field::required("id", Type::ID),
    Field::required("app", Type::NAME),
    Field::required("time", Type::TIME),
    Field::required("lines", Type::UINT),
    Field::required("bytes", Type::UINT),
    Field::required("truncated", Type::BOOL),
    Field::required("body", Type::DIGEST),
];

/// The format of a logs header.
pub const LOGS_SCHEMA: Schema<'static> = Schema::new("starwalk-logs", 1, &LOGS, &[]);

impl Logs {
    /// Reads a logs header.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Logs, Refusal> {
        let doc = sw_text::parse(bytes, &LOGS_SCHEMA)?;
        let logs = Logs {
            node: text(&doc, "node")?,
            id: text(&doc, "id")?,
            app: text(&doc, "app")?,
            time: time(&doc, "time")?,
            lines: uint(&doc, "lines")?,
            bytes: uint(&doc, "bytes")?,
            truncated: boolean(&doc, "truncated")?,
            body: opt_digest(&doc, "body").ok_or(Refusal::Internal)?,
        };
        logs.check()?;
        Ok(logs)
    }

    fn check(&self) -> Result<(), Refusal> {
        in_range(self.lines, 0, LOG_MAX_LINES)?;
        in_range(self.bytes, 1, LOG_MAX_BYTES)
    }

    /// Writes the header in its one canonical form, which is the bytes that the node signs.
    ///
    /// # Errors
    /// `bad_format` for a count out of its range.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("app", Value::Name(self.app.clone()));
        doc.set("time", Value::Time(self.time));
        doc.set("lines", Value::Uint(self.lines));
        doc.set("bytes", Value::Uint(self.bytes));
        doc.set("truncated", Value::Bool(self.truncated));
        doc.set("body", Value::Digest(self.body));
        sw_text::write(&doc, &LOGS_SCHEMA)
    }
}

#[cfg(test)]
mod tests {
    use super::{Logs, Receipt, Report, ReportApp};
    use sw_text::Refusal;

    fn example(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../docs/contracts/examples/wire/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).expect(name)
    }

    /// The receipts, the report and the logs header of the worked example of C6 10.
    #[test]
    fn wire_examples() {
        for name in ["receipt1", "receipt2"] {
            let bytes = example(name);
            let receipt = Receipt::parse(&bytes).expect(name);
            assert_eq!(receipt.to_bytes().as_deref(), Ok(&bytes[..]), "{name}");
        }
        let bytes = example("report");
        let report = Report::parse(&bytes).expect("report");
        assert_eq!(report.to_bytes().as_deref(), Ok(&bytes[..]));
        assert_eq!(report.apps.len(), 1);
        let bytes = example("logs");
        let logs = Logs::parse(&bytes).expect("logs");
        assert_eq!(logs.to_bytes().as_deref(), Ok(&bytes[..]));
    }

    /// Every field at its boundary, and every combination that must be refused.
    #[test]
    fn receipt_fields() {
        let bytes = example("receipt2");
        let good = Receipt::parse(&bytes).expect("receipt2");
        let refused = |change: &dyn Fn(&mut Receipt)| {
            let mut other = good.clone();
            change(&mut other);
            assert_eq!(other.to_bytes(), Err(Refusal::BadFormat));
        };
        refused(&|r| r.rseq = 0);
        refused(&|r| r.result = "done".to_owned());
        refused(&|r| r.code = "fine".to_owned());
        refused(&|r| r.kind = super::ReceiptKind::Bundle);
        refused(&|r| {
            if let Some(s) = r.signatures.first_mut() {
                s.result = "maybe".to_owned();
            }
        });
        let mut nine = good.clone();
        nine.signatures = good.signatures.iter().cycle().take(9).cloned().collect();
        assert!(nine.to_bytes().is_err());
        let text = String::from_utf8(bytes).expect("text");
        for bad in [
            text.replace("[signature 2]", "[signature 3]"),
            text.replace("[signature 1]", "[signature 0]"),
        ] {
            assert_eq!(Receipt::parse(bad.as_bytes()), Err(Refusal::BadFormat));
        }
    }

    /// Every field of a report at its boundary.
    #[test]
    fn report_fields() {
        let good = Report::parse(&example("report")).expect("report");
        let refused = |change: &dyn Fn(&mut Report)| {
            let mut other = good.clone();
            change(&mut other);
            assert_eq!(other.to_bytes(), Err(Refusal::BadFormat));
        };
        refused(&|r| r.seq = 0);
        refused(&|r| r.cpu_percent = 101);
        refused(&|r| r.memory_percent = 101);
        refused(&|r| r.disk_percent = 101);
        refused(&|r| r.state = "good".to_owned());
        refused(&|r| r.policy_source = "file".to_owned());
        refused(&|r| {
            if let Some(a) = r.apps.first_mut() {
                a.state = "up".to_owned();
            }
        });
        refused(&|r| r.os = " x".to_owned());
        let mut edge = good.clone();
        edge.cpu_percent = 100;
        assert!(edge.to_bytes().is_ok());
    }

    fn app(number: u32) -> ReportApp {
        ReportApp {
            name: format!("app-{number}"),
            environment: "production".to_owned(),
            generation: 1,
            image: sw_text::Image {
                registry: "registry.example.com".to_owned(),
                path: "shop".to_owned(),
                digest: [1; 32],
            },
            state: "running".to_owned(),
            since: 1,
            restarts: 0,
            port: Some(20_000),
        }
    }

    /// A report with 200 apps parses inside the line limit, and one with 201 is refused.
    #[test]
    fn report_limits() {
        let mut report = Report::parse(&example("report")).expect("report");
        report.apps = (0..200).map(app).collect();
        let bytes = report.to_bytes().expect("200 apps fit");
        assert!(bytes.iter().filter(|&&b| b == b'\n').count() <= 2048);
        assert_eq!(Report::parse(&bytes).map(|r| r.apps.len()), Ok(200));
        report.apps = (0..201).map(app).collect();
        assert!(report.to_bytes().is_err());
    }
}
