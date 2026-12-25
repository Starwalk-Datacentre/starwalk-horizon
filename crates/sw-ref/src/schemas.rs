//! The format of every document the contracts define: its keys, their types and their order.
//!
//! The tables follow the field tables of C2 to C10, as the phase 0 reader had them. A key that a
//! contract calls a `code` and then limits to a list of words is an `Enum` here. The limits on
//! bytes and lines are the ones each contract states, and the default of C1 where it says none.

use crate::text::{Key, Kind, MAX_DOC_BYTES, MAX_LINE_BYTES, MAX_LINES, Schema, opt, req};
use crate::types::{Item, Ty};

const NAMES_STAR: Ty = Ty::List(Item::Name, true);
const PERCENT: Ty = Ty::Range(0, 100);

/// A schema with no sections, the usual small document. `max_bytes` is the contract's limit.
const fn flat(format: &'static str, max_bytes: usize, top: &'static [Key]) -> Schema {
    Schema {
        format,
        versions: &[1],
        max_bytes,
        max_lines: MAX_LINES,
        max_line: MAX_LINE_BYTES,
        top,
        tails: &[],
        sections: &[],
    }
}

/// A schema with sections.
const fn with_sections(
    format: &'static str,
    max_bytes: usize,
    top: &'static [Key],
    sections: &'static [Kind],
) -> Schema {
    Schema {
        format,
        versions: &[1],
        max_bytes,
        max_lines: MAX_LINES,
        max_line: MAX_LINE_BYTES,
        top,
        tails: &[],
        sections,
    }
}

// ------------------------------------------------------------------ C2, C3, C4

const INTENT_TOP: &[Key] = &[
    req("id", Ty::Id),
    req("node", Ty::Name),
    req("app", Ty::Name),
    req("environment", Ty::Name),
    req("generation", Ty::Uint),
    req("created", Ty::Time),
    req("expires", Ty::Time),
    req("proposer", Ty::Name),
    req("action", Ty::Name),
    req("reason", Ty::Text),
];
const INTENT_DEPLOY: &[Key] = &[
    req("image", Ty::Image),
    req("port", Ty::Port),
    req("health", Ty::Health),
    opt("health_wait", Ty::Uint),
    opt("memory_mb", Ty::Uint),
    opt("cpu_millis", Ty::Uint),
];

/// C2 3: the intent, at most 4096 bytes.
pub static INTENT: Schema = Schema {
    format: "starwalk-intent",
    versions: &[1],
    max_bytes: 4096,
    max_lines: MAX_LINES,
    max_line: MAX_LINE_BYTES,
    top: INTENT_TOP,
    tails: &[("deploy", INTENT_DEPLOY), ("remove", &[])],
    sections: &[],
};

const POLICY_TOP: &[Key] = &[
    req("policy_version", Ty::Uint),
    req("applies_to", NAMES_STAR),
    req("max_validity", Ty::Uint),
    req("registries", Ty::List(Item::Registry, false)),
    req("memory_mb_per_app", Ty::Uint),
    opt("cpu_millis_per_app", Ty::Uint),
    req("apps_max", Ty::Uint),
    opt("app_ports_first", Ty::Port),
    opt("app_ports_last", Ty::Port),
    req("power_config", Ty::Bool),
    req("power_self_update", Ty::Bool),
    req("power_software_keys", Ty::Bool),
];
const POLICY_ENVIRONMENT: &[Key] = &[req("signers", Ty::Uint), opt("verify_required", Ty::Bool)];
pub(crate) const POLICY_APP: &[Key] = &[req("environment", Ty::Name)];
pub(crate) const POLICY_SIGNER: &[Key] = &[
    req("key_1", Ty::Pubkey),
    opt("key_2", Ty::Pubkey),
    opt("key_3", Ty::Pubkey),
    opt("key_4", Ty::Pubkey),
    req("apps", NAMES_STAR),
    req("actions", NAMES_STAR),
];

/// C3 3: the node policy, at most 65536 bytes.
pub static POLICY: Schema = with_sections(
    "starwalk-policy",
    65536,
    POLICY_TOP,
    &[
        Kind {
            name: "environment",
            keys: POLICY_ENVIRONMENT,
            max: crate::policy::MAX_ENVIRONMENTS,
        },
        Kind {
            name: "app",
            keys: POLICY_APP,
            max: crate::policy::MAX_APPS,
        },
        Kind {
            name: "signer",
            keys: POLICY_SIGNER,
            max: crate::policy::MAX_SIGNERS,
        },
    ],
);

/// C4 3: the owner file, at most 2048 bytes.
pub static OWNER: Schema = flat(
    "starwalk-owner",
    2048,
    &[
        req("required", Ty::Uint),
        req("key_1", Ty::Pubkey),
        opt("key_2", Ty::Pubkey),
        opt("key_3", Ty::Pubkey),
    ],
);

// ------------------------------------------------------------------ C5, C6

/// C5 5: `starwalk-hello`, at most 4096 bytes.
pub static HELLO: Schema = flat(
    "starwalk-hello",
    4096,
    &[
        req("node", Ty::Name),
        req("agent_version", Ty::Version),
        req("protocols", Ty::List(Item::Uint, false)),
        req("time", Ty::Time),
        req("epoch", Ty::Uint),
        req("rseq", Ty::Uint),
        req("stored", Ty::Uint),
    ],
);

/// C5 5: `starwalk-welcome`.
pub static WELCOME: Schema = flat(
    "starwalk-welcome",
    4096,
    &[
        req("protocol", Ty::Uint),
        req("time", Ty::Time),
        req("ping", Ty::Range(5, 300)),
        req("idle", Ty::Range(15, 900)),
    ],
);

/// C5 5: `starwalk-bye`.
pub static BYE: Schema = flat("starwalk-bye", 4096, &[req("code", Ty::Code)]);

/// C5 5: `starwalk-work`.
pub static WORK: Schema = flat(
    "starwalk-work",
    4096,
    &[
        req("kind", Ty::Enum(&["intent", "bundle"])),
        req("id", Ty::Id),
        req("digest", Ty::Digest),
        req("signatures", Ty::Range(1, 8)),
    ],
);

/// C5 5: `starwalk-workack`.
pub static WORKACK: Schema = flat(
    "starwalk-workack",
    4096,
    &[
        req("id", Ty::Id),
        req("status", Ty::Enum(&["received", "duplicate", "refused"])),
        opt("code", Ty::Code),
    ],
);

/// C5 5: `starwalk-read`.
pub static READ: Schema = flat(
    "starwalk-read",
    4096,
    &[
        req("id", Ty::Id),
        req("kind", Ty::Enum(&["report", "logs"])),
        opt("app", Ty::Name),
        opt("lines", Ty::Range(1, 1000)),
        opt("since", Ty::Time),
    ],
);

/// C5 5: `starwalk-stored`.
pub static STORED: Schema = flat(
    "starwalk-stored",
    4096,
    &[req("epoch", Ty::Uint), req("rseq", Ty::Uint)],
);

/// C5 5: `starwalk-csr`.
pub static CSR: Schema = flat(
    "starwalk-csr",
    4096,
    &[
        req("node", Ty::Name),
        req("purpose", Ty::Enum(&["enrol", "renew"])),
        req("public_key", Ty::PubkeySw),
        req("time", Ty::Time),
    ],
);

const REPORT_TOP: &[Key] = &[
    req("node", Ty::Name),
    req("epoch", Ty::Uint),
    req("seq", Ty::Uint),
    req("time", Ty::Time),
    req("rseq", Ty::Uint),
    req("rdigest", Ty::Digest),
    req("agent_version", Ty::Version),
    req("policy_version", Ty::Uint),
    req("policy_digest", Ty::Digest),
    req("policy_source", Ty::Enum(&["bundle", "local", "none"])),
    opt("max_validity", Ty::Range(60, 86_400)),
    req(
        "state",
        Ty::Enum(&["ok", "quarantine", "policy_invalid", "no_policy"]),
    ),
    req("clock_synced", Ty::Bool),
    req("cert_expires", Ty::Time),
    req("uptime", Ty::Uint),
    req("os", Ty::Text),
    req("kernel", Ty::Text),
    req("arch", Ty::Text),
    req("runtime", Ty::Text),
    req("cpu_percent", PERCENT),
    req("memory_percent", PERCENT),
    req("disk_percent", PERCENT),
];
const REPORT_APP: &[Key] = &[
    req("environment", Ty::Name),
    req("generation", Ty::Uint),
    req("image", Ty::Image),
    req(
        "state",
        Ty::Enum(&["running", "starting", "failed", "stopped"]),
    ),
    req("since", Ty::Time),
    req("restarts", Ty::Uint),
    opt("port", Ty::Port),
];

/// C6 6: `starwalk-report`, at most 524288 bytes.
pub static REPORT: Schema = with_sections(
    "starwalk-report",
    524_288,
    REPORT_TOP,
    &[Kind {
        name: "app",
        keys: REPORT_APP,
        max: crate::caps::MAX_REPORT_APPS,
    }],
);

const RECEIPT_TOP: &[Key] = &[
    req("node", Ty::Name),
    req("epoch", Ty::Uint),
    req("rseq", Ty::Uint),
    req("prev", Ty::Digest),
    req("time", Ty::Time),
    req("kind", Ty::Enum(&["intent", "bundle", "local"])),
    req("digest", Ty::Digest),
    opt("ref", Ty::Id),
    req(
        "result",
        Ty::Enum(&[
            "applied",
            "refused",
            "rolled_back",
            "failed",
            "installed",
            "changed",
        ]),
    ),
    req("code", Ty::Code),
    req("policy_version", Ty::Uint),
    opt("app", Ty::Name),
    opt("generation", Ty::Uint),
];
const RECEIPT_SIGNATURE: &[Key] = &[
    opt("key", Ty::Keyfp),
    opt("person", Ty::Name),
    opt("flags", Ty::Uint),
    opt("counter", Ty::Uint),
    req("result", Ty::Code),
];

/// C6 5: `starwalk-receipt`, at most 16384 bytes.
pub static RECEIPT: Schema = with_sections(
    "starwalk-receipt",
    16384,
    RECEIPT_TOP,
    &[Kind {
        name: "signature",
        keys: RECEIPT_SIGNATURE,
        max: crate::caps::MAX_RECEIPT_SIGNATURES,
    }],
);

/// C6 7: `starwalk-logs`, the header of a `LOGS` frame.
pub static LOGS: Schema = flat(
    "starwalk-logs",
    MAX_DOC_BYTES,
    &[
        req("node", Ty::Name),
        req("id", Ty::Id),
        req("app", Ty::Name),
        req("time", Ty::Time),
        req("lines", Ty::Range(0, 1000)),
        // An empty log is a body of one LF, so there is always a byte.
        req("bytes", Ty::Range(1, 131_072)),
        req("truncated", Ty::Bool),
        req("body", Ty::Digest),
    ],
);

// ------------------------------------------------------------------ C7, C8, C9

const DENYLIST_SERIAL: &[Key] = &[
    req("kind", Ty::Enum(&["person", "node"])),
    req("who", Ty::Name),
    req("time", Ty::Time),
    req(
        "reason",
        Ty::Enum(&["revoked", "replaced", "lost", "left", "recovered"]),
    ),
];

/// C7 10: `starwalk-denylist`.
pub static DENYLIST: Schema = with_sections(
    "starwalk-denylist",
    MAX_DOC_BYTES,
    &[req("updated", Ty::Time)],
    &[Kind {
        name: "serial",
        keys: DENYLIST_SERIAL,
        max: crate::caps::MAX_DENYLIST_ENTRIES,
    }],
);

/// C9 7: `starwalk-config`, at most 2048 bytes.
pub static CONFIG: Schema = flat(
    "starwalk-config",
    2048,
    &[
        req("org", Ty::Text),
        req("address", Ty::Host),
        req("people_port", Ty::Port),
        req("agent_port", Ty::Port),
        req("mode", Ty::Enum(&["single", "separate"])),
        opt("node", Ty::Name),
        req("software_keys", Ty::Bool),
        req("created", Ty::Time),
    ],
);

/// C9 8: `starwalk-person`, at most 2048 bytes.
pub static PERSON: Schema = flat(
    "starwalk-person",
    2048,
    &[
        req("name", Ty::Name),
        req(
            "role",
            Ty::Enum(&["admin", "operator", "viewer", "auditor"]),
        ),
        req("hash", Ty::Text),
        req("serial", Ty::Serial),
        req("digest", Ty::Digest),
        opt("key_1", Ty::Pubkey),
        req("created", Ty::Time),
    ],
);

/// C8 4: `starwalk-challenge`.
pub static CHALLENGE: Schema = flat(
    "starwalk-challenge",
    MAX_DOC_BYTES,
    &[
        req("person", Ty::Name),
        req("nonce", Ty::Id),
        req("time", Ty::Time),
        req("cert", Ty::Digest),
    ],
);

/// C8 4: `starwalk-session`.
pub static SESSION: Schema = flat(
    "starwalk-session",
    MAX_DOC_BYTES,
    &[
        req("person", Ty::Name),
        req("token", Ty::Id),
        req("expires", Ty::Time),
    ],
);

const PROPOSAL: &[Key] = &[
    req("id", Ty::Id),
    req("node", Ty::Name),
    req("app", Ty::Name),
    req("environment", Ty::Name),
    req("action", Ty::Name),
    req("proposer", Ty::Name),
    req("created", Ty::Time),
    req("expires", Ty::Time),
    req("digest", Ty::Digest),
    req("signatures", Ty::Uint),
];

/// C8 5: `starwalk-proposals`.
pub static PROPOSALS: Schema = with_sections(
    "starwalk-proposals",
    MAX_DOC_BYTES,
    &[req("time", Ty::Time)],
    &[Kind {
        name: "proposal",
        keys: PROPOSAL,
        max: usize::MAX,
    }],
);

/// C8 7: `starwalk-error`.
pub static ERROR: Schema = flat(
    "starwalk-error",
    MAX_DOC_BYTES,
    &[req("code", Ty::Code), opt("retry", Ty::Uint)],
);

/// C8 6: `starwalk-enrol`.
pub static ENROL: Schema = flat(
    "starwalk-enrol",
    MAX_DOC_BYTES,
    &[
        req("node", Ty::Name),
        req("public_key", Ty::PubkeySw),
        req("report_key", Ty::PubkeySw),
        req("time", Ty::Time),
    ],
);

/// C8 6: `starwalk-nodeconf`.
pub static NODECONF: Schema = flat(
    "starwalk-nodeconf",
    MAX_DOC_BYTES,
    &[
        req("node", Ty::Name),
        req("horizon", Ty::Host),
        req("agent_port", Ty::Port),
    ],
);

/// C8 5: `starwalk-keys`.
pub static KEYS: Schema = flat(
    "starwalk-keys",
    MAX_DOC_BYTES,
    &[
        req("person", Ty::Name),
        req("key_1", Ty::Pubkey),
        opt("key_2", Ty::Pubkey),
        opt("key_3", Ty::Pubkey),
        opt("key_4", Ty::Pubkey),
    ],
);

/// C8 3.1: `starwalk-swconf`, what `sw` keeps about Horizon and about the person.
pub static SWCONF: Schema = flat(
    "starwalk-swconf",
    1024,
    &[
        req("horizon", Ty::Host),
        req("people_port", Ty::Port),
        req("person", Ty::Name),
        opt("key", Ty::Text),
    ],
);

/// C8 3.1: `starwalk-swnode`, what `sw` keeps about a node it has pinned.
pub static SWNODE: Schema = flat(
    "starwalk-swnode",
    512,
    &[
        req("node", Ty::Name),
        req("report_key", Ty::Pubkey),
        req("pinned", Ty::Time),
        opt("epoch", Ty::Uint),
        opt("rseq", Ty::Uint),
        opt("rdigest", Ty::Digest),
        opt("seq", Ty::Uint),
        opt("bundle", Ty::Uint),
    ],
);

// ------------------------------------------------------------------ C10

/// C10 4.3: `starwalk-hcall`, the call to the helper. Every key is optional. At most 2048 bytes
/// and 16 lines.
pub static HCALL: Schema = Schema {
    format: "starwalk-hcall",
    versions: &[1],
    max_bytes: 2048,
    max_lines: 16,
    max_line: MAX_LINE_BYTES,
    top: &[
        opt("kind", Ty::Enum(&["intent", "bundle"])),
        opt("id", Ty::Id),
        opt("app", Ty::Name),
        opt("lines", Ty::Range(1, 1000)),
        opt("since", Ty::Time),
        opt("digest", Ty::Digest),
        opt("epoch", Ty::Uint),
        opt("rseq", Ty::Uint),
        opt("cert_expires", Ty::Time),
        opt("node", Ty::Name),
        opt("replace", Ty::Bool),
        opt("owner", Ty::Bool),
        opt("invalid", Ty::Text),
    ],
    tails: &[],
    sections: &[],
};

/// C10 8: `starwalk-icall`, the call to the issuer. Every key is optional. At most 2048 bytes
/// and 16 lines.
pub static ICALL: Schema = Schema {
    format: "starwalk-icall",
    versions: &[1],
    max_bytes: 2048,
    max_lines: 16,
    max_line: MAX_LINE_BYTES,
    top: &[
        opt("org", Ty::Text),
        opt("address", Ty::Host),
        opt("name", Ty::Name),
        opt("node", Ty::Name),
        opt("public_key", Ty::PubkeySw),
        opt("serial", Ty::Serial),
        opt("digest", Ty::Digest),
        opt("kind", Ty::Enum(&["person", "node"])),
        opt("who", Ty::Name),
        opt("reason", Ty::Code),
        opt("passphrase", Ty::Text),
    ],
    tails: &[],
    sections: &[],
};

const NODESTATE_TOP: &[Key] = &[
    req("node", Ty::Name),
    req("epoch", Ty::Uint),
    req("seq", Ty::Uint),
    opt("bundle_version", Ty::Uint),
    opt("bundle_digest", Ty::Digest),
    opt("quarantine_until", Ty::Time),
    req("created", Ty::Time),
];
const NODESTATE_APP: &[Key] = &[
    req("environment", Ty::Name),
    req("generation", Ty::Uint),
    opt("port", Ty::Port),
    req("user", Ty::Name),
    opt("removed", Ty::Time),
    opt("open_id", Ty::Id),
    opt("open_digest", Ty::Digest),
    opt("open_action", Ty::Enum(&["deploy", "remove"])),
];
const NODESTATE_SEEN: &[Key] = &[req("expires", Ty::Time)];

/// C10 6.1: `starwalk-nodestate`, at most 65536 bytes and 2048 lines.
pub static NODESTATE: Schema = with_sections(
    "starwalk-nodestate",
    65536,
    NODESTATE_TOP,
    &[
        Kind {
            name: "app",
            keys: NODESTATE_APP,
            max: crate::internal::MAX_APPS,
        },
        Kind {
            name: "seen",
            keys: NODESTATE_SEEN,
            max: crate::internal::MAX_SEEN,
        },
    ],
);

/// C10 6.3: `starwalk-nodekey`, at most 512 bytes.
pub static NODEKEY: Schema = flat(
    "starwalk-nodekey",
    512,
    &[req("public", Ty::PubkeySw), req("seed", Ty::Hex64)],
);

/// C10 8: `starwalk-issuerstate`, at most 1024 bytes.
pub static ISSUERSTATE: Schema = flat(
    "starwalk-issuerstate",
    1024,
    &[
        req("org", Ty::Text),
        req("address", Ty::Host),
        req("created", Ty::Time),
    ],
);

/// C10 9.4: `starwalk-noderecord`, at most 1024 bytes.
pub static NODERECORD: Schema = flat(
    "starwalk-noderecord",
    1024,
    &[
        req("node", Ty::Name),
        req("report_key", Ty::PubkeySw),
        req("state", Ty::Enum(&["active", "revoked"])),
        req("enrolled", Ty::Time),
        req("by", Ty::Name),
        req("changed", Ty::Time),
    ],
);

/// C10 8: `starwalk-nodeserials`, at most 512 bytes.
pub static NODESERIALS: Schema = flat(
    "starwalk-nodeserials",
    512,
    &[
        req("node", Ty::Name),
        req("serial", Ty::Serial),
        req("issued", Ty::Time),
        opt("previous", Ty::Serial),
        opt("previous_issued", Ty::Time),
    ],
);

/// A schema and the short name that the worked examples and the vector groups call it by.
#[derive(Debug, Clone, Copy)]
pub struct Named {
    /// The short name: `intent`, `hello`, `nodestate`.
    pub name: &'static str,
    /// The contract that defines it.
    pub contract: &'static str,
    /// The schema.
    pub schema: &'static Schema,
}

/// Every document format, in the order of the contracts.
pub static ALL: [Named; 32] = [
    Named {
        name: "intent",
        contract: "C2",
        schema: &INTENT,
    },
    Named {
        name: "policy",
        contract: "C3",
        schema: &POLICY,
    },
    Named {
        name: "owner",
        contract: "C4",
        schema: &OWNER,
    },
    Named {
        name: "hello",
        contract: "C5",
        schema: &HELLO,
    },
    Named {
        name: "welcome",
        contract: "C5",
        schema: &WELCOME,
    },
    Named {
        name: "bye",
        contract: "C5",
        schema: &BYE,
    },
    Named {
        name: "work",
        contract: "C5",
        schema: &WORK,
    },
    Named {
        name: "workack",
        contract: "C5",
        schema: &WORKACK,
    },
    Named {
        name: "read",
        contract: "C5",
        schema: &READ,
    },
    Named {
        name: "stored",
        contract: "C5",
        schema: &STORED,
    },
    Named {
        name: "csr",
        contract: "C5",
        schema: &CSR,
    },
    Named {
        name: "report",
        contract: "C6",
        schema: &REPORT,
    },
    Named {
        name: "receipt",
        contract: "C6",
        schema: &RECEIPT,
    },
    Named {
        name: "logs",
        contract: "C6",
        schema: &LOGS,
    },
    Named {
        name: "denylist",
        contract: "C7",
        schema: &DENYLIST,
    },
    Named {
        name: "challenge",
        contract: "C8",
        schema: &CHALLENGE,
    },
    Named {
        name: "session",
        contract: "C8",
        schema: &SESSION,
    },
    Named {
        name: "proposals",
        contract: "C8",
        schema: &PROPOSALS,
    },
    Named {
        name: "error",
        contract: "C8",
        schema: &ERROR,
    },
    Named {
        name: "enrol",
        contract: "C8",
        schema: &ENROL,
    },
    Named {
        name: "nodeconf",
        contract: "C8",
        schema: &NODECONF,
    },
    Named {
        name: "keys",
        contract: "C8",
        schema: &KEYS,
    },
    Named {
        name: "swnode",
        contract: "C8",
        schema: &SWNODE,
    },
    Named {
        name: "config",
        contract: "C9",
        schema: &CONFIG,
    },
    Named {
        name: "person",
        contract: "C9",
        schema: &PERSON,
    },
    Named {
        name: "hcall",
        contract: "C10",
        schema: &HCALL,
    },
    Named {
        name: "icall",
        contract: "C10",
        schema: &ICALL,
    },
    Named {
        name: "nodestate",
        contract: "C10",
        schema: &NODESTATE,
    },
    Named {
        name: "nodekey",
        contract: "C10",
        schema: &NODEKEY,
    },
    Named {
        name: "issuerstate",
        contract: "C10",
        schema: &ISSUERSTATE,
    },
    Named {
        name: "noderecord",
        contract: "C10",
        schema: &NODERECORD,
    },
    Named {
        name: "nodeserials",
        contract: "C10",
        schema: &NODESERIALS,
    },
];

/// The schema with this short name.
#[must_use]
pub fn by_name(name: &str) -> Option<&'static Schema> {
    ALL.iter()
        .find(|n| n.name == name)
        .map(|n| n.schema)
        .or_else(|| crate::v2::schema_of(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_format_has_its_own_name_and_a_good_shape() {
        let mut formats: Vec<&str> = ALL.iter().map(|n| n.schema.format).collect();
        formats.sort_unstable();
        formats.dedup();
        assert_eq!(formats.len(), ALL.len(), "two schemas share a format name");
        for n in &ALL {
            let s = n.schema;
            assert_eq!(s.format, format!("starwalk-{}", n.name), "{}", n.name);
            assert_eq!(s.versions, &[1], "{}", n.name);
            for key in s
                .top
                .iter()
                .chain(s.tails.iter().flat_map(|(_, k)| k.iter()))
            {
                assert!(crate::types::is_key_name(key.name), "{}", key.name);
            }
            for kind in s.sections {
                assert!(crate::types::is_key_name(kind.name));
                for key in kind.keys {
                    assert!(crate::types::is_key_name(key.name), "{}", key.name);
                }
            }
            assert!(s.max_bytes <= MAX_DOC_BYTES && s.max_lines <= MAX_LINES);
        }
    }

    #[test]
    fn names_are_found() {
        assert!(by_name("intent").is_some());
        assert!(by_name("nope").is_none());
    }
}
