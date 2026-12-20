//! The three sockets and who may ask what on each (contract C10 8).
//!
//! The issuer does not trust a caller to say who it is. It reads the user of the other end from the socket,
//! and the table here decides from that user and the socket. A user that the socket does not list is closed
//! without an answer. A listed user that asks for what its row does not allow gets `denied`.

use sw_docs::Op;

/// The three sockets under `/run/starwalk/`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Door {
    /// `issuer.sock`: `swh-web` and `swh-agent`.
    Clients,
    /// `issuer-setup.sock`: `swh-setup`, only while setup runs.
    Setup,
    /// `issuer-root.sock`: root.
    Root,
}

/// The kinds of caller that the issuer tells apart, by the user of the other end of the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Who {
    /// Root, with `swh`.
    Root,
    /// `swh-web`.
    Web,
    /// `swh-agent`.
    Agent,
    /// `swh-setup`.
    Setup,
}

impl Door {
    /// Every socket.
    pub const ALL: [Door; 3] = [Door::Clients, Door::Setup, Door::Root];

    /// The file name of the socket.
    #[must_use]
    pub const fn socket(self) -> &'static str {
        match self {
            Door::Clients => "issuer.sock",
            Door::Setup => "issuer-setup.sock",
            Door::Root => "issuer-root.sock",
        }
    }

    /// The socket of a file name, or `None` for a name that is none of the three.
    #[must_use]
    pub fn from_socket(name: &str) -> Option<Door> {
        Door::ALL.into_iter().find(|door| door.socket() == name)
    }

    /// Whether this socket answers a caller at all. Anyone else is closed with no answer.
    #[must_use]
    pub const fn serves(self, who: Who) -> bool {
        matches!(
            (self, who),
            (Door::Clients, Who::Web | Who::Agent)
                | (Door::Setup, Who::Setup)
                | (Door::Root, Who::Root)
        )
    }

    /// Whether this caller may ask for this operation on this socket (the table of C10 8).
    #[must_use]
    pub const fn may(self, who: Who, op: Op) -> bool {
        match (self, who) {
            (Door::Clients, Who::Web) => matches!(op, Op::IssuePerson | Op::IssueNode | Op::Revoke),
            (Door::Clients, Who::Agent) => matches!(op, Op::IssueNode),
            (Door::Setup, Who::Setup) => matches!(op, Op::Init | Op::IssuePerson),
            (Door::Root, Who::Root) => matches!(
                op,
                Op::IssuePerson | Op::IssueNode | Op::Revoke | Op::ServerCerts | Op::ExportKeys
            ),
            _ => false,
        }
    }
}

/// The users behind the callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Users {
    /// Root.
    pub root: u32,
    /// `swh-web`.
    pub web: u32,
    /// `swh-agent`.
    pub agent: u32,
    /// `swh-setup`.
    pub setup: u32,
}

impl Users {
    /// The caller that a user is, or `None` for any other user. Root is the user 0 and nothing else.
    #[must_use]
    pub fn who(&self, uid: u32) -> Option<Who> {
        [
            (self.root, Who::Root),
            (self.web, Who::Web),
            (self.agent, Who::Agent),
            (self.setup, Who::Setup),
        ]
        .into_iter()
        .find(|(user, _)| *user == uid)
        .map(|(_, who)| who)
    }

    /// The users of the host, from its local user list, where the installer makes them (C9 6).
    ///
    /// # Errors
    /// The list cannot be read, or lacks one of `swh-web`, `swh-agent` and `swh-setup`.
    pub fn system() -> Result<Users, String> {
        let list =
            std::fs::read_to_string("/etc/passwd").map_err(|e| format!("/etc/passwd: {e}"))?;
        Users::from_passwd(&list)
    }

    /// As [`Users::system`], from the text of a user list.
    ///
    /// # Errors
    /// The list lacks one of `swh-web`, `swh-agent` and `swh-setup`.
    pub fn from_passwd(list: &str) -> Result<Users, String> {
        let find = |name: &str| -> Result<u32, String> {
            list.lines()
                .find_map(|line| {
                    let mut fields = line.split(':');
                    if fields.next() != Some(name) {
                        return None;
                    }
                    fields.nth(1)?.parse().ok()
                })
                .ok_or_else(|| format!("there is no user {name}"))
        };
        Ok(Users {
            root: 0,
            web: find("swh-web")?,
            agent: find("swh-agent")?,
            setup: find("swh-setup")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Door, Users, Who};
    use sw_docs::Op;

    #[test]
    fn the_table_of_c10_8() {
        // The rows of the table, and nothing else.
        let allowed = |door: Door, who: Who| -> Vec<Op> {
            Op::ALL
                .into_iter()
                .filter(|op| door.may(who, *op))
                .collect()
        };
        assert_eq!(
            allowed(Door::Clients, Who::Web),
            [Op::IssuePerson, Op::IssueNode, Op::Revoke]
        );
        assert_eq!(allowed(Door::Clients, Who::Agent), [Op::IssueNode]);
        assert_eq!(
            allowed(Door::Setup, Who::Setup),
            [Op::Init, Op::IssuePerson]
        );
        assert_eq!(
            allowed(Door::Root, Who::Root),
            [
                Op::IssuePerson,
                Op::IssueNode,
                Op::Revoke,
                Op::ServerCerts,
                Op::ExportKeys
            ]
        );
        // Anyone on a socket that does not list them may ask for nothing, and is not answered.
        for door in Door::ALL {
            for who in [Who::Root, Who::Web, Who::Agent, Who::Setup] {
                if !door.serves(who) {
                    assert!(allowed(door, who).is_empty(), "{door:?} {who:?}");
                }
            }
        }
    }

    #[test]
    fn the_users_come_from_the_user_list() {
        let list = "root:x:0:0::/root:/bin/bash\nswh-web:x:991:991::/:/usr/sbin/nologin\n\
                    swh-agent:x:992:992::/:/usr/sbin/nologin\nswh-setup:x:993:993::/:/usr/sbin/nologin\n\
                    swh-websites:x:5:5::/:/bin/false\n";
        let users = Users::from_passwd(list).unwrap();
        assert_eq!(users.who(0), Some(Who::Root));
        assert_eq!(users.who(991), Some(Who::Web));
        assert_eq!(users.who(992), Some(Who::Agent));
        assert_eq!(users.who(993), Some(Who::Setup));
        assert_eq!(users.who(5), None);
        assert!(Users::from_passwd("root:x:0:0::/root:/bin/bash\n").is_err());
    }

    #[test]
    fn a_socket_has_its_own_name() {
        for door in Door::ALL {
            assert_eq!(Door::from_socket(door.socket()), Some(door));
        }
        assert_eq!(Door::from_socket("priv.sock"), None);
    }
}
