//! A request that waits for a signature, as Horizon gives it (C8 5.2): fetched with the others of its list, checked part
//! against part, and its signature sent. Nothing that Horizon says about it is taken for true.

use sw_api::reply::Response;
use sw_api::{PARTS, parts};
use sw_docs::v2::allowed::Allowed;
use sw_docs::v2::approval::{Approval, Ask, List};
use sw_docs::v2::changes::Changes;
use sw_docs::v2::sending::{Of, Sending};
use sw_docs::v2::wire::Work;
use sw_docs::{Proposal, Proposals};
use sw_policy::says::{Base, Known, Sentence, publishers};
use sw_policy::v2::approval::files_match;
use sw_sig::{Namespace, claimed_key, sha256};

use crate::Fail;
use crate::commands::{Live, call, printed};
use crate::folder::Folder;
use crate::journal::utc;
use crate::net;

/// A report older than this is said to be old (C2 7), in seconds.
const FRESH: u64 = 120;

/// A request as Horizon gave it, after its parts were checked against each other.
pub(crate) struct Held {
    pub(crate) approval: Approval,
    pub(crate) text: Vec<u8>,
    pub(crate) list: Option<Vec<u8>>,
    /// The signatures so far, over it or over its list.
    pub(crate) signatures: Vec<Vec<u8>>,
}

pub(crate) fn crooked(what: &str) -> Fail {
    Fail::Refused(format!(
        "What Horizon holds for this request is not right: {what}. Do not sign it, and tell whoever runs Horizon."
    ))
}

/// Takes the parts of a request from Horizon's answer. The header says what came. Every digest is counted again here.
fn unpacked(body: &[u8]) -> Result<Held, Fail> {
    let all = parts::parse(body).map_err(|_| crooked("it is not a list of parts"))?;
    let (head, rest) = all
        .split_first()
        .ok_or_else(|| crooked("it has no parts"))?;
    let work = Work::parse_held(head).map_err(|_| crooked("its header does not read"))?;
    let mut rest = rest.iter().copied();
    let text = rest.next().ok_or_else(|| crooked("it has no approval"))?;
    // What is signed is read as strictly as the server reads it, and it must be the one canonical form.
    let approval = Approval::parse(text).map_err(|_| crooked("its approval does not read"))?;
    if approval.to_bytes().as_deref() != Ok(text) {
        return Err(crooked("its approval is not in its canonical form"));
    }
    if sha256(text) != Ok(work.digest) || approval.id != work.id {
        return Err(crooked("its header is of another approval"));
    }
    let files = match work.parts.files {
        Some(size) => {
            let files = rest
                .next()
                .ok_or_else(|| crooked("its files are missing"))?;
            if u32::try_from(files.len()) != Ok(size) {
                return Err(crooked("its files have another size"));
            }
            files
        }
        None => &[],
    };
    files_match(&approval, files).map_err(|_| crooked("its files are not the ones it names"))?;
    let (list, over_list) = match work.parts.list {
        Some((digest, signatures)) => {
            let list = rest.next().ok_or_else(|| crooked("its list is missing"))?;
            if sha256(list) != Ok(digest) {
                return Err(crooked("its list is another one"));
            }
            (Some(list.to_vec()), signatures)
        }
        None => (None, 0),
    };
    let signatures: Vec<Vec<u8>> = rest.map(<[u8]>::to_vec).collect();
    if u32::try_from(signatures.len()) != Ok(work.parts.signatures + over_list) {
        return Err(crooked("it has another number of signatures"));
    }
    Ok(Held {
        approval,
        text: text.to_vec(),
        list,
        signatures,
    })
}

/// Horizon as this command talks to it.
#[derive(Clone, Copy)]
pub(crate) struct Line<'a> {
    pub(crate) folder: &'a Folder,
    pub(crate) live: &'a Live,
    pub(crate) now: u64,
}

impl Line<'_> {
    fn get(&self, path: &str) -> Result<Response, Fail> {
        call(self.folder, self.live, "GET", path, None)
    }

    /// The request with this id, checked, or `None` when it is gone.
    fn request(&self, id: &str) -> Result<Option<Held>, Fail> {
        let response = self.get(&format!("/api/v1/proposals/{id}"))?;
        if response.status == 404 {
            return Ok(None);
        }
        if response.status != 200 {
            return Err(Fail::Failed(net::explain(&response)));
        }
        let held = unpacked(&response.body)?;
        if held.approval.id != id {
            return Err(crooked("it is another one than the one asked for"));
        }
        Ok(Some(held))
    }

    /// The same, while it still waits.
    fn waiting(&self, id: &str) -> Result<Option<Held>, Fail> {
        let held = self.request(id)?;
        Ok(held.filter(|held| held.approval.expires > self.now))
    }

    /// The request of a link, and the others of its list if all of them are still there. Horizon is asked for each by
    /// the digest that the list has, and the text says its id.
    pub(crate) fn of_link(&self, id: &str) -> Result<(Vec<Held>, Option<Vec<u8>>), Fail> {
        let first = self.waiting(id)?.ok_or_else(ended)?;
        let Some(list) = first.list.clone() else {
            return Ok((vec![first], None));
        };
        let own = sha256(&first.text).map_err(|_| Fail::Failed("No hash.".to_owned()))?;
        let read = read_list(&list, &own)?;
        let mut held = vec![first];
        for digest in read.approvals.iter().filter(|digest| **digest != own) {
            let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            let response = self.get(&format!("/api/v1/approvals/sha256:{hex}"))?;
            let other = match response.status {
                200 => {
                    let text = Approval::parse(&response.body);
                    let text =
                        text.map_err(|_| crooked("an approval of its list does not read"))?;
                    self.waiting(&text.id)?
                }
                404 => None,
                _ => return Err(Fail::Failed(net::explain(&response))),
            };
            let Some(other) = other else {
                held.truncate(1);
                return Ok((held, None));
            };
            held.push(other);
        }
        all_of(&held, &read)?;
        Ok((held, Some(list)))
    }
}

impl Held {
    /// An approval that `sw` has just written, in the form that gets signed. It is read back as the server reads it, so
    /// what is shown and signed is what the bytes say.
    pub(crate) fn own(approval: Approval) -> Result<Held, Fail> {
        let failed = |why| Fail::Failed(format!("Cannot write this approval ({why})."));
        let text = approval.to_bytes().map_err(failed)?;
        if Approval::parse(&text).map_err(failed)? != approval {
            return Err(Fail::Failed(
                "What sw wrote does not say what you chose. Nothing was signed.".to_owned(),
            ));
        }
        Ok(Held {
            approval,
            text,
            list: None,
            signatures: Vec::new(),
        })
    }
}

impl Line<'_> {
    /// What this person chose for an app on a page, with the SHA-256 of the list.
    pub(crate) fn changes(&self, node: &str, app: &str) -> Result<(Changes, [u8; 32]), Fail> {
        let response = self.get(&format!("/api/v1/nodes/{node}/apps/{app}/changes"))?;
        match response.status {
            200 => {}
            404 => {
                return Err(Fail::Refused(format!(
                    "Horizon has no changes of yours for {app} any more. Choose them again there."
                )));
            }
            _ => return Err(Fail::Failed(net::explain(&response))),
        }
        let list = Changes::parse(&response.body).map_err(|why| {
            Fail::Refused(format!(
                "sw cannot read the changes that Horizon keeps for you ({why}). Is sw the same version as Horizon?"
            ))
        })?;
        if list.by != self.live.conf.person || list.node != node || list.app != app {
            return Err(Fail::Refused(
                "Horizon gave the changes of somebody else, or for another app. Nothing was signed. Tell whoever runs Horizon."
                    .to_owned(),
            ));
        }
        let digest = sha256(&response.body).map_err(|_| Fail::Failed("No hash.".to_owned()))?;
        Ok((list, digest))
    }

    /// The approval in force, by the digest that the server's own report gives.
    pub(crate) fn in_force(&self, digest: &[u8; 32]) -> Result<Approval, Fail> {
        self.had(digest)?.ok_or_else(|| {
            Fail::Refused(
                "Horizon no longer has the approval that this app runs with, so nobody can say what a change would change. Add the app again instead."
                    .to_owned(),
            )
        })
    }

    /// The same, or nothing when Horizon no longer has it.
    pub(crate) fn had(&self, digest: &[u8; 32]) -> Result<Option<Approval>, Fail> {
        let read = |text: Vec<u8>| {
            Approval::parse(&text).map_err(|_| crooked("the approval in force does not read"))
        };
        self.approval(digest)?.map(read).transpose()
    }

    /// An approval by its digest, or nothing when Horizon does not have it.
    fn approval(&self, digest: &[u8; 32]) -> Result<Option<Vec<u8>>, Fail> {
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let response = self.get(&format!("/api/v1/approvals/sha256:{hex}"))?;
        match response.status {
            200 if sha256(&response.body) == Ok(*digest) => Ok(Some(response.body)),
            200 => Err(crooked("the approval before it is another one")),
            404 => Ok(None),
            _ => Err(Fail::Failed(net::explain(&response))),
        }
    }

    /// Sends an approval of this person with its signature. `changes` is the list that it carries out, if it comes from
    /// one. Horizon forgets that then.
    pub(crate) fn send_own(
        &self,
        own: &Held,
        signature: &[u8],
        changes: Option<[u8; 32]>,
    ) -> Result<(), Fail> {
        let sending = Sending {
            approvals: 1,
            files: false,
            signature: true,
            draft: false,
            changes,
        };
        let head = sending
            .to_bytes()
            .map_err(|why| Fail::Failed(format!("Cannot pack the approval ({why}).")))?;
        let body = parts::write(&[&head, &own.text, signature])
            .map_err(|why| Fail::Failed(format!("Cannot pack the approval: {why}.")))?;
        let body = Some((PARTS, body.as_slice()));
        let sent = call(self.folder, self.live, "POST", "/api/v1/proposals", body)?;
        if sent.status == 200 {
            return Ok(());
        }
        Err(Fail::Failed(match sent.refusal() {
            sw_api::Fail::Forbidden => "Horizon does not know that key as yours, or your role may not do this. Add the key in Horizon, on the page of your account.".to_owned(),
            sw_api::Fail::Busy => "Too many requests wait in Horizon already. Approve or let end some of them first.".to_owned(),
            _ => net::explain(&sent),
        }))
    }
}

/// The publishers that this person allowed before (C8 3.1).
const ALLOWED: &str = "allowed";

/// What is known besides the requests themselves: the approvals that they take the place of, and whose images this
/// person allowed before.
pub(crate) struct Besides {
    before: Vec<Option<Vec<u8>>>,
    allowed: Allowed,
}

impl Besides {
    /// Asks Horizon for each approval that one of these names. Its digest is in the bytes that get signed, so a text that
    /// has another one is refused.
    pub(crate) fn of(line: Line<'_>, held: &[Held]) -> Result<Besides, Fail> {
        let one = |held: &Held| {
            let base = match &held.approval.ask {
                Ask::App(app, _) => app.base,
                Ask::Docker { .. } | Ask::Unlock(_) => None,
            };
            let Some(base) = base else { return Ok(None) };
            line.approval(&base)
        };
        let allowed = match line.folder.read(ALLOWED, 65_536)? {
            Some(bytes) => Allowed::parse(&bytes).map_err(|why| {
                Fail::Refused(format!(
                    "Cannot read {} ({why}). It holds the publishers whose images you allowed before. Remove it to begin a new one.",
                    line.folder.path().join(ALLOWED).display()
                ))
            })?,
            None => Allowed::default(),
        };
        Ok(Besides {
            before: held.iter().map(one).collect::<Result<_, _>>()?,
            allowed,
        })
    }

    /// For each request, in the same order.
    pub(crate) fn known<'a>(&'a self, held: &[Held]) -> Vec<Known<'a>> {
        let one = |(held, before): (&Held, &'a Option<Vec<u8>>)| Known {
            base: match (before, &held.approval.ask) {
                (Some(text), _) => Base::Text(text),
                (None, Ask::App(app, _)) if app.base.is_some() => Base::Gone,
                _ => Base::Nothing,
            },
            allowed: &self.allowed.publishers,
            when: utc,
        };
        held.iter().zip(&self.before).map(one).collect()
    }

    /// After the person signed these: nobody warns of their publishers again.
    pub(crate) fn remember(mut self, folder: &Folder, held: &[Held]) -> Result<(), Fail> {
        let had = self.allowed.publishers.len();
        let new = publishers(held.iter().map(|one| &one.approval));
        self.allowed.publishers.extend(new);
        if self.allowed.publishers.len() == had {
            return Ok(());
        }
        let bytes = self.allowed.to_bytes();
        let bytes = bytes.map_err(|why| {
            Fail::Failed(format!(
                "Cannot keep the publishers that you allowed ({why})."
            ))
        })?;
        folder.write(ALLOWED, &bytes)
    }
}

fn ended() -> Fail {
    Fail::Refused("That request has ended.".to_owned())
}

/// Fetches a request. Horizon's list says what it says. The bytes decide, and a list that disagrees with them is
/// Horizon lying to one of two people (C2 7).
pub(crate) fn fetched(line: Line<'_>, entry: &Proposal) -> Result<Held, Fail> {
    let held = line.request(&entry.id)?.ok_or_else(ended)?;
    let it = &held.approval;
    let of = match &it.ask {
        Ask::App(app, _) => Of::App {
            name: app.name.clone(),
            environment: app.environment.clone(),
        },
        Ask::Docker {
            container,
            environment,
            ..
        } => Of::Docker {
            container: *container,
            environment: environment.clone(),
        },
        Ask::Unlock(_) => Of::Server,
    };
    let list = match held.list.as_deref().map(sha256).transpose() {
        Ok(list) => list,
        Err(_) => return Err(Fail::Failed("No hash.".to_owned())),
    };
    if it.id != entry.id
        || it.node != entry.node
        || of != entry.of
        || it.action() != entry.action
        || it.proposer != entry.proposer
        || it.expires != entry.expires
        || sha256(&held.text) != Ok(entry.digest)
        || list != entry.list
    {
        return Err(crooked(
            "its approval says something else than the list of requests",
        ));
    }
    if it.expires <= line.now {
        return Err(ended());
    }
    Ok(held)
}

/// The others of the same list, if every one of them still waits. A list is signed only by somebody who saw all of it.
pub(crate) fn with_the_others(
    line: Line<'_>,
    all: &Proposals,
    entry: &Proposal,
    first: Held,
) -> Result<(Vec<Held>, Option<Vec<u8>>), Fail> {
    let Some(list) = first.list.clone() else {
        return Ok((vec![first], None));
    };
    let read = read_list(&list, &entry.digest)?;
    let of: Vec<&Proposal> = all
        .items
        .iter()
        .filter(|item| read.names(&item.digest))
        .collect();
    if of.len() != read.approvals.len() {
        return Ok((vec![first], None));
    }
    let mut held = vec![first];
    for other in of.into_iter().filter(|other| other.id != entry.id) {
        held.push(fetched(line, other)?);
    }
    all_of(&held, &read)?;
    Ok((held, Some(list)))
}

/// A list that names the approval with this digest.
fn read_list(list: &[u8], names: &[u8; 32]) -> Result<List, Fail> {
    let read = List::parse(list).map_err(|_| crooked("its list does not read"))?;
    if read.to_bytes().as_deref() != Ok(list) || !read.names(names) {
        return Err(crooked("its list does not name it"));
    }
    Ok(read)
}

/// Each of these is one that the list names, and none is there twice.
fn all_of(held: &[Held], list: &List) -> Result<(), Fail> {
    let digests: Result<std::collections::BTreeSet<_>, _> =
        held.iter().map(|one| sha256(&one.text)).collect();
    if digests.as_ref() == Ok(&list.approvals) {
        Ok(())
    } else {
        Err(crooked("its list names others"))
    }
}

/// The keys that signed so far, as `ssh-keygen -l` prints them.
pub(crate) fn signed_by(held: &Held) -> Vec<String> {
    let name = |file: &Vec<u8>| {
        claimed_key(file).map_or_else(
            || "a key that does not read".to_owned(),
            |key| printed(key.blob()),
        )
    };
    held.signatures.iter().map(name).collect()
}

/// What gets signed for these, and in which namespace.
pub(crate) fn message<'a>(first: &'a Held, list: Option<&'a [u8]>) -> (&'a [u8], Namespace) {
    match list {
        Some(list) => (list, Namespace::List),
        None => (first.text.as_slice(), Namespace::Intent),
    }
}

/// Sends a signature over a request or its list. How many Horizon holds now, when it says so.
pub(crate) fn send(line: Line<'_>, id: &str, signature: &[u8]) -> Result<Option<u32>, Fail> {
    let body = parts::write(&[signature])
        .map_err(|why| Fail::Failed(format!("Cannot pack the signature: {why}.")))?;
    let sent = call(
        line.folder,
        line.live,
        "POST",
        &format!("/api/v1/proposals/{id}/signature"),
        Some((PARTS, &body)),
    )?;
    if sent.status != 200 {
        return Err(Fail::Failed(match sent.refusal() {
            sw_api::Fail::Forbidden => "Horizon does not know that key as yours. Add it in Horizon, on the page of your account, then sign again.".to_owned(),
            sw_api::Fail::Conflict => "That key has signed this proposal already, or it holds the most signatures it takes.".to_owned(),
            _ => net::explain(&sent),
        }));
    }
    Ok(Proposals::parse(&sent.body)
        .ok()
        .and_then(|p| p.items.first().map(|i| i.signatures)))
}

/// What happens to an approval that Horizon has now.
pub(crate) fn sent(node: &str, signers: u32, ends: &str) -> String {
    match signers.saturating_sub(1) {
        0 => format!("Horizon has your approval and sends it to {node}. {ends}"),
        1 => format!(
            "Horizon has your approval. One more person has to approve it before {node} takes it. They find it in Horizon."
        ),
        more => format!(
            "Horizon has your approval. {more} more people have to approve it before {node} takes it. They find it in Horizon."
        ),
    }
}

/// What stands beside an approval that is written from an old report (C2 7).
pub(crate) fn old(node: &str, reported: u64, now: u64) -> Option<Sentence> {
    let age = now.saturating_sub(reported);
    (age > FRESH).then(|| Sentence {
        text: format!("What Horizon has from {node} is {} minutes old.", age / 60),
        note: Some(format!(
            "Something may have changed there since. {node} refuses this when its app is not the one that you see."
        )),
        care: true,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use sw_docs::v2::wire::Work;
    use sw_sig::sha256;

    use super::{List, parts, unpacked};
    use crate::Fail;

    /// The parts of a request as Horizon gives them: the header, the approval, its file, its list and a signature.
    fn whole() -> Vec<Vec<u8>> {
        let folder = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/examples/"
        );
        let example = |name: &str| std::fs::read(format!("{folder}{name}")).unwrap();
        // The example names a file by its digest. This one takes its place.
        let file = b"port: 3001";
        let digest: String = sha256(file)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let text = String::from_utf8(example("intent-2-photos")).unwrap();
        let (before, after) = text
            .split_once("[file photos-yml]\ndigest = sha256:")
            .unwrap();
        let text = format!(
            "{before}[file photos-yml]\ndigest = sha256:{digest}{}",
            &after[64..]
        );
        let digest = sha256(text.as_bytes()).unwrap();
        let list = List {
            approvals: [digest, [7; 32]].into_iter().collect(),
        };
        let list = list.to_bytes().unwrap();
        let mut work = Work::parse_held(&example("api/held")).unwrap();
        work.digest = digest;
        work.parts.list = Some((sha256(&list).unwrap(), 1));
        vec![
            work.to_held_bytes().unwrap(),
            text.into_bytes(),
            file.to_vec(),
            list,
            example("list.admin-lead.sig"),
        ]
    }

    fn read(all: &[Vec<u8>]) -> Result<super::Held, Fail> {
        let all: Vec<&[u8]> = all.iter().map(Vec::as_slice).collect();
        unpacked(&parts::write(&all).unwrap())
    }

    #[test]
    fn a_request_is_taken_whole_or_not_at_all() {
        let good = whole();
        let held = read(&good).unwrap();
        assert_eq!(held.text, good[1]);
        assert_eq!(held.list.as_ref(), Some(&good[3]));
        assert_eq!(held.signatures, [good[4].clone()]);
        // Any part gone, any part doubled, and any part that is a little different.
        for at in 0..good.len() {
            let mut less = good.clone();
            less.remove(at);
            assert!(read(&less).is_err(), "without part {at}");
            let mut more = good.clone();
            more.insert(at, good[at].clone());
            assert!(read(&more).is_err(), "part {at} twice");
        }
        for at in 0..4 {
            let mut other = good.clone();
            let last = other[at].len() - 2;
            other[at][last] ^= 1;
            assert!(read(&other).is_err(), "part {at} changed");
        }
        // A header that is right about an approval that is not in its one form, and one of another id.
        let head = |change: &dyn Fn(&mut Work)| {
            let mut work = Work::parse_held(&good[0]).unwrap();
            change(&mut work);
            work.to_held_bytes().unwrap()
        };
        let mut loose = good.clone();
        loose[1] = String::from_utf8(good[1].clone())
            .unwrap()
            .replace("node = app-1", "node =  app-1")
            .into_bytes();
        let digest = sha256(&loose[1]).unwrap();
        loose[0] = head(&|work| work.digest = digest);
        assert!(read(&loose).is_err());
        let mut named = good.clone();
        named[0] = head(&|work| work.id = "3m8v1x7c5n2b9k4j6h0g8f3d2s".to_owned());
        assert!(matches!(read(&named), Err(Fail::Refused(_))));
    }
}
