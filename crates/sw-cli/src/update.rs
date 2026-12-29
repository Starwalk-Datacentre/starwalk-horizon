//! `sw node update` (C8 5.3 and 6): newer software on a server, over the person's own SSH. The server keeps its keys,
//! its rules and its apps, and nothing changes in Horizon. What says that it worked is the server's own report,
//! signed with the key that this `sw` pinned.

use std::path::PathBuf;
use std::time::Instant;

use sw_journal::both::Report;
use sw_release::Version;

use crate::Fail;
use crate::commands::{Cx, ensure};
use crate::journal::newest_report;
use crate::node::{
    self, Look, Server, VERSION, Wait, confirm_host, fetch, fingerprint_form, given_release,
    is_old, note, step, usable,
};
use crate::{release, ssh};

/// The steps that a person sees.
const STEPS: u8 = 4;

/// What `sw node update` was told.
#[derive(Clone, Debug, Default)]
pub struct UpdateArgs {
    /// `user@host`, as `ssh` takes it.
    pub destination: String,
    pub node: String,
    /// The folder of the release files.
    pub release: Option<PathBuf>,
    /// The host key that the person expects.
    pub fingerprint: Option<String>,
    /// `SW_REQUIRE_SIGNATURE=1`: only a release whose signature `cosign` verified.
    pub require_signature: bool,
}

/// `sw node update`, over the person's own `ssh`.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn update(cx: &mut Cx<'_>, args: &UpdateArgs) -> Result<(), Fail> {
    let mut server = ssh::Ssh::new(&args.destination)?;
    update_on(
        cx,
        &mut server,
        &sw_release::Installed,
        args,
        Wait::default(),
    )
}

/// The version that is installed: that of the release folder, or else `sw`'s own. A release that is newer than `sw`
/// is not taken, because `sw` might not read what the server then says.
fn version_of(args: &UpdateArgs) -> Result<(String, Version), Fail> {
    let text = match &args.release {
        Some(folder) => release::version(folder)?,
        None => VERSION.to_owned(),
    };
    let not_one = || Fail::Refused(format!("{text} is not a version."));
    let version = Version::parse(&text).ok_or_else(not_one)?;
    if Version::parse(VERSION).is_some_and(|own| version > own) {
        return Err(Fail::Refused(format!(
            "That release is {text}, and this sw is {VERSION}. Install the newer sw on this computer first. Nothing was changed on the server."
        )));
    }
    Ok((text, version))
}

/// Whether the server at that address is the enrolled one that the person named, and may be updated from here.
fn the_one(look: &Look, node: &str) -> Result<(), Fail> {
    if look.horizon {
        return Err(Fail::Refused(
            "That server runs Horizon. Root updates it there, with the node installer of the new release. Nothing was changed."
                .to_owned(),
        ));
    }
    match look.node.as_deref().filter(|_| look.installed) {
        Some(there) if there == node => Ok(()),
        Some(there) => Err(Fail::Refused(format!(
            "The server at that address is {there}, not {node}. Nothing was changed."
        ))),
        None => Err(Fail::Refused(format!(
            "The server at that address is not enrolled. Add it with: sw node add USER@HOST --name {node}. Nothing was changed."
        ))),
    }
}

/// `sw node update` on a server.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn update_on(
    cx: &mut Cx<'_>,
    server: &mut dyn Server,
    tools: &dyn sw_release::Tools,
    args: &UpdateArgs,
    wait: Wait,
) -> Result<(), Fail> {
    let node = args.node.as_str();
    node::name(node)?;
    ssh::destination(&args.destination)?;
    let wanted = args
        .fingerprint
        .as_deref()
        .map(fingerprint_form)
        .transpose()?;
    let given = given_release(args.release.as_deref(), args.require_signature, tools)?;
    let (text, version) = version_of(args)?;
    let live = ensure(cx, None)?;
    let pin = node::record(cx, node)?.ok_or_else(|| {
        Fail::Refused(format!(
            "sw has not pinned {node}, so it could not tell whether the update worked. First compare its key with the server's own: sw node pin {node}"
        ))
    })?;
    // Checked before anything is sent: a report of another key is a reason to look first.
    let before = newest_report(cx, &live, &pin)?;

    step(cx, 1, STEPS, "Connecting over SSH", &args.destination);
    confirm_host(cx, server, wanted.as_deref())?;
    let look = server.look()?;
    step(cx, 2, STEPS, "Checking the server", &look.system);
    the_one(&look, node)?;
    let root = usable(&look)?;
    // Software that does not say its version is taken for older, and replaced.
    match &look.version {
        Some(there) if *there > version => {
            return Err(Fail::Refused(format!(
                "{node} has newer software than {text}. Nothing was changed."
            )));
        }
        Some(there) if *there == version => {
            cx.tty.say(&format!(
                "Nothing to do: {node} has {text} already. Nothing was changed."
            ));
            return Ok(());
        }
        _ => {}
    }

    step(
        cx,
        3,
        STEPS,
        "Updating the software",
        "its keys, its rules and its apps stay",
    );
    let release = fetch(
        cx,
        args.release.as_deref().zip(given),
        args.require_signature,
        &look.arch,
        tools,
    )?;
    if root == node::Root::Asks {
        note(cx, "sudo on the server asks for your password.");
    }
    server.update(root, &release)?;

    step(
        cx,
        4,
        STEPS,
        &format!("Waiting for {node}"),
        &format!("its next report says {text}"),
    );
    let numbers = version.base();
    // A report names no release candidate. After an update from one, only a report from after the update counts.
    let from = if Some(before.0.agent_version) == numbers {
        newest_report(cx, &live, &pin)?.0
    } else {
        before.0
    };
    let place = |report: &Report| (report.epoch, report.seq);
    let until = Instant::now() + wait.most;
    loop {
        let (report, _) = newest_report(cx, &live, &pin)?;
        if place(&report) > place(&from) && Some(report.agent_version) == numbers {
            break;
        }
        if Instant::now() >= until {
            return Err(Fail::Failed(format!(
                "{node} has the new software, but Horizon shows no report from it yet. If Horizon is older than {text}, update it first: sudo swh upgrade. On the server, see: sudo journalctl -u starwalk-node"
            )));
        }
        std::thread::sleep(wait.every);
    }
    cx.tty.say(&format!(
        "{node} runs {text}. Its keys, its rules and its apps are as they were."
    ));
    if look.policy.as_deref().is_some_and(is_old) {
        cx.tty.say(&format!(
            "Its rules are from before 0.2.0, so no click works there yet. To be asked about that: sw node add {} --name {node} --replace",
            args.destination
        ));
    }
    Ok(())
}
