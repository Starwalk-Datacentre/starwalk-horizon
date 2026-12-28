//! `sw start`, `stop`, `restart` and `lock` (C8 5.3): a click. Horizon makes it from what `sw` asks and sends it, and the
//! server decides. With `--ssh` the same is done without Horizon, by root's own command on the server, over the
//! person's own SSH. That is also how a lock ends: no click does that.

use sw_api::{Fail as Api, TEXT};
use sw_docs::v2::Action;
use sw_docs::v2::click::{Answer, Ask, Target};
use sw_docs::v2::policy::Policy;
use sw_text::Scalar;

use crate::Fail;
use crate::commands::{Cx, call, ensure};
use crate::node::{self, Root, Server, ask, confirm_host};
use crate::{net, ssh};

/// What is done, and to what: `<node>/<app>`, or a node alone for the lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    /// `start`, `stop`, `restart`, `lock` or `unlock`.
    pub verb: Action,
    /// The server.
    pub node: String,
    /// The app. `None` with `lock` and `unlock`.
    pub app: Option<String>,
}

impl Order {
    /// Reads what the person typed.
    ///
    /// # Errors
    /// [`Fail::Refused`] with the form that it should have.
    pub fn new(verb: Action, what: &str) -> Result<Order, Fail> {
        let word = verb.as_str();
        if matches!(verb, Action::Lock | Action::Unlock) {
            if what.contains('/') {
                return Err(Fail::Refused(format!(
                    "{word} is for a whole server, such as: sw {word} app-1"
                )));
            }
            node::name(what)?;
            return Ok(Order {
                verb,
                node: what.to_owned(),
                app: None,
            });
        }
        let (server, app) = what.split_once('/').ok_or_else(|| {
            Fail::Refused(format!(
                "Name the server and the app, such as: sw {word} app-1/shop"
            ))
        })?;
        node::name(server)?;
        if Scalar::Name.parse(app).is_err() {
            return Err(Fail::Refused(format!("{app} is not an app's name.")));
        }
        Ok(Order {
            verb,
            node: server.to_owned(),
            app: Some(app.to_owned()),
        })
    }

    fn target(&self) -> Target {
        self.app.clone().map_or(Target::Server, Target::App)
    }
}

/// Why the server did not take the click, for each code of C2 9.3 that these verbs meet.
fn refused(order: &Order, code: &str) -> String {
    let (node, app) = (&order.node, order.app.as_deref().unwrap_or_default());
    let why = match (code, order.verb) {
        ("locked", _) => format!(
            "{node} is locked and takes no click. Root on the server ends that: sw unlock {node} --ssh USER@HOST"
        ),
        ("rate", _) => format!(
            "Too many clicks. {node} takes 10 for an app in ten minutes and 60 a day. Try again later, or use --ssh."
        ),
        ("unknown_app", _) => format!("There is no app {app} on {node}."),
        ("click_denied", _) => format!(
            "The rules of {node} do not allow a click to {} {app}. Root changes them on the server: sudo swn rules show",
            order.verb.as_str()
        ),
        ("policy_denied", _) => {
            format!("{app} no longer fits the rules of {node}. It can only be stopped.")
        }
        ("nothing_to_do", Action::Start) => {
            format!(
                "{app} runs, or it is stopping right now. To see: the page of {app} in Horizon."
            )
        }
        ("nothing_to_do", Action::Stop) => {
            format!(
                "{app} is stopped, or it is starting right now. To see: the page of {app} in Horizon."
            )
        }
        ("nothing_to_do", Action::Restart) => {
            format!("{app} is stopped. To start it: sw start {node}/{app}")
        }
        ("nothing_to_do", _) => format!("{node} is locked already."),
        ("busy", _) => format!("{node} is busy with something else. Try again in a moment."),
        ("expired" | "not_yet", _) => format!(
            "The clocks of {node} and Horizon are more than a minute apart. Set them right and try again."
        ),
        _ => format!("{node} did not take it."),
    };
    format!("{why} (The server said {code}.)")
}

/// What is said when the server took the click. It has not ended yet: how it ended is in the server's receipt.
fn taken(order: &Order) -> String {
    let (node, app) = (&order.node, order.app.as_deref().unwrap_or_default());
    let doing = match order.verb {
        Action::Start => format!("{node} is starting {app}."),
        Action::Stop => format!("{node} is stopping {app}. It stays stopped until you start it."),
        Action::Restart => format!("{node} is restarting {app}."),
        _ => {
            return format!(
                "{node} is locked. It takes no click, and its apps keep running. Root on the server ends the lock: sw unlock {node} --ssh USER@HOST"
            );
        }
    };
    format!("{doing} To see how it ended: sw receipts {node}")
}

/// The click, through Horizon.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn click(cx: &mut Cx<'_>, order: &Order) -> Result<(), Fail> {
    let node = &order.node;
    if order.verb == Action::Unlock {
        return Err(Fail::Refused(format!(
            "No click ends a lock. Root on the server does: sw unlock {node} --ssh USER@HOST, or on the server itself: sudo swn unlock"
        )));
    }
    let asked = Ask {
        verb: order.verb,
        target: order.target(),
    }
    .to_bytes()
    .map_err(|_| Fail::Failed("sw could not write its question.".to_owned()))?;
    let live = ensure(cx, None)?;
    let path = format!("/api/v1/nodes/{node}/clicks");
    let response = call(&cx.folder, &live, "POST", &path, Some((TEXT, &asked)))?;
    if response.status != 200 {
        return Err(Fail::Failed(match response.refusal() {
            Api::NotFound => format!("Horizon knows no server {node}."),
            Api::NodeOffline => format!(
                "{node} is not connected to Horizon, so nothing was sent. With --ssh USER@HOST you can do this without Horizon."
            ),
            Api::Timeout => format!(
                "{node} did not answer in time. It may have done it all the same, so look before you try again."
            ),
            Api::BadVersion => {
                format!("{node} has older software, which takes no clicks. Update that server.")
            }
            _ => net::explain(&response),
        }));
    }
    let answer = Answer::parse(&response.body)
        .map_err(|_| Fail::Failed("Horizon's answer is not one to a click.".to_owned()))?;
    match answer.refused {
        Some(code) => Err(Fail::Failed(refused(order, &code))),
        None => {
            cx.tty.say(&taken(order));
            Ok(())
        }
    }
}

/// The same without Horizon, over the person's own SSH.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn over_ssh(cx: &mut Cx<'_>, order: &Order, destination: &str) -> Result<(), Fail> {
    let mut server = ssh::Ssh::new(destination)?;
    on(cx, order, &mut server)
}

/// [`over_ssh`] on a server that a test can stand in for.
///
/// # Errors
/// A [`Fail`] that says what to do.
pub fn on(cx: &mut Cx<'_>, order: &Order, server: &mut dyn Server) -> Result<(), Fail> {
    confirm_host(cx, server, None)?;
    let look = server.look()?;
    // The person names the server twice, by its name here and by its address there. Both have to be the same one.
    let policy = look.policy.as_ref().ok_or_else(|| {
        Fail::Refused("That server has no StarWalk on it. Nothing was changed.".to_owned())
    })?;
    match Policy::read(policy) {
        Ok(policy) if policy.applies_to.contains(&order.node) => {}
        Ok(_) => {
            return Err(Fail::Refused(format!(
                "The server at that address is not {}. Nothing was changed.",
                order.node
            )));
        }
        // An app can be stopped and a server locked also when its rules are damaged.
        Err(_) => {
            let question = format!(
                "The rules of that server are damaged, so sw cannot tell whether it is {}. Go on? [yes/no] ",
                order.node
            );
            if ask(cx, &question)? != "yes" {
                return Err(Fail::Ended("Nothing was changed.".to_owned()));
            }
        }
    }
    let root = look.root.ok_or_else(|| {
        Fail::Refused(
            "sw needs root on the server. Log in as root, or give your user sudo.".to_owned(),
        )
    })?;
    if root == Root::Asks {
        cx.tty.say("sudo on the server asks for your password.");
    }
    let words: Vec<&str> = [Some(order.verb.as_str()), order.app.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let said = server.swn(root, &words)?;
    if !said.trim().is_empty() {
        cx.tty.say(said.trim());
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use sw_docs::v2::Action;
    use sw_docs::v2::wire::CLICK_CODES;

    use super::{Order, refused};

    #[test]
    fn an_order_names_a_server_and_an_app() {
        let order = Order::new(Action::Stop, "app-1/shop").unwrap();
        assert_eq!(
            (order.node.as_str(), order.app.as_deref()),
            ("app-1", Some("shop"))
        );
        assert_eq!(Order::new(Action::Lock, "app-1").unwrap().app, None);
        for (verb, bad) in [
            (Action::Stop, "shop"),
            (Action::Stop, "app-1/"),
            (Action::Stop, "/shop"),
            (Action::Stop, "app-1/shop/web"),
            (Action::Restart, "app-1/-x"),
            (Action::Lock, "app-1/shop"),
            (Action::Unlock, ""),
        ] {
            assert!(Order::new(verb, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_code_is_said_with_its_word() {
        let order = Order::new(Action::Start, "app-1/shop").unwrap();
        for code in CLICK_CODES {
            assert!(refused(&order, code).ends_with(&format!("(The server said {code}.)")));
        }
    }
}
