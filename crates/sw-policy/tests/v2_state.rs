#![cfg(test)]
//! What a server remembers in the form of today: the take over of the state of 0.1.0 (C9 10.5), the table of losses
//! and what may be forgotten (C10 6.1 and 6.4).

mod common;

use std::collections::BTreeMap;

use common::{NOW, example};
use sw_docs::nodestate::REMOVED_KEPT_SECONDS;
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::{Action, Used};
use sw_policy::v2::state::{Before, Ended, Unit, after_loss, prune, take_over, waits_until};
use sw_text::{Scalar, Value};

const IMAGE: &str = "registry.example.com/shop@sha256:\
     1111111111111111111111111111111111111111111111111111111111111111";

/// A server of 0.1.0: whether its apps have units, how the open action ended, and whether a unit can be read.
struct Server {
    units: bool,
    ended: Option<Ended>,
    fails: bool,
}

impl Before for Server {
    type Error = &'static str;

    fn unit(&self, _app: &str, _user: &str) -> Result<Option<Unit>, &'static str> {
        if self.fails {
            return Err("the disk");
        }
        let Ok(Value::Image(image)) = Scalar::Image.parse(IMAGE) else {
            panic!("the image of the test");
        };
        Ok(self.units.then_some(Unit { image, inner: 8080 }))
    }

    fn ended(&self, _id: &str) -> Option<Ended> {
        self.ended
    }

    fn newest(&self) -> u32 {
        41
    }
}

const PLAIN: Server = Server {
    units: true,
    ended: None,
    fails: false,
};

fn old() -> sw_docs::NodeState {
    sw_docs::NodeState::parse(example("internal/nodestate").as_bytes()).unwrap()
}

fn moved(old: &sw_docs::NodeState, server: &Server) -> (NodeState, BTreeMap<String, AppState>) {
    let (node, apps) = take_over(old, server, NOW).unwrap();
    // Everything that comes out can be written, and reads back the same.
    assert_eq!(
        NodeState::parse(&node.to_bytes().unwrap()),
        Ok(node.clone())
    );
    for app in &apps {
        assert_eq!(AppState::parse(&app.to_bytes().unwrap()).as_ref(), Ok(app));
    }
    (node, apps.into_iter().map(|a| (a.app.clone(), a)).collect())
}

#[test]
fn nothing_of_the_old_state_is_lost() {
    let old = old();
    let (node, apps) = moved(&old, &PLAIN);
    assert_eq!(
        (&node.node, node.epoch, node.seq),
        (&old.node, old.epoch, old.seq)
    );
    assert_eq!((node.bundle, node.created), (old.bundle, old.created));
    assert_eq!(node.quarantine_until, old.quarantine_until);
    assert_eq!((node.locked, node.clicks, node.used.len()), (None, None, 0));
    assert_eq!(apps.len(), old.apps.len());
    for record in &old.apps {
        let app = &apps[&record.name];
        assert_eq!(
            (app.generation, &app.user),
            (record.generation, &record.user)
        );
        assert_eq!(
            (&app.environment, app.removed),
            (&record.environment, record.removed)
        );
        assert_eq!((app.form, app.approval, app.stopped), (1, None, false));
    }

    let shop = &apps["shop"];
    let port = &shop.ports[0];
    let host = old.apps.iter().find(|a| a.name == "shop").unwrap().port;
    assert_eq!((port.container.as_str(), Some(port.host)), ("shop", host));
    assert_eq!((port.inner.port, port.inner.udp), (8080, false));
    let runs = &shop.runs[0];
    assert_eq!(runs.source.to_string(), "registry.example.com/shop");
    assert_eq!(
        (runs.container.as_str(), &runs.tag, runs.digest),
        ("shop", &None, [0x11; 32])
    );
    // A removed app runs nothing, whatever lies in its unit.
    let blog = &apps["blog"];
    assert!(blog.removed.is_some() && blog.runs.is_empty() && blog.ports.is_empty());
}

#[test]
fn an_open_action_stays_open_until_its_receipt_is_there() {
    let old = old();
    let before = old.apps.iter().find(|a| a.name == "shop").unwrap();
    let before = before.open.clone().unwrap();
    let (_, apps) = moved(&old, &PLAIN);
    let open = apps["shop"].open.clone().unwrap();
    assert_eq!((open.id, open.digest), (Some(before.id), before.digest));
    assert_eq!((open.action, open.rseq), (Action::Deploy, 41));

    for applied in [true, false] {
        let ended = Some(Ended {
            applied,
            time: NOW - 5,
        });
        let (_, apps) = moved(&old, &Server { ended, ..PLAIN });
        assert_eq!((&apps["shop"].open, apps["shop"].removed), (&None, None));
        assert_eq!(apps["shop"].ports.len(), 1);
    }

    // A removal that had its receipt took the app away. One that did not work left it.
    let mut remove = old.clone();
    let shop = remove.apps.iter_mut().find(|a| a.name == "shop").unwrap();
    shop.open.as_mut().unwrap().action = "remove".to_owned();
    for (applied, removed, ports) in [(true, Some(NOW - 5), 0), (false, None, 1)] {
        let ended = Some(Ended {
            applied,
            time: NOW - 5,
        });
        let (_, apps) = moved(&remove, &Server { ended, ..PLAIN });
        let shop = &apps["shop"];
        assert_eq!(
            (shop.removed, shop.ports.len(), shop.runs.len()),
            (removed, ports, ports)
        );
        assert_eq!(shop.open, None);
    }
    let (_, apps) = moved(&remove, &PLAIN);
    assert_eq!(apps["shop"].open.as_ref().unwrap().action, Action::Remove);
}

#[test]
fn an_app_without_a_unit_and_a_unit_that_cannot_be_read() {
    let (_, apps) = moved(
        &old(),
        &Server {
            units: false,
            ..PLAIN
        },
    );
    assert!(apps["shop"].ports.is_empty() && apps["shop"].runs.is_empty());
    let fails = Server {
        fails: true,
        ..PLAIN
    };
    assert_eq!(take_over(&old(), &fails, NOW).map(|_| ()), Err("the disk"));
}

#[test]
fn the_table_of_losses() {
    let (good, _) = moved(&old(), &PLAIN);
    let low = u32::try_from(NOW).unwrap();

    let both = after_loss(
        "app-1",
        Some(good.clone()),
        Some(good.epoch),
        Some(3600),
        NOW,
    );
    assert_eq!(both, (good.clone(), false));

    // The journal is lost: a new epoch, past the clock and past the old one.
    let (state, reset) = after_loss("app-1", Some(good.clone()), None, Some(3600), NOW);
    assert!(reset && state.epoch == low.max(good.epoch + 1));
    assert_eq!(
        NodeState {
            epoch: good.epoch,
            ..state
        },
        good
    );
    let (state, _) = after_loss("app-1", Some(good.clone()), None, None, 5);
    assert_eq!(state.epoch, good.epoch + 1);

    // The state is lost: approvals wait, and the server is locked.
    for (validity, wait) in [(Some(3600), 3660), (None, 86_460)] {
        let (state, reset) = after_loss("app-1", None, Some(7), validity, NOW);
        assert!(!reset && state.epoch == 7 && state.seq == low);
        assert_eq!(
            (state.quarantine_until, state.locked),
            (Some(NOW + wait), Some(NOW))
        );
        assert_eq!(waits_until(validity, NOW), NOW + wait);
        state.to_bytes().unwrap();
    }
    let (state, reset) = after_loss("app-1", None, None, None, NOW);
    assert!(reset && state.epoch == low && state.locked.is_some());
}

#[test]
fn what_may_be_forgotten() {
    let (mut node, mut apps) = moved(&old(), &PLAIN);
    let used = |id: &str, until| Used {
        id: id.to_owned(),
        until,
    };
    let ids = ["7a4c2e9g1j5m8p3r6t0v4x7z2b", "7a4c2e9g1j5m8p3r6t0v4x7z2c"];
    node.used = vec![used(ids[0], NOW - 60), used(ids[1], NOW - 61)];
    apps.get_mut("shop").unwrap().used = node.used.clone();
    let at = NOW - REMOVED_KEPT_SECONDS;
    let blog = |removed, data_kept, apps: &mut BTreeMap<String, AppState>| {
        let blog = apps.get_mut("blog").unwrap();
        (blog.removed, blog.data_kept) = (Some(removed), data_kept);
    };
    blog(at, false, &mut apps);
    assert_eq!(prune(&mut node, &mut apps, NOW), Vec::<String>::new());
    assert_eq!(node.used, vec![used(ids[0], NOW - 60)]);
    assert_eq!(apps["shop"].used, node.used);
    blog(at - 1, false, &mut apps);
    assert_eq!(prune(&mut node, &mut apps, NOW), vec!["blog".to_owned()]);
    // As long as its data is kept, so is what is known about it.
    blog(at - 1, true, &mut apps);
    assert_eq!(prune(&mut node, &mut apps, NOW), Vec::<String>::new());
}
