//! The calls about nodes (C8 5 and 6): a node enrolled over the admin's own SSH, its newest report, and a
//! node cut off. Horizon never connects to a node: `sw` does, and brings here what the node made.

use std::sync::Arc;

use sw_api::{Fail, parts};
use sw_docs::{Enrol, Icall, NodeConf, Op};
use sw_horizon::{issuer, registry};
use sw_sig::{Namespace, Require, verify};
use sw_store::View;

use super::{Answer, from_refusal, internal, parts as answer_parts, text};
use crate::door::Client;
use crate::nodes;
use crate::state::App;

/// A node's clock and Horizon's agree to within this (C8 6).
const SKEW: u64 = 300;
/// The most bytes of the agent CA root.
const MOST_ROOT: u64 = 16 * 1024;

/// `GET /api/v1/nodes/<name>/report`: the newest report of an enrolled node, and its signature.
pub(super) fn report(app: &App, node: &str) -> Answer {
    if matches!(registry::look(&app.layout, node), registry::Lookup::Missing)
        || !app.layout.view_db().exists()
    {
        return Err(Fail::NotFound);
    }
    let view = View::open_read_only(&app.layout.view_db()).map_err(|why| internal(app, &why))?;
    let held = view
        .signed_report(node)
        .map_err(|why| internal(app, &why))?
        .ok_or(Fail::NotFound)?;
    answer_parts(&[&held.document, &held.signature])
}

/// `POST /api/v1/nodes`, with `?replace=1` to enrol a name again: the node's proof that it holds its new TLS key
/// is checked, the issuer makes its certificate, and Horizon records the node.
pub(super) async fn enrol(app: &Arc<App>, client: &Client, body: &[u8], replace: bool) -> Answer {
    let held = parts::parse(body)?;
    let [document, signature] = held.as_slice() else {
        return Err(Fail::BadFormat);
    };
    let enrol = Enrol::parse(document).map_err(from_refusal)?;
    // The key in the document signs it: a proof of holding it, and of nothing else (C5 9).
    verify(
        signature,
        document,
        Namespace::Csr,
        &[enrol.public_key.blob()],
        Require::Software,
    )
    .map_err(|_| Fail::BadSignature)?;
    if enrol.time.abs_diff(app.now()) > SKEW {
        return Err(Fail::BadFormat);
    }
    let node = enrol.node.clone();
    // Looking, issuing and recording are one change, so that two calls for one name cannot cross.
    let _turn = app.changing.lock().await;
    let taken = !matches!(
        registry::look(&app.layout, &node),
        registry::Lookup::Missing
    );
    if taken && !replace {
        return Err(Fail::Conflict);
    }
    let socket = app.layout.issuer_socket();
    if taken {
        cancel_old(app, &node).await?;
    }
    let call = Icall {
        node: Some(node.clone()),
        public_key: Some(enrol.public_key.clone()),
        ..Icall::default()
    };
    let answer = tokio::task::spawn_blocking(move || issuer::call(&socket, Op::IssueNode, &call))
        .await
        .map_err(|why| internal(app, &why))?
        .map_err(|why| refused(app, &why))?;
    let certificate = answer
        .rest
        .first()
        .cloned()
        .ok_or_else(|| internal(app, &"the issuer sent no certificate"))?;
    let root = sw_files::read(&app.layout.agent_ca(), MOST_ROOT)
        .map_err(|why| internal(app, &why))?
        .ok_or_else(|| internal(app, &"there is no agent CA"))?;
    let conf = NodeConf {
        node: node.clone(),
        horizon: app.config.address.clone(),
        agent_port: app.config.agent_port,
    }
    .to_bytes()
    .map_err(from_refusal)?;
    nodes::enrol(
        &app.layout,
        &node,
        enrol.report_key.clone(),
        &client.person,
        app.now(),
    )
    .map_err(|why| internal(app, &why))?;
    (app.log)(&format!(
        "node {}: {node} by {}",
        if taken { "enrolled again" } else { "enrolled" },
        client.person
    ));
    answer_parts(&[&conf, &certificate, &root])
}

/// `POST /api/v1/nodes/<name>/revoke`: the node is cut off from Horizon. Its apps keep running.
pub(super) async fn revoke(app: &Arc<App>, client: &Client, node: &str) -> Answer {
    revoke_node(app, node).await?;
    (app.log)(&format!("node revoked: {node} by {}", client.person));
    Ok(text(Vec::new()))
}

/// Cuts a node off, for the API and for the pages.
pub(crate) async fn revoke_node(app: &Arc<App>, node: &str) -> Result<(), Fail> {
    let _turn = app.changing.lock().await;
    let layout = app.layout.clone();
    let (name, now) = (node.to_owned(), app.now());
    tokio::task::spawn_blocking(move || nodes::revoke(&layout, &name, now))
        .await
        .map_err(|why| internal(app, &why))?
        .map_err(|why| match why {
            nodes::Error::NoSuchNode => Fail::NotFound,
            nodes::Error::Issuer(issuer::Error::Refused { code, retry }) if code == "rate" => {
                Fail::Rate(retry.unwrap_or(60))
            }
            other => internal(app, &other),
        })?;
    // Another machine may get this name. The server is cut off by now, so a problem here is only logged.
    let forgotten = app.people().forget_icons(node);
    if let Err(why) = forgotten {
        (app.log)(&format!("the icons of {node} are still there: {why}"));
    }
    Ok(())
}

/// A node enrolled again loses its earlier certificates, so that keys that were lost or taken open nothing.
/// The record of them that the issuer keeps may be gone, which leaves nothing to cancel.
async fn cancel_old(app: &Arc<App>, node: &str) -> Result<(), Fail> {
    let socket = app.layout.issuer_socket();
    let call = Icall {
        kind: Some("node".to_owned()),
        who: Some(node.to_owned()),
        reason: Some("replaced".to_owned()),
        ..Icall::default()
    };
    let cancelled =
        tokio::task::spawn_blocking(move || issuer::call(&socket, Op::Revoke, &call).map(|_| ()))
            .await
            .map_err(|why| internal(app, &why))?;
    match cancelled {
        Ok(()) => Ok(()),
        Err(issuer::Error::Refused { code, .. }) if code == "not_ready" => {
            (app.log)(&format!(
                "the issuer holds no certificate of {node} to cancel"
            ));
            Ok(())
        }
        Err(why) => Err(refused(app, &why)),
    }
}

/// What the issuer's refusal is for the caller.
fn refused(app: &App, why: &issuer::Error) -> Fail {
    match why {
        issuer::Error::Refused { code, retry } if code == "rate" => Fail::Rate(retry.unwrap_or(60)),
        other => internal(app, other),
    }
}
