//! The node helper, `starwalk-node-priv` (contracts C2 to C6, C9 9 and C10).
//!
//! It runs as root and is the only writer of the node's state and journal. The agent reaches it through one socket, and
//! root through another (C10 4). It verifies every approval, click and bundle itself, decides on the node's own policy,
//! and signs every report and receipt with the node's report key.
//!
//! Not here yet: the approvals that need data or lent folders, which are refused with `bad_version`, and the verb
//! `facts`.
//!
//! * [`layout`]: where the files are, and who owns them.
//! * [`disk`]: opening files without following links, and replacing them in one step.
//! * [`system`]: what is asked of Linux, behind one trait, so the rest is tested anywhere.
//! * [`runs`]: what starts, stops and restarts an app.
//! * [`actions`] and [`apps`]: how an app of 0.1.0 was deployed, and how it is seen. Nothing asks for such a deploy any
//!   more.
//! * [`container`]: from a container that people approved to the unit that starts it.
//! * [`prepare`]: what an app stands on: its user, network, settings and images.
//! * [`plan`]: what a deploy makes of an app: its contents, its ports, and what there is to go back to.
//! * [`deploy`]: a new version beside the old one, the switch, and the way back.
//! * [`remove`]: the end of an app.
//! * [`seen`]: how the containers of an app are, and how that makes the app.
//! * [`bounds`] and [`filter`]: the memory of all apps, and what keeps them from the server itself.
//! * [`home`]: the address in the home network, and the pages that open there.
//! * [`load`]: the load and the memory of a container.
//! * [`logs`]: the lines of an app's log, read by a part without rights.
//! * `logfiles`: the files that hold them, and which of them go.
//! * `night`: the updates that apps take by themselves (C2 9.5).
//! * [`store`]: the state with one file for each app, and the move from the state of 0.1.0.
//! * [`versions`]: asking registries for new versions, on a thread of its own (C10 5.1).
//! * [`writer`]: the one thread that decides, signs and writes (C10 5).
//! * [`server`]: the two sockets, their checks, limits and rates (C10 3 and 4).
//! * [`client`]: the command line, a client of the root socket.
//! * [`fresh`]: clearing what Podman kept, before an app starts whose processes were all killed.
//! * [`install`]: the checks of a host and the installation of a node (C9 9).

pub mod actions;
pub mod apps;
pub mod bounds;
pub mod chain;
pub mod client;
pub mod commands;
pub mod container;
pub mod deploy;
pub mod disk;
mod doors;
mod enrol;
mod facts;
pub mod filter;
pub mod fresh;
pub mod health;
pub mod home;
pub mod install;
pub mod layout;
mod lists;
pub mod load;
mod logfiles;
pub mod logs;
mod night;
pub mod plan;
pub mod prepare;
pub mod remove;
mod rules;
pub mod runs;
pub mod seen;
pub mod server;
pub mod store;
pub mod swn;
pub mod system;
pub mod unit;
pub mod versions;
pub mod walls;
pub mod writer;
