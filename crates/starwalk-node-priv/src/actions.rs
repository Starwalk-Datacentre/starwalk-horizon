//! What runs when an intent has been accepted (C2 3.1). The helper records the intent first
//! (C2 5 step 10) and then runs this in a worker of its own.
//!
//! Step 1.2 builds the decisions and not the actions, so [`Stub`] deploys nothing and says so.
//! Step 1.3 puts the real actions, with rootless Podman, behind the same trait.

use sw_docs::Action;
use sw_text::Image;

/// An accepted intent, as a worker needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    /// The intent's id.
    pub id: String,
    /// The app.
    pub app: String,
    /// The app's user on the node.
    pub user: String,
    /// The app's host port, while it has one.
    pub port: Option<u16>,
    /// What to do.
    pub action: Action,
}

/// How an action ended (C6 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `applied`, `rolled_back` or `failed`.
    pub result: &'static str,
    /// `ok`, or why.
    pub code: &'static str,
}

impl Outcome {
    /// Done as asked.
    pub const APPLIED: Outcome = Outcome {
        result: "applied",
        code: "ok",
    };
    /// Nothing was started.
    pub const NOT_STARTED: Outcome = Outcome {
        result: "failed",
        code: "start_failed",
    };
    /// Stopped by the helper, which could not let it run on.
    pub const STOPPED: Outcome = Outcome {
        result: "failed",
        code: "internal",
    };
}

/// An app as it runs, for a report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Running {
    /// The image that is running.
    pub image: Image,
    /// `running`, `starting`, `failed` or `stopped`.
    pub state: &'static str,
    /// Since when it has been so.
    pub since: u64,
    /// How often it was restarted.
    pub restarts: u32,
}

/// The fixed steps that the helper runs, and what it can read back.
pub trait Actions: Send + Sync + 'static {
    /// Carries out an accepted intent. It returns when it has ended, well or not.
    fn run(&self, job: &Job) -> Outcome;
    /// How an app is running, for the monitor, or `None` when nothing of it runs.
    fn observe(&self, app: &str, user: &str) -> Option<Running>;
    /// What the app printed since a time, the newest last, at most about `lines` lines.
    fn logs(&self, app: &str, user: &str, lines: u32, since: u64) -> Vec<u8>;
}

/// Step 1.2: no container runs. A deploy ends `failed` with `start_failed`, and a removal of an
/// app, which has nothing to take away, ends `applied`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stub;

impl Actions for Stub {
    fn run(&self, job: &Job) -> Outcome {
        match job.action {
            Action::Deploy(_) => Outcome::NOT_STARTED,
            Action::Remove => Outcome::APPLIED,
        }
    }

    fn observe(&self, _app: &str, _user: &str) -> Option<Running> {
        None
    }

    fn logs(&self, _app: &str, _user: &str, _lines: u32, _since: u64) -> Vec<u8> {
        Vec::new()
    }
}
