//! C9 `first_run_time`: the quick start on a real machine, from nothing installed to an app that answers, and how
//! long that takes. It does what the page tells a person to do, with a software key in place of a security key
//! (`docs/guide/without-a-security-key.md`), and with `curl` as the browser.
//!
//! It installs Horizon on the machine it runs on and leaves it there, so it runs only when it is asked for, on a
//! machine that is there for that: `SW_REAL_RELEASE=<folder of xtask package>`, `-- --ignored`. It says how long each
//! part took. A person also reads and types, which nobody can time here.
#![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PASSWORD: &str = "tulip-orbit-quartz-lamp";
/// The target of C9 13.
const MOST: Duration = Duration::from_secs(600);
/// What `sw node pin` prints for the person to run on the server.
const SERVER_KEY: &str = "ssh-keygen -lf";

/// Runs a program with this typed into it, and gives what it said on both outputs.
fn run(command: &mut Command, typed: &str) -> (bool, String) {
    let line = format!("{command:?}");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|why| panic!("{line}: {why}"));
    // A program that asks nothing may be gone already.
    let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
    let done = child.wait_with_output().unwrap();
    let said = [done.stdout, done.stderr].concat();
    (
        done.status.success(),
        String::from_utf8_lossy(&said).into_owned(),
    )
}

/// The same, and it has to work.
fn done(command: &mut Command, typed: &str) -> String {
    let line = format!("{command:?}");
    let (well, said) = run(command, typed);
    assert!(well, "{line}\n{said}");
    said
}

/// A program as root.
fn root(program: &str) -> Command {
    if done(Command::new("id").arg("-u"), "").trim() == "0" {
        return Command::new(program);
    }
    let mut command = Command::new("sudo");
    command.args(["-n", program]);
    command
}

/// A question at a terminal, as root: `script` is the terminal, and the answer is typed when the question is there.
fn answered(line: &str, question: &str, answer: &str) -> String {
    let mut child = root("script")
        .args(["-qec", line, "/dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut typed = child.stdin.take().unwrap();
    let mut out = child.stdout.take().unwrap();
    let (mut said, mut asked, mut some) = (String::new(), false, [0; 1024]);
    loop {
        let got = out.read(&mut some).unwrap();
        if got == 0 {
            break;
        }
        said.push_str(&String::from_utf8_lossy(some.get(..got).unwrap()));
        if !asked && said.contains(question) {
            asked = true;
            writeln!(typed, "{answer}").unwrap();
        }
    }
    let ended = child.wait().unwrap();
    assert!(asked && ended.success(), "{line}: {ended}\n{said}");
    said
}

/// The person's browser: its cookies, and their certificate once they have it.
struct Browser {
    dir: PathBuf,
    passphrase: Option<String>,
}

impl Browser {
    /// One request. It gives where the answer sends the browser, and the page.
    fn ask(&self, url: &str, fields: Option<&[(&str, &str)]>) -> (String, Vec<u8>) {
        let jar = self.dir.join("cookies").display().to_string();
        let page = self.dir.join("page");
        let mut curl = Command::new("curl");
        curl.args(["-sS", "--max-time", "60", "-b", &jar, "-c", &jar, "-o"])
            .arg(&page)
            .args(["-w", "%{http_code} %{redirect_url}"]);
        // A person makes their browser trust the new certificate. The passphrase goes in through the input.
        let mut config = String::new();
        if let Some(passphrase) = &self.passphrase {
            curl.args(["-k", "--cert-type", "P12", "-K", "-"]);
            config = format!("cert = \"{}:{passphrase}\"\n", self.package().display());
        }
        if let Some(fields) = fields {
            let origin: Vec<&str> = url.splitn(4, '/').take(3).collect();
            curl.args(["-H", &format!("Origin: {}", origin.join("/"))]);
            curl.args(["-H", "Sec-Fetch-Site: same-origin", "-X", "POST"]);
            for (name, value) in fields {
                curl.args(["--data-urlencode", &format!("{name}={value}")]);
            }
            if fields.is_empty() {
                curl.args(["--data", ""]);
            }
        }
        let said = done(curl.arg(url), &config);
        let (status, to) = said.split_once(' ').unwrap();
        let page = std::fs::read(page).unwrap();
        assert!(
            matches!(status, "200" | "303"),
            "{url}: {said}\n{}",
            String::from_utf8_lossy(&page)
        );
        (to.trim().to_owned(), page)
    }

    fn read(&self, url: &str) -> String {
        String::from_utf8_lossy(&self.ask(url, None).1).into_owned()
    }

    /// Sends a form, and has to be sent on to this step.
    fn step(&self, base: &str, from: &str, fields: &[(&str, &str)], next: &str) {
        let (to, page) = self.ask(&format!("{base}/{from}"), Some(fields));
        let page = String::from_utf8_lossy(&page);
        assert_eq!(to, format!("{base}/{next}"), "{page}");
    }

    fn package(&self) -> PathBuf {
        self.dir.join("access.p12")
    }
}

/// What stands in a text between these two.
fn between<'a>(text: &'a str, before: &str, after: &str) -> &'a str {
    let (_, rest) = text
        .split_once(before)
        .unwrap_or_else(|| panic!("no {before} in {text}"));
    rest.split_once(after).expect(after).0
}

/// Tries again every second, for two minutes at most.
fn until<T>(what: &str, mut look: impl FnMut() -> Result<T, String>) -> T {
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        match look() {
            Ok(found) => return found,
            Err(why) => assert!(Instant::now() < end, "{what}: {why}"),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Says how long the part before took.
struct Clock {
    began: Instant,
    last: Instant,
}

impl Clock {
    fn mark(&mut self, part: &str) {
        println!("{:>5} s  {part}", self.last.elapsed().as_secs());
        self.last = Instant::now();
    }
}

#[test]
#[ignore = "installs Horizon on this machine"]
fn first_run_time() {
    let release = PathBuf::from(std::env::var_os("SW_REAL_RELEASE").expect("SW_REAL_RELEASE"));
    let dir = std::env::temp_dir().join(format!("first-run-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut clock = Clock {
        began: Instant::now(),
        last: Instant::now(),
    };

    // 1. Install Horizon.
    done(root("apt-get").args(["update", "-q"]), "");
    let packages = "curl podman uidmap dbus-user-session passt slirp4netns";
    done(
        root("apt-get")
            .args(["install", "-y", "-q"])
            .args(packages.split(' ')),
        "",
    );
    clock.mark("the packages of the system");
    let archive = format!("starwalk-{VERSION}-{}.tar.gz", std::env::consts::ARCH);
    let said = done(
        root("sh").arg("get.sh").arg(archive).current_dir(&release),
        "",
    );
    let code = between(&said, "http://localhost:7443/setup?code=", "\n");
    clock.mark("get.sh");

    // 3. The first setup in the browser, which this machine can open without a tunnel.
    let mut browser = Browser {
        dir: dir.clone(),
        passphrase: None,
    };
    let link = format!("http://localhost:7443/setup?code={}", code.trim());
    let first = browser.ask(&link, None).0;
    let base = first
        .strip_suffix("/1")
        .unwrap_or_else(|| panic!("{first}"));
    browser.step(base, "1", &[("org", "example-org")], "2");
    let login = [
        ("name", "admin-ops"),
        ("password", PASSWORD),
        ("confirm", PASSWORD),
    ];
    browser.step(base, "2", &login, "3");
    // The address and the ports that setup suggests.
    let page = browser.read(&format!("{base}/3"));
    let suggested = |name: &str| {
        let input = between(&page, &format!("name=\"{name}\""), ">");
        between(input, "value=\"", "\"").to_owned()
    };
    let (address, people) = (suggested("address"), suggested("people_port"));
    let agents = suggested("agent_port");
    let reach = [
        ("address", address.as_str()),
        ("people_port", &people),
        ("agent_port", &agents),
        ("do", "continue"),
    ];
    browser.step(base, "3", &reach, "4");
    let apps = [("mode", "single"), ("node", "app-1"), ("key", "")];
    browser.step(base, "4", &apps, "5");
    let page = until("the access package", || {
        let page = browser.read(&format!("{base}/5"));
        if page.contains("class=\"secret\"") {
            return Ok(page);
        }
        Err(page)
    });
    let passphrase = between(&page, "class=\"secret\">", "<").to_owned();
    let package = browser.ask(&format!("{base}/package"), None).1;
    std::fs::write(browser.package(), package).unwrap();
    // The person signs in at the real address, and then finishes setup.
    browser.passphrase = Some(passphrase.clone());
    let horizon = format!("https://{address}:{people}");
    let page = browser.read(&format!("{horizon}/"));
    let token = between(&page, "name=\"t\" value=\"", "\"");
    let signed = browser.ask(
        &format!("{horizon}/sign-in"),
        Some(&[("t", token), ("password", PASSWORD)]),
    );
    assert_eq!(signed.0, format!("{horizon}/"));
    let setup = Browser {
        dir: dir.clone(),
        passphrase: None,
    };
    assert!(
        setup
            .read(&format!("{base}/6"))
            .contains("admin-ops signed in")
    );
    let closed = setup.ask(&format!("{base}/6"), Some(&[])).1;
    assert!(String::from_utf8_lossy(&closed).contains("Setup is finished"));
    clock.mark("setup in the browser");

    // A key, and root's yes to it. Without a security key this is the way.
    let key = dir.join("key");
    done(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "try", "-f"])
            .arg(&key),
        "",
    );
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let line = format!(
        "swh software-keys on --person admin-ops --key '{}'",
        public.trim()
    );
    // Setup enrols this machine as a server after its last page, which takes a moment.
    until("this machine as a server", || {
        let (there, said) = run(root("test").args(["-s", "/etc/starwalk-node/policy"]), "");
        if there { Ok(()) } else { Err(said) }
    });
    let said = answered(&line, "yes", "yes");
    assert!(said.contains("took the new rules"), "{said}");
    clock.mark("the signing key");

    // 4. sw, from the archive that get.sh installs it from (`installer_window_for_real`).
    let name = format!("sw-{VERSION}-linux-{}", std::env::consts::ARCH);
    done(
        Command::new("tar")
            .arg("-xzf")
            .arg(release.join(format!("{name}.tar.gz")))
            .arg("-C")
            .arg(&dir),
        "",
    );
    let sw = |args: &[&str], typed: &str| {
        let mut sw = Command::new(dir.join(&name).join("sw"));
        sw.args(args).env("XDG_CONFIG_HOME", dir.join("config"));
        (format!("sw {args:?}"), run(&mut sw, typed))
    };
    let well = |(line, (well, said)): (String, (bool, String))| {
        assert!(well, "{line}\n{said}");
        said
    };
    let shown = |path: &Path| path.display().to_string();
    let login = [
        "login",
        "--horizon",
        &format!("{address}:{people}"),
        "--package",
        &shown(&browser.package()),
        "--key",
        &shown(&key),
    ];
    well(sw(&login, &format!("{passphrase}\n")));
    clock.mark("sw login");

    // 5. The first app. The person compares the server's key once, with what the server itself says.
    let held = until("the server's first report", || {
        let said = sw(&["node", "pin", "app-1"], "no\n").1.1;
        if said.contains("Do the two match?") {
            Ok(said)
        } else {
            Err(said)
        }
    });
    let command = held
        .lines()
        .find(|line| line.contains(SERVER_KEY))
        .unwrap_or_else(|| panic!("{held}"));
    let command = command.trim().trim_start_matches("sudo ");
    let own = done(root("sh").args(["-c", command]), "");
    let print = own.split(' ').find(|word| word.starts_with("SHA256:"));
    assert!(
        held.contains(print.unwrap_or_else(|| panic!("{own}"))),
        "{held}\n{own}"
    );
    let image = "docker.io/traefik/whoami";
    well(sw(&["app", "add", "app-1", image, "--port", "80"], "yes\n"));
    clock.mark("the approval");
    until("the app", || {
        let (well, said) = run(
            Command::new("curl").args(["-sS", "--max-time", "5", "http://127.0.0.1:20000/"]),
            "",
        );
        if well && said.contains("Hostname:") {
            Ok(())
        } else {
            Err(said)
        }
    });
    clock.mark("the app answers");

    let took = clock.began.elapsed();
    println!("{:>5} s  in all", took.as_secs());
    let _ = std::fs::remove_dir_all(&dir);
    assert!(took < MOST, "{} seconds", took.as_secs());
}
