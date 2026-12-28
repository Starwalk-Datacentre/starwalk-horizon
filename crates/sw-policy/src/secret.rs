//! What looks like a password. An app's settings go through Horizon, which can read them. So until a value can be sealed
//! for one server (C2 3.2), nothing that looks like a password is put there (C2 3.13, C8 5.4).
//!
//! This goes by the name and by the form of the value. A password under a harmless name is not found, so whoever types a
//! setting is told that Horizon can read it.

/// Words in the name of a setting that say what it is, wherever they stand between two marks or at an end.
const WORDS: [&str; 19] = [
    "apikey",
    "auth",
    "credential",
    "credentials",
    "dsn",
    "key",
    "pass",
    "passcode",
    "passphrase",
    "passwd",
    "password",
    "pat",
    "pin",
    "privatekey",
    "pw",
    "pwd",
    "salt",
    "secret",
    "token",
];

/// The same as the end of a word, such as `PGPASSWORD`.
const ENDS: [&str; 7] = [
    "apikey",
    "passphrase",
    "passwd",
    "password",
    "privatekey",
    "secret",
    "token",
];

/// How keys that people copy from a service begin.
const STARTS: [&str; 12] = [
    "-----BEGIN ",
    "AKIA",
    "Basic ",
    "Bearer ",
    "eyJ",
    "ghp_",
    "github_pat_",
    "glpat-",
    "sk-",
    "sk_live_",
    "xoxb-",
    "xoxp-",
];

/// Whether a setting of this name with this value looks like a password.
#[must_use]
pub fn looks_like_one(name: &str, value: &str) -> bool {
    // Nothing, and a plain yes or no, is none: `DISABLE_AUTH=true`.
    if value.is_empty() || ["true", "false", "yes", "no", "on", "off"].contains(&value) {
        return false;
    }
    let name = split(name);
    let mut words = name.split('_').filter(|word| !word.is_empty());
    // `..._FILE` and `..._PATH` say where it is, and not what it is.
    let place = ["file", "path"].iter().any(|end| name.ends_with(end)) && value.starts_with('/');
    let by_name = !place
        && words.any(|word| {
            // `KEYS` as well as `KEY`.
            let one = word.strip_suffix('s').unwrap_or(word);
            [word, one].iter().any(|word| WORDS.contains(word))
                || ENDS.iter().any(|end| word.ends_with(end))
        });
    by_name || STARTS.iter().any(|start| value.starts_with(start)) || in_address(value)
}

/// The name in small letters, with `_` between its words: `dbPassword` and `DB-PASSWORD` are `db_password`.
fn split(name: &str) -> String {
    let mut out = String::new();
    let mut small = false;
    for c in name.chars() {
        if c.is_ascii_uppercase() && small {
            out.push('_');
        }
        small = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            '_'
        });
    }
    out
}

/// `postgres://shop:hunter2@db/shop`: an address with a password in it.
fn in_address(value: &str) -> bool {
    value.split_once("://").is_some_and(|(_, rest)| {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        host.rsplit_once('@')
            .and_then(|(who, _)| who.split_once(':'))
            .is_some_and(|(_, password)| !password.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::looks_like_one;

    #[test]
    fn passwords_by_name_and_by_form() {
        for (name, value) in [
            ("POSTGRES_PASSWORD", "hunter2"),
            ("PGPASSWORD", "hunter2"),
            ("dbPassword", "hunter2"),
            ("db-pass", "hunter2"),
            ("SECRET_KEY_BASE", "0f0f"),
            ("API_KEYS", "one,two"),
            ("apiKey", "one"),
            ("JWT_SECRET", "x"),
            ("GITHUB_TOKEN", "x"),
            ("SMTP_PASSWORD_FILE", "hunter2"),
            ("DATABASE_URL", "postgres://shop:hunter2@db/shop"),
            ("SETTING", "ghp_0123456789"),
        ] {
            assert!(looks_like_one(name, value), "{name}={value}");
        }
        // Put together here, so that no header of a key stands in this file.
        let header = format!("-----BEGIN {} KEY-----", "PRIVATE");
        assert!(looks_like_one("SETTING", &header));
    }

    #[test]
    fn other_settings() {
        for (name, value) in [
            ("TZ", "Europe/Berlin"),
            ("DATABASE_URL", "postgres://db/shop"),
            ("DATABASE_URL", "postgres://shop@db/shop"),
            ("DATABASE_URL", "http://db:8080/a@b:c"),
            ("SMTP_PASSWORD_FILE", "/run/secrets/smtp"),
            ("DISABLE_AUTH", "true"),
            ("POSTGRES_PASSWORD", ""),
            ("KEYBOARD", "de"),
            ("COMPASS", "north"),
            ("PINNED", "3"),
            ("MONKEY", "yes please"),
        ] {
            assert!(!looks_like_one(name, value), "{name}={value}");
        }
    }
}
