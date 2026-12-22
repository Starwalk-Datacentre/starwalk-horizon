//! `sw.conf` (C8 3.1): where Horizon is and who you are. The document is `starwalk-swconf`, read as strictly as
//! every document is (`sw-docs`). Here its refusals are said in words.

use sw_docs::SwConf;

use crate::Fail;

/// The most bytes of the file.
pub const MOST: u64 = 1024;

/// Reads the file.
///
/// # Errors
/// [`Fail::Refused`] for a file that is not a `starwalk-swconf` of version 1.
pub fn read(bytes: &[u8]) -> Result<SwConf, Fail> {
    SwConf::parse(bytes).map_err(|why| {
        Fail::Refused(format!(
            "sw.conf is not a starwalk-swconf ({}). Remove it and sign in again.",
            why.code()
        ))
    })
}

/// Writes the file.
///
/// # Errors
/// [`Fail::Refused`] for a value that is not the form of its type, such as a key file's path of more than 200
/// characters or one with a character that is not plain ASCII.
pub fn write(conf: &SwConf) -> Result<Vec<u8>, Fail> {
    conf.to_bytes().map_err(|why| {
        Fail::Refused(format!(
            "Cannot keep these settings ({}). A key file's path must be plain ASCII of at most 200 characters.",
            why.code()
        ))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{read, write};
    use sw_docs::SwConf;

    fn example() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/contracts/examples/api/sw.conf"
        ))
        .unwrap()
    }

    #[test]
    fn the_worked_example_is_read_and_written_back() {
        let bytes = example();
        let conf = read(&bytes).unwrap();
        assert_eq!(
            (
                conf.horizon.as_str(),
                conf.people_port,
                conf.person.as_str()
            ),
            ("10.0.0.5", 8443, "admin-ops")
        );
        assert_eq!(
            conf.key.as_deref(),
            Some("/Users/admin-ops/.ssh/id_ed25519_sk")
        );
        assert_eq!(write(&conf).unwrap(), bytes);
        let without = SwConf { key: None, ..conf };
        assert!(
            String::from_utf8(write(&without).unwrap())
                .unwrap()
                .ends_with("person = admin-ops\n")
        );
    }

    #[test]
    fn anything_else_is_refused_and_a_path_that_does_not_fit_is_not_kept() {
        for bad in [
            "",
            "format = starwalk-swconf\nversion = 2\nhorizon = 10.0.0.5\npeople_port = 8443\nperson = a\n",
            "format = starwalk-swconf\nversion = 1\nhorizon = 10.0.0.5\npeople_port = 0\nperson = a\n",
            "format = starwalk-swconf\nversion = 1\nhorizon = 10.0.0.5\npeople_port = 8443\nperson = a\nextra = 1\n",
            "format = starwalk-swconf\nversion = 1\nhorizon = 10.0.0.5\nperson = a\n",
        ] {
            assert!(read(bad.as_bytes()).is_err(), "{bad:?}");
        }
        let long = SwConf {
            horizon: "10.0.0.5".to_owned(),
            people_port: 8443,
            person: "a".to_owned(),
            key: Some("é".repeat(10)),
        };
        assert!(write(&long).is_err());
    }
}
