//! The identity of a person (C8 3.1): the certificate, the access CA root and the key out of the access
//! package, as a connection to Horizon needs them.

use sw_pki::{pem_decode, pem_decode_secret, pem_encode};
use zeroize::Zeroizing;

use crate::Fail;

/// The largest the unlocked file may be.
pub const MOST_PEM: u64 = 8 * 1024;
/// The largest package `sw` reads (C7 5).
pub const MOST_PACKAGE: u64 = 64 * 1024;

/// A certificate, the root that signs Horizon's listener, and the key of the certificate.
pub struct Identity {
    /// The person's certificate, DER.
    pub certificate: Vec<u8>,
    /// The access CA root, DER.
    pub root: Vec<u8>,
    /// The private key, PKCS#8. Wiped when dropped.
    pub key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Identity")
    }
}

impl Identity {
    /// Opens an access package with its passphrase.
    ///
    /// # Errors
    /// [`Fail::Failed`] for a wrong passphrase or a file that is not a package.
    pub fn from_package(file: &[u8], passphrase: &str) -> Result<Identity, Fail> {
        let opened = sw_pkcs12::read(file, passphrase).map_err(|why| match why {
            sw_pkcs12::Error::Mac => Fail::Failed(
                "That is not the passphrase of this package, or the file was changed.".to_owned(),
            ),
            other => Fail::Failed(format!("That is not an access package: {other}.")),
        })?;
        let root = opened
            .ca_certs
            .first()
            .cloned()
            .ok_or_else(|| Fail::Failed("The package holds no access CA root.".to_owned()))?;
        Ok(Identity {
            certificate: opened.leaf_cert.clone(),
            root,
            key: Zeroizing::new(opened.key_pkcs8.to_vec()),
        })
    }

    /// The name on the certificate.
    ///
    /// # Errors
    /// [`Fail::Failed`] for a certificate that is not one of Horizon's.
    pub fn person(&self) -> Result<String, Fail> {
        let seen = sw_pki::read_client(&self.certificate).map_err(|_| {
            Fail::Failed("The package's certificate is not one that Horizon makes.".to_owned())
        })?;
        Ok(seen.common_name)
    }

    /// The unlocked file: the certificate, the root and the key, as three PEM blocks.
    #[must_use]
    pub fn to_pem(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(String::with_capacity(4096));
        text.push_str(&pem_encode("CERTIFICATE", &self.certificate));
        text.push_str(&pem_encode("CERTIFICATE", &self.root));
        text.push_str(&pem_encode("PRIVATE KEY", &self.key));
        text
    }

    /// Reads the unlocked file back.
    ///
    /// # Errors
    /// [`Fail::Refused`] for anything but the three blocks, in order.
    pub fn from_pem(text: &str) -> Result<Identity, Fail> {
        let wrong =
            || Fail::Refused("identity.pem is not what sw wrote. Run: sw logout".to_owned());
        const END: &str = "-----END CERTIFICATE-----\n";
        let first_end = text.find(END).ok_or_else(wrong)? + END.len();
        let (first, rest) = text.split_at_checked(first_end).ok_or_else(wrong)?;
        let second_end = rest.find(END).ok_or_else(wrong)? + END.len();
        let (second, third) = rest.split_at_checked(second_end).ok_or_else(wrong)?;
        Ok(Identity {
            certificate: pem_decode(first, "CERTIFICATE").map_err(|_| wrong())?,
            root: pem_decode(second, "CERTIFICATE").map_err(|_| wrong())?,
            key: pem_decode_secret(third, "PRIVATE KEY").map_err(|_| wrong())?,
        })
    }
}
