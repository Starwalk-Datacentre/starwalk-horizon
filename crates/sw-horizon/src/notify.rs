//! Tells systemd that a service is up, for the units of `Type=notify`: the listeners say so once their port is
//! open, so that whoever starts them knows that they answer. Without `NOTIFY_SOCKET` nothing is said.

use std::ffi::OsStr;
use std::io;
use std::os::unix::net::UnixDatagram;

/// Says that this program is ready, if systemd asked to be told.
///
/// # Errors
/// The socket that systemd named cannot be written to.
pub fn ready() -> io::Result<()> {
    match std::env::var_os("NOTIFY_SOCKET") {
        Some(socket) => ready_to(&socket),
        None => Ok(()),
    }
}

/// [`ready`] to a socket given by its path, or by `@` and an abstract name.
fn ready_to(name: &OsStr) -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    if let Some(name) = name.as_encoded_bytes().strip_prefix(b"@") {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt as _;
            let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
            socket.send_to_addr(b"READY=1", &address)?;
            return Ok(());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            return Err(io::Error::other(
                "an abstract socket name, which this system has not",
            ));
        }
    }
    socket.send_to(b"READY=1", name)?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::ready_to;

    #[test]
    fn ready_is_said_to_the_socket_that_was_named() {
        let dir = std::env::temp_dir().join(format!("swh-notify-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify");
        let listening = UnixDatagram::bind(&path).unwrap();
        ready_to(path.as_os_str()).unwrap();
        let mut said = [0u8; 16];
        let length = listening.recv(&mut said).unwrap();
        assert_eq!(&said[..length], b"READY=1");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
