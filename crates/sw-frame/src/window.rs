//! The messages between StarWalk's window and `sw` on a person's computer (contract C10 3.4). They are the frames of the
//! local sockets, on the standard input and output of `sw`.
//!
//! The window says [`FromWindow::Open`] once and first, and then only [`FromWindow::Form`]. `sw` says only pages. Each
//! page has a number, one higher each time, and a form names the page that it was on.

use crate::local::OK_TYPE;
use crate::{Frame, Reject, Spec, Table, pack};

const OPEN: u8 = 0x01;
const FORM: u8 = 0x02;

/// The most bytes of a `starwalk-window`.
const MOST_SAID: usize = 256;
/// The most bytes of a link.
pub const MOST_LINK: usize = 512;
/// The most bytes of a page, and of what a form holds.
pub const MOST_PAGE: usize = 1_048_576;
/// The digits of a number.
const MOST_DIGITS: usize = 10;

const SAID: [Spec; 2] = [
    Spec::new(OPEN, 2, 2, MOST_SAID + MOST_LINK),
    Spec::new(FORM, 2, 2, MOST_DIGITS + MOST_PAGE),
];
const SHOWN: [Spec; 1] = [Spec::new(OK_TYPE, 2, 2, MOST_DIGITS + MOST_PAGE)];

/// What `sw` accepts from the window.
pub const TO_SW: Table = Table {
    specs: &SAID,
    other_door: &[],
};

/// What the window accepts from `sw`.
pub const TO_WINDOW: Table = Table {
    specs: &SHOWN,
    other_door: &[],
};

/// What the window says.
#[derive(Clone, PartialEq, Eq)]
pub enum FromWindow {
    /// The link that it was opened with.
    Open {
        /// A `starwalk-window`.
        window: Vec<u8>,
        /// The link, as the system gave it.
        link: Vec<u8>,
    },
    /// What the person sent.
    Form {
        /// The number of the page that it was on.
        page: u32,
        /// What the form holds. It can be a password.
        body: Vec<u8>,
    },
}

/// Without what a form holds.
impl std::fmt::Debug for FromWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FromWindow::Open { .. } => f.write_str("Open"),
            FromWindow::Form { page, .. } => write!(f, "Form on page {page}"),
        }
    }
}

/// A page that `sw` made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page {
    /// Its number.
    pub number: u32,
    /// The page, HTML in UTF-8.
    pub html: Vec<u8>,
}

/// The two parts of a frame, each within its own limit.
fn two(frame: Frame, first: usize, second: usize) -> Result<(Vec<u8>, Vec<u8>), Reject> {
    let [one, two] = <[Vec<u8>; 2]>::try_from(frame.parts).map_err(|_| Reject::BadFormat)?;
    if one.len() > first || two.len() > second {
        return Err(Reject::TooLarge);
    }
    Ok((one, two))
}

/// A number in digits, in its one spelling, from 1.
fn number(digits: &[u8]) -> Result<u32, Reject> {
    if digits.first() == Some(&b'0') || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Reject::BadFormat);
    }
    let text = std::str::from_utf8(digits).map_err(|_| Reject::BadFormat)?;
    text.parse().map_err(|_| Reject::BadFormat)
}

impl FromWindow {
    /// Reads what a frame of [`TO_SW`] says.
    ///
    /// # Errors
    /// `too_large` for a part past its own limit, `bad_format` for a number that is none.
    pub fn read(frame: Frame) -> Result<FromWindow, Reject> {
        match frame.ftype {
            OPEN => {
                let (window, link) = two(frame, MOST_SAID, MOST_LINK)?;
                Ok(FromWindow::Open { window, link })
            }
            FORM => {
                let (page, body) = two(frame, MOST_DIGITS, MOST_PAGE)?;
                let page = number(&page)?;
                Ok(FromWindow::Form { page, body })
            }
            _ => Err(Reject::BadFormat),
        }
    }

    /// The bytes of its frame.
    ///
    /// # Errors
    /// `bad_format` for an empty part, and `too_large` for one past its limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Reject> {
        let digits;
        let (ftype, one, two, limits) = match self {
            FromWindow::Open { window, link } => (
                OPEN,
                window.as_slice(),
                link.as_slice(),
                (MOST_SAID, MOST_LINK),
            ),
            FromWindow::Form { page, body } => {
                digits = page.to_string();
                (
                    FORM,
                    digits.as_bytes(),
                    body.as_slice(),
                    (MOST_DIGITS, MOST_PAGE),
                )
            }
        };
        if one.len() > limits.0 || two.len() > limits.1 {
            return Err(Reject::TooLarge);
        }
        pack(ftype, &[one, two])
    }
}

impl Page {
    /// Reads what a frame of [`TO_WINDOW`] says.
    ///
    /// # Errors
    /// As [`FromWindow::read`].
    pub fn read(frame: Frame) -> Result<Page, Reject> {
        let (digits, html) = two(frame, MOST_DIGITS, MOST_PAGE)?;
        let number = number(&digits)?;
        Ok(Page { number, html })
    }

    /// The bytes of its frame.
    ///
    /// # Errors
    /// As [`FromWindow::to_bytes`].
    pub fn to_bytes(&self) -> Result<Vec<u8>, Reject> {
        if self.html.len() > MOST_PAGE {
            return Err(Reject::TooLarge);
        }
        pack(OK_TYPE, &[self.number.to_string().as_bytes(), &self.html])
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{FromWindow, MOST_LINK, MOST_PAGE, Page, TO_SW, TO_WINDOW};
    use crate::{Decoder, Reject, pack, parse};

    fn said(ftype: u8, parts: &[&[u8]]) -> Result<FromWindow, Reject> {
        FromWindow::read(parse(&pack(ftype, parts).unwrap(), &TO_SW)?)
    }

    /// C10 3.4: another type, count, length or number is refused, and a message counts only when all of it is there.
    #[test]
    fn window_takes_only_whole_messages() {
        let open = FromWindow::Open {
            window: b"format = starwalk-window\nversion = 1\nrelease = 0.2.0\n".to_vec(),
            link: b"starwalk:horizon.example.com/4c7n0w3z6r9t2y5b8d1f4h7k0m".to_vec(),
        };
        let form = FromWindow::Form {
            page: 7,
            body: b"do=approve".to_vec(),
        };
        let page = Page {
            number: u32::MAX,
            html: b"<p>".to_vec(),
        };
        for message in [&open, &form] {
            let bytes = message.to_bytes().unwrap();
            assert_eq!(
                FromWindow::read(parse(&bytes, &TO_SW).unwrap()).unwrap(),
                *message
            );
            // The other side does not take it.
            assert!(parse(&bytes, &TO_WINDOW).is_err());
            // It is there with its last byte, not before.
            let mut slowly = Decoder::new(TO_SW);
            for byte in &bytes {
                assert_eq!(slowly.next_frame(), Ok(None));
                slowly.push(&[*byte]);
            }
            let whole = slowly.next_frame().unwrap().unwrap();
            assert_eq!(FromWindow::read(whole).unwrap(), *message);
        }
        let bytes = page.to_bytes().unwrap();
        assert_eq!(
            Page::read(parse(&bytes, &TO_WINDOW).unwrap()).unwrap(),
            page
        );
        assert!(parse(&bytes, &TO_SW).is_err());

        // Types that nobody has, and too few or too many parts.
        for ftype in [0x00, 0x03, 0x80, 0x81, 0xff] {
            assert_eq!(said(ftype, &[b"1", b"a=b"]), Err(Reject::BadFormat));
        }
        for ftype in [0x01, 0x02] {
            assert_eq!(said(ftype, &[b"1"]), Err(Reject::BadFormat));
            assert_eq!(said(ftype, &[b"1", b"a=b", b"c"]), Err(Reject::BadFormat));
        }
        // Each part has its own limit: what one saves the other does not get.
        assert!(said(0x01, &[&[b'x'; 256], &[b'x'; MOST_LINK]]).is_ok());
        assert_eq!(
            said(0x01, &[b"x", &[b'x'; MOST_LINK + 1]]),
            Err(Reject::TooLarge)
        );
        assert_eq!(said(0x01, &[&[b'x'; 257], b"x"]), Err(Reject::TooLarge));
        let most = vec![b'x'; MOST_PAGE];
        let over = vec![b'x'; MOST_PAGE + 1];
        assert!(said(0x02, &[b"1", &most]).is_ok());
        assert_eq!(said(0x02, &[b"1", &over]), Err(Reject::TooLarge));
        let shown = |html: &[u8]| {
            Page {
                number: 1,
                html: html.to_vec(),
            }
            .to_bytes()
        };
        assert!(shown(&most).is_ok());
        assert_eq!(shown(&over), Err(Reject::TooLarge));
        assert_eq!(shown(b""), Err(Reject::BadFormat));
        let too_long = FromWindow::Open {
            window: b"x".to_vec(),
            link: vec![b'x'; MOST_LINK + 1],
        };
        assert_eq!(too_long.to_bytes(), Err(Reject::TooLarge));
        // A number has one spelling.
        for bad in [
            &b"0"[..],
            b"01",
            b"+1",
            b"-1",
            b" 1",
            b"1 ",
            b"x",
            b"4294967296",
        ] {
            assert_eq!(
                said(0x02, &[bad, b"a=b"]),
                Err(Reject::BadFormat),
                "{bad:?}"
            );
        }
        assert_eq!(said(0x02, &[b"12345678901", b"a=b"]), Err(Reject::TooLarge));
        // What a form holds is not printed.
        assert_eq!(format!("{form:?}"), "Form on page 7");
    }
}
