//! The stylesheets and the fonts that Horizon serves itself, so that no page loads anything from outside.
//!
//! They carry a digest of their content in their name, so a browser keeps them for a year and still gets the new ones
//! after an update.

use std::sync::LazyLock;

/// A file to serve.
#[derive(Clone, Copy, Debug)]
pub struct Asset {
    /// The content type.
    pub content_type: &'static str,
    pub bytes: &'static [u8],
    /// Its name has its digest, so it never changes.
    pub forever: bool,
}

const SANS: &[u8] = include_bytes!("../assets/geist/Geist-wght.woff2");
const MONO: &[u8] = include_bytes!("../assets/geist/GeistMono-wght.woff2");
const PIXEL: &[u8] = include_bytes!("../assets/geist/GeistPixel-Circle.woff2");
/// The fonts by the name that the stylesheet gives them.
const FONTS: [(&str, &[u8]); 3] = [
    ("geist", SANS),
    ("geist-mono", MONO),
    ("geist-pixel", PIXEL),
];

/// A name that changes with the content (FNV-1a, 64 bits). It protects nothing: only an update has to change it.
fn named(stem: &str, bytes: &[u8], end: &str) -> String {
    let digest = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |sum, byte| {
        (sum ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{stem}-{digest:016x}.{end}")
}

struct Named {
    fonts: Vec<(String, &'static [u8])>,
    sheet: String,
    sheet_name: String,
}

static NAMED: LazyLock<Named> = LazyLock::new(|| {
    let mut sheet = include_str!("../assets/horizon.css").to_owned();
    let mut fonts = Vec::new();
    for (stem, bytes) in FONTS {
        let name = named(stem, bytes, "woff2");
        sheet = sheet.replace(
            &format!("url(\"{stem}.woff2\")"),
            &format!("url(\"{name}\")"),
        );
        fonts.push((name, bytes));
    }
    let sheet_name = named("horizon", sheet.as_bytes(), "css");
    Named {
        fonts,
        sheet,
        sheet_name,
    }
});

/// The address of the stylesheet.
pub(crate) fn stylesheet() -> String {
    format!("/assets/{}", NAMED.sheet_name)
}

/// The file under `/assets/`, or `None`.
#[must_use]
pub fn asset(name: &str) -> Option<Asset> {
    let css = "text/css; charset=utf-8";
    let font = "font/woff2";
    let (content_type, bytes, forever) = match name {
        _ if name == NAMED.sheet_name => (css, NAMED.sheet.as_bytes(), true),
        _ => {
            let (_, bytes) = NAMED.fonts.iter().find(|(n, _)| n == name)?;
            (font, *bytes, true)
        }
    };
    Some(Asset {
        content_type,
        bytes,
        forever,
    })
}

/// The files that StarWalk's window has in itself (contract C10 3.4), by the path that its pages ask for.
#[must_use]
pub fn window_asset(path: &str) -> Option<Asset> {
    let (content_type, bytes): (_, &[u8]) = match path {
        "/window.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../assets/window.css"),
        ),
        "/geist.woff2" => ("font/woff2", SANS),
        "/geist-mono.woff2" => ("font/woff2", MONO),
        _ => return None,
    };
    Some(Asset {
        content_type,
        bytes,
        forever: true,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{NAMED, asset, stylesheet};

    #[test]
    fn the_stylesheet_names_the_fonts_it_is_served_with() {
        let address = stylesheet();
        let held = asset(address.strip_prefix("/assets/").unwrap()).unwrap();
        assert!(held.forever);
        let new = std::str::from_utf8(held.bytes).unwrap();
        assert_eq!(NAMED.fonts.len(), 3);
        for (name, _) in &NAMED.fonts {
            assert!(new.contains(&format!("url(\"{name}\")")), "{name}");
            let font = asset(name).unwrap();
            assert!(font.forever);
            assert_eq!(&font.bytes[..4], b"wOF2");
        }
        assert_eq!(new.matches("url(").count(), 3);
        // Nothing from outside, and no script anywhere.
        assert!(!new.contains("http://") && !new.contains("https://"));
        assert!(asset("app.js").is_none() && asset("horizon.css").is_none());
    }
}
