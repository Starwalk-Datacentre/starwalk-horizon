//! The stylesheet and the fonts that Horizon serves itself, so that no page loads anything from outside.

/// A file to serve.
#[derive(Clone, Copy, Debug)]
pub struct Asset {
    /// The content type.
    pub content_type: &'static str,
    pub bytes: &'static [u8],
}

const STYLE: &[u8] = include_bytes!("../assets/style.css");
const SANS: &[u8] = include_bytes!("../assets/geist/Geist-wght.woff2");
const MONO: &[u8] = include_bytes!("../assets/geist/GeistMono-wght.woff2");

/// The file under `/assets/`, or `None`.
#[must_use]
pub fn asset(name: &str) -> Option<Asset> {
    match name {
        "style.css" => Some(Asset {
            content_type: "text/css; charset=utf-8",
            bytes: STYLE,
        }),
        "geist.woff2" => Some(Asset {
            content_type: "font/woff2",
            bytes: SANS,
        }),
        "geist-mono.woff2" => Some(Asset {
            content_type: "font/woff2",
            bytes: MONO,
        }),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::asset;

    #[test]
    fn the_stylesheet_names_the_fonts_it_is_served_with() {
        let style = std::str::from_utf8(asset("style.css").unwrap().bytes).unwrap();
        for name in ["geist.woff2", "geist-mono.woff2"] {
            assert!(style.contains(name), "{name}");
            assert_eq!(&asset(name).unwrap().bytes[..4], b"wOF2");
        }
        // Nothing from outside, and no inline style or script anywhere.
        assert!(!style.contains("http://") && !style.contains("https://"));
        assert!(asset("app.js").is_none());
    }
}
