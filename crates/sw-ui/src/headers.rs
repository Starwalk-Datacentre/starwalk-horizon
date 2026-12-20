//! The headers that every page goes out with (plan section 4). A page loads nothing from anywhere else, no
//! other page frames it, and it has no script.

/// For both servers of pages. The people port adds `strict-transport-security`, and a download or a
/// stylesheet may replace `content-type` and `cache-control`.
pub const SECURITY_HEADERS: [(&str, &str); 6] = [
    (
        "content-security-policy",
        "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; \
         frame-ancestors 'none'; base-uri 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
];
