//! The limits of contract C1 section 3.6, as constants.
//!
//! A format may set lower limits for its own documents (see `Schema`). It never sets higher ones.

/// The most bytes in any document: 1 MiB.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// The most lines in any document.
pub const MAX_DOCUMENT_LINES: usize = 2048;

/// The most bytes in one line, counting its LF.
pub const MAX_LINE_BYTES: usize = 1100;

/// The most characters in one value.
pub const MAX_VALUE_CHARS: usize = 1024;

/// The most items in one list.
pub const MAX_LIST_ITEMS: usize = 64;

/// The most bytes in one signature file. The signature reader (`sw-sig`) enforces it.
pub const MAX_SIGNATURE_FILE_BYTES: usize = 4096;

/// The most signatures on one document. The signature reader (`sw-sig`) enforces it.
pub const MAX_SIGNATURES: usize = 8;
