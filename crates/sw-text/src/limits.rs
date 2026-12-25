//! The limits of contract C1 section 3.6, as constants.
//!
//! Each format sets the limits of its own documents (see `Schema`). Without a word from its contract it has the ones
//! here. A contract may set lower ones, and since revision 23 higher ones for the lines and for the bytes of a line.
//! No document is ever over 1 MiB.

/// The most bytes in any document: 1 MiB. No contract sets more.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;

/// The most lines in a document, unless its contract says otherwise.
pub const MAX_DOCUMENT_LINES: usize = 2048;

/// The highest number of lines that any contract sets: the report (C6 6). A format with more is a fault here.
pub const HIGHEST_DOCUMENT_LINES: usize = 32768;

/// The most bytes in one line, counting its LF, unless the contract of the document says otherwise.
pub const MAX_LINE_BYTES: usize = 1100;

/// The longest line that any contract sets: the approval (C2 3). A format with more is a fault here.
pub const HIGHEST_LINE_BYTES: usize = 16640;

/// The most characters in one value. A `string` has a limit of its own.
pub const MAX_VALUE_CHARS: usize = 1024;

/// The most characters in one `string`, as it is written (C1 3.4.1).
pub const MAX_STRING_CHARS: usize = 16384;

/// The most items in one list.
pub const MAX_LIST_ITEMS: usize = 64;

/// The most bytes in one signature file. The signature reader (`sw-sig`) enforces it.
pub const MAX_SIGNATURE_FILE_BYTES: usize = 4096;

/// The most signatures on one document. The signature reader (`sw-sig`) enforces it.
pub const MAX_SIGNATURES: usize = 8;
