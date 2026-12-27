//! Asks a real registry: `ask [--socket <path>] [--private] [--from <tag>] <source> [<tag>]`.
//!
//! Without a tag it asks which there are, with `--from` naming the version that runs today. With a tag it asks for its content, and then what the image says about itself.
//! With `--socket`, as root on a server, the question goes to the lookup that is installed there, as the helper asks it.

use std::error::Error;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use starwalk_node_lookup::answer;
use sw_docs::v2::lookup::{Ask, Found, Lookup, Said};
use sw_text::Scalar;

fn main() -> Result<(), Box<dyn Error>> {
    let (mut socket, mut private, mut from, mut words) = (None, false, None, Vec::new());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = Some(PathBuf::from(args.next().ok_or("which socket?")?)),
            "--private" => private = true,
            "--from" => from = Some(args.next().ok_or("from which version?")?),
            _ => words.push(arg),
        }
    }
    let source = Scalar::Source.parse(words.first().ok_or("which image?")?)?;
    let ask = |ask: Ask| -> Result<Option<Said>, Box<dyn Error>> {
        let question = Lookup {
            ask,
            source: source.as_source().ok_or("no source")?.clone(),
            private,
        };
        let found = match &socket {
            None => answer(&question),
            Some(path) => {
                let within = Duration::from_secs(40);
                let frame = sw_frame::ask_lookup(path, question.to_bytes()?, within)
                    .map_err(|e| format!("{e:?}"))?;
                Found::parse(frame.parts.first().ok_or("no answer")?)?
            }
        };
        std::io::stdout().write_all(&found.to_bytes()?)?;
        Ok(found.result.ok())
    };
    match words.get(1) {
        None => ask(Ask::Tags(from)).map(|_| ()),
        Some(tag) => match ask(Ask::Digest(tag.clone()))? {
            Some(Said::Digest(digest)) => ask(Ask::About(digest)).map(|_| ()),
            _ => Ok(()),
        },
    }
}
