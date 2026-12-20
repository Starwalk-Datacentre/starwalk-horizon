//! `sw-check`: a development tool that runs the product's own readers and decisions over files.
//!
//! It is not part of a release. It exists so that a person can see what the product does with a
//! given input, and so that the product can be held against the second reader's test vectors.

pub mod apply;
pub mod chain;
pub mod refusals;
pub mod vectors;
