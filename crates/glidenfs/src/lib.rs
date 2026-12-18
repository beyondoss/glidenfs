//! GlideNFS is a userspace NFSv4.1 server project.
//!
//! This initial crate establishes the build and safety policy. There is no
//! listener or filesystem backend yet.
//!
//! Even documentation examples must fail to compile if they try to weaken
//! the unsafe code policy.
//!
//! ```compile_fail,E0453
//! #![warn(unsafe_code)]
//! ```

// Rustdoc compiles examples as separate crates outside Cargo's lint settings.
#![doc(test(attr(forbid(unsafe_code), deny(unused_must_use))))]
