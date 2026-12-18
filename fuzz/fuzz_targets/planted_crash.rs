#![no_main]
//! Not a real target: it panics on any input that starts with `!`. Every
//! `cargo fuzz (...)` check fuzzes it first and is red unless the crash is
//! found, so a path that runs fuzzers but can no longer report what they find
//! does not stay green (REQ-FUZZBUILD-001).
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.first() == Some(&b'!') {
        panic!("planted crash");
    }
});
