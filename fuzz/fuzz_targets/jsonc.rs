#![no_main]

use libfuzzer_sys::fuzz_target;
use tripwire_parse::{ParseLimits, parse_jsonc};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = parse_jsonc(text, &ParseLimits::default());
    let tight = ParseLimits {
        max_bytes: 4096,
        max_depth: 8,
        max_nodes: 64,
    };
    let _ = parse_jsonc(text, &tight);
});
