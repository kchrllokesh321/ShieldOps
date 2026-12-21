#![no_main]

use attribution::{Catalog, ProcFacts};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(c) = Catalog::from_yaml(text) {
        let argv = vec!["node".to_string(), "cli.js".to_string()];
        let _ = c.identify(ProcFacts { exe: "/usr/bin/node", argv: &argv, sha256: None, signer: None });
    }
});
