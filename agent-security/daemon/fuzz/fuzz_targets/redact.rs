#![no_main]

use libfuzzer_sys::fuzz_target;
use redact::Redactor;
use std::sync::OnceLock;

fn redactor() -> &'static Redactor {
    static R: OnceLock<Redactor> = OnceLock::new();
    R.get_or_init(Redactor::new)
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let r = redactor();
    let once = r.redact_str(text).into_owned();
    let twice = r.redact_str(&once).into_owned();
    assert_eq!(once, twice, "redaction must be idempotent");
    let mut argv: Vec<String> = text.split(['\n', ' ']).map(String::from).collect();
    r.redact_argv(&mut argv);
});
