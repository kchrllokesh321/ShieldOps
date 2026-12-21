#![no_main]

use libfuzzer_sys::fuzz_target;
use policy::{Engine, PolicyBundle, TargetOs};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if let Ok(bundle) = PolicyBundle::parse(text) {
        for os in [TargetOs::Linux, TargetOs::Macos, TargetOs::Windows] {
            let _ = Engine::new(&bundle, os);
        }
        let _ = bundle.sha256();
    }
});
