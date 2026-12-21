#![no_main]

use attribution::{Catalog, ProcessTable};
use events::{Event, EventKind};
use libfuzzer_sys::fuzz_target;
use policy::{Engine, Mode, PolicyBundle, TargetOs, Verdict};
use redact::Redactor;
use std::sync::OnceLock;

const POLICY: &str = include_str!("../../../policies/examples/protect-secrets.yaml");
const CATALOG: &str = include_str!("../../../policies/agent-catalog.yaml");

struct Fixture {
    enforce: Engine,
    observe: Engine,
    catalog: Catalog,
    redactor: Redactor,
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let mut b = PolicyBundle::parse(POLICY).expect("example policy");
        let enforce = Engine::new(&b, TargetOs::Linux).expect("compile");
        b.mode = Mode::Observe;
        let observe = Engine::new(&b, TargetOs::Linux).expect("compile");
        Fixture {
            enforce,
            observe,
            catalog: Catalog::from_yaml(CATALOG).expect("catalog"),
            redactor: Redactor::new(),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let f = fixture();
    let mut table = ProcessTable::new(f.catalog.clone());
    for line in text.lines() {
        let Ok(mut event) = Event::from_json(line) else { continue };
        event.truncate();
        f.redactor.redact_event(&mut event);
        let a = table.attribute_actor(&event.actor);
        let d1 = f.enforce.evaluate(&event, &a);
        let d2 = f.enforce.evaluate(&event, &a);
        assert_eq!(d1, d2, "evaluation must be deterministic");
        assert_eq!(f.observe.evaluate(&event, &a).verdict, Verdict::Allow, "observe mode must never block");
        if event.kind == EventKind::ProcessExec {
            table.observe_exec(&event.actor, &event.object);
        }
    }
});
