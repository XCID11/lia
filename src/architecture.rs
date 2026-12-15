//! Select an experiment once per process. The model and case data cannot change it.
use anyhow::{Result, ensure};
use std::sync::OnceLock;

const FEATURES: &[&str] = &[
    "partial",
    "gate",
    "finish",
    "state",
    "clock",
    "bounds",
    "timestamps",
    "checks",
    "assembly",
];
static CONFIG: OnceLock<String> = OnceLock::new();

fn validate(selection: &str) -> Result<()> {
    ensure!(
        matches!(selection, "none" | "all")
            || selection.split(',').all(|name| FEATURES.contains(&name)),
        "LIA_FEATURES must be all, none or a comma-separated selection from {}",
        FEATURES.join(",")
    );
    Ok(())
}

pub(crate) fn init() -> Result<()> {
    let selection = std::env::var_os("LIA_FEATURES").unwrap_or_else(|| "all".into());
    let selection = selection
        .into_string()
        .map_err(|_| anyhow::anyhow!("LIA_FEATURES must be UTF-8"))?;
    validate(&selection)?;
    let _ = CONFIG.set(selection);
    Ok(())
}

pub(crate) fn selection() -> &'static str {
    #[cfg(test)]
    if let Some(value) = OVERRIDE.get() {
        return value;
    }
    CONFIG.get().map_or("all", String::as_str)
}

pub(crate) fn enabled(name: &str) -> bool {
    let selected = selection();
    selected == "all" || selected.split(',').any(|v| v == name)
}

#[cfg(test)]
thread_local! {
    static OVERRIDE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_features<T>(features: &'static str, f: impl FnOnce() -> T) -> T {
    validate(features).unwrap();
    struct Restore(Option<&'static str>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OVERRIDE.set(self.0);
        }
    }
    let _restore = Restore(OVERRIDE.replace(Some(features)));
    f()
}

#[test]
fn features_are_independent_and_bad_experiments_fail_closed() {
    for &name in FEATURES {
        with_features(name, || {
            for &other in FEATURES {
                assert_eq!(enabled(other), name == other);
            }
        });
    }
    with_features("none", || {
        assert!(FEATURES.iter().all(|name| !enabled(name)))
    });
    with_features("partial,state", || {
        assert!(enabled("partial") && enabled("state") && !enabled("gate"))
    });
    for invalid in ["", "all,clock", "format", "state,", "state, gate"] {
        assert!(validate(invalid).is_err());
    }
}
