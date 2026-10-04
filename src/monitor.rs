use crate::actions::{ActionExecutor, ProcessRunner};
use crate::events::live::{CursorSource, Record};
use crate::notification::{source_machine, Notification};
use crate::rules::RuleEngine;
use crate::state::{Error, State};
use signal_hook::consts::{SIGINT, SIGTERM};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
pub enum Diagnostic {
    Ready,
    InvalidCursor,
    StaleCursor,
    MalformedRecord,
}

pub struct Stop {
    pub flag: Arc<AtomicBool>,
    ids: Vec<signal_hook::SigId>,
}
impl Stop {
    pub fn install() -> Result<Self, Error> {
        let flag = Arc::new(AtomicBool::new(false));
        let mut ids = Vec::new();
        for signal in [SIGINT, SIGTERM] {
            ids.push(signal_hook::flag::register(signal, flag.clone())?);
        }
        Ok(Self { flag, ids })
    }
    pub fn stopped(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }
    pub fn idle(&self) {
        for _ in 0..10 {
            if self.stopped() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
impl Drop for Stop {
    fn drop(&mut self) {
        for id in &self.ids {
            signal_hook::low_level::unregister(*id);
        }
    }
}

pub fn process_record<R: ProcessRunner>(
    record: &Record,
    engine: &RuleEngine,
    executor: &ActionExecutor<R>,
    state: &State,
    machine: Option<&str>,
) -> Result<(), Error> {
    if let Some(event) = &record.event {
        for rule in engine.matching(event) {
            let notification =
                Notification::from_event(&rule.id, event, machine.map(str::to_owned));
            for action in &rule.actions {
                executor
                    .execute(action, engine, &notification)
                    .map_err(|e| {
                        format!(
                            "rule {:?}: action failed; cursor not acknowledged: {e}",
                            rule.id
                        )
                    })?;
            }
        }
    }
    state.save_cursor(&record.cursor)
}
pub fn run(engine: &RuleEngine, diagnostic: impl Fn(Diagnostic)) -> Result<(), Error> {
    let stop = Stop::install()?;
    let state = State::from_environment()?;
    let _lock = state.lock("monitor.lock")?;
    let source = CursorSource::default();
    let executor = ActionExecutor::default();
    let mut recover = false;
    let mut cursor = match state.load_cursor() {
        Ok(c) => c,
        Err(e) if e.is::<crate::state::InvalidCursor>() => {
            diagnostic(Diagnostic::InvalidCursor);
            recover = true;
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(c) = &cursor {
        if !source.contains(c)? {
            diagnostic(Diagnostic::StaleCursor);
            cursor = None;
        }
    } else if !recover {
        cursor = source.anchor()?;
        if let Some(c) = &cursor {
            state.save_cursor(c)?;
        }
    }
    let machine = source_machine();
    diagnostic(Diagnostic::Ready);
    while !stop.stopped() {
        if let Some(c) = &cursor {
            if !source.contains(c)? {
                diagnostic(Diagnostic::StaleCursor);
                cursor = None;
            }
        }
        let records = source.read_after(cursor.as_deref(), None)?;
        let full = records.len() == crate::events::live::BATCH_SIZE;
        for record in records {
            if stop.stopped() {
                break;
            }
            if record.malformed {
                diagnostic(Diagnostic::MalformedRecord);
            }
            process_record(&record, engine, &executor, &state, machine.as_deref())?;
            cursor = Some(record.cursor);
        }
        if !full {
            stop.idle();
        }
    }
    Ok(())
}
