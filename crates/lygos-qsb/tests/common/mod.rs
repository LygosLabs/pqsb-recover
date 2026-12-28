//! What the search tests share: an engine that pauses a search at an exact try count, and a chain of such pauses
//! resumed through each checkpoint's bytes.

use lygos_qsb::job::Job;
use lygos_qsb::search::{Checkpoint, Control, Cpu, Engine, Options, Outcome, Scanned};
use lygos_qsb::QsbError;

/// The CPU engine, paused once `at` tries are done: the scan that would cross `at` scans up to it, cancels and
/// reports the rest unscanned, as a cancel landing part way through a batch does. The pause does not depend on how
/// fast the machine runs.
pub struct Pause {
    pub cpu: Cpu,
    pub at: u64,
}

impl Engine for Pause {
    fn scan(&self, job: &Job, from: u64, to: u64, control: &Control) -> Result<Scanned, QsbError> {
        let cut = from.saturating_add(self.at.saturating_sub(control.done()));
        if cut >= to.min(job.space()) {
            return self.cpu.scan(job, from, to, control);
        }
        let mut s = self.cpu.scan(job, from, cut, control)?;
        control.cancel();
        s.stopped = true;
        Ok(s)
    }

    fn batches(&self) -> (u64, u64) {
        self.cpu.batches()
    }
}

/// Pause after every `step` tries and resume from each checkpoint (through its bytes) until found. `step` must be
/// small enough that the search pauses at least once, or nothing was resumed.
pub fn chain<T>(
    step: u64,
    opts: Options,
    mut run: impl FnMut(&Pause, Option<&Checkpoint>, &Control) -> Outcome<T>,
) -> T {
    let engine = Pause {
        cpu: Cpu(opts),
        at: step,
    };
    let mut ckp: Option<Checkpoint> = None;
    loop {
        match run(&engine, ckp.as_ref(), &Control::new()) {
            Outcome::Found(t) => {
                assert!(ckp.is_some(), "the search never paused");
                return t;
            }
            Outcome::Exhausted(_) => panic!("no cap was set"),
            Outcome::Cancelled(c) => {
                let back = Checkpoint::from_bytes(&c.to_bytes()).unwrap();
                assert_eq!(back, c);
                if let Some(prev) = &ckp {
                    assert!(c.done > prev.done, "a pause made progress");
                }
                ckp = Some(back);
            }
        }
    }
}
