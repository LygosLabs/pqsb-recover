//! Binary entrypoint for `pqsb-recover`.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lygos_qsb::search::Control;
use pqsb_recover::cli;
use pqsb_recover::error::RecoverError;

fn main() -> ExitCode {
    let control = Arc::new(Control::new());
    let search_active = Arc::new(AtomicBool::new(false));
    let cancel_requested = Arc::new(AtomicBool::new(false));

    let signal_control = Arc::clone(&control);
    let signal_search_active = Arc::clone(&search_active);
    let signal_cancel_requested = Arc::clone(&cancel_requested);

    if let Err(err) = ctrlc::set_handler(move || {
        if !signal_search_active.load(Ordering::SeqCst) {
            eprintln!("\nInterrupted.");
            std::process::exit(130);
        }
        if signal_cancel_requested.swap(true, Ordering::SeqCst) {
            eprintln!("\nSecond interrupt received — exiting immediately.");
            std::process::exit(130);
        }
        signal_control.cancel();
        eprintln!(
            "\nInterrupt received — stopping search and saving checkpoint (press Ctrl-C again to force exit)..."
        );
    }) {
        eprintln!("Warning: could not install Ctrl-C handler: {err}");
    }

    match cli::run(&control, &search_active) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RecoverError::Cancelled) => {
            eprintln!("Operation cancelled.");
            ExitCode::from(130)
        }
        Err(RecoverError::SearchCancelled { tries }) => {
            eprintln!(
                "Search paused after {tries} tries; checkpoint saved. Re-run the exact same command to resume."
            );
            ExitCode::from(130)
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}
