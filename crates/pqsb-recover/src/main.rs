//! Binary entrypoint for `pqsb-recover`.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser as _;
use lygos_qsb::search::Control;
use pqsb_recover::cli::{self, Cli};
use pqsb_recover::error::RecoverError;
use pqsb_recover::ui;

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

    let cli = Cli::parse();
    let stderr_style = cli.stderr_style();

    match cli::dispatch(&cli, &control, &search_active) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RecoverError::Cancelled) => {
            eprintln!("{}", stderr_style.yellow("Operation cancelled."));
            ExitCode::from(130)
        }
        Err(RecoverError::SearchCancelled { tries }) => {
            eprintln!(
                "{}",
                stderr_style.yellow(&format!(
                    "Search paused after {} tries; checkpoint saved. Re-run the exact same command to resume.",
                    ui::format_sats_commas(tries),
                ))
            );
            ExitCode::from(130)
        }
        Err(err) => {
            eprintln!("{} {err}", stderr_style.red_bold("Error:"));
            ExitCode::FAILURE
        }
    }
}
