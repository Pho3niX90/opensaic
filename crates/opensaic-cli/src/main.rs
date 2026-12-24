//! `opensaic`, a command line for SAIC's iSMART overseas API.

#![forbid(unsafe_code)]

mod cli;
mod files;
mod live;
mod offline;
mod output;
#[cfg(test)]
mod tests;

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use opensaic_client::LiveEnv;
use opensaic_protocol::{ProtocolError, Result, Secret};
use serde_json::Value;

use cli::{Action, Cli};

struct Screen;

impl live::Terminal for Screen {
    fn ask_secret(&self, question: &str) -> Result<Secret> {
        rpassword::prompt_password(question)
            .map(Secret::from)
            .map_err(|_| ProtocolError::InvalidInput("nothing could be read from here".into()))
    }

    fn show(&self, value: &Value) {
        output::print(value);
    }

    fn note(&self, text: &str) {
        eprintln!("{text}");
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.action.is_live() && !cli.allow_live {
        eprintln!("This command contacts SAIC's servers. Add --allow-live to let it.");
        return ExitCode::from(2);
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("cannot start: {}", e.kind());
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        match &cli.action {
            Action::SelfTest => offline::self_test().await,
            Action::InspectStatus {
                saved,
                charging,
                show_position,
            } => offline::inspect_status(saved, charging.as_deref(), *show_position),
            Action::InspectCached {
                saved,
                show_position,
            } => offline::inspect_cached(saved, *show_position),
            Action::InspectCharging(saved) => offline::inspect_charging(saved),
            Action::EncodeCommand(args) => offline::encode_command(args),
            action => {
                return live::run(action, LiveEnv::default(), Arc::new(Screen))
                    .await
                    .map_err(|failure| failure.0);
            }
        }
        .map_err(|e| e.to_string())
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
