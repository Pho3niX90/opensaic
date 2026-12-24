//! The command line's grammar.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use opensaic_protocol::commands::{
    ChargeCurrentLimit, Command, Seat, SunroofAction, TailgateAction, TargetSoc, WindowsAction,
};
use opensaic_protocol::{ProtocolError, Result, SaicRegion};

/// Work with SAIC's iSMART overseas API, used by the MG and MAXUS apps.
///
/// Commands that contact SAIC do nothing without --allow-live. The others never use the
/// network.
#[derive(Debug, Parser)]
#[command(name = "opensaic", version)]
pub struct Cli {
    /// Allow this command to contact SAIC's servers.
    #[arg(long, global = true)]
    pub allow_live: bool,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Debug, Subcommand)]
pub enum Action {
    /// Check TLS, sessions and commands against a fake server on this machine.
    SelfTest,
    /// Read a saved status answer.
    InspectStatus {
        #[command(flatten)]
        saved: Saved,
        /// The car's saved charging data, which fills in what the status leaves out.
        #[arg(long)]
        charging: Option<PathBuf>,
        /// Print where the car is.
        #[arg(long)]
        show_position: bool,
    },
    /// Read a saved answer with the status the server stored.
    InspectCached {
        #[command(flatten)]
        saved: Saved,
        /// Print where the car is.
        #[arg(long)]
        show_position: bool,
    },
    /// Read saved charging data.
    InspectCharging(Saved),
    /// Show the request a command would send, with secrets hidden. Sends nothing.
    EncodeCommand(EncodeCommand),
    /// Sign in and store the session. This signs the phone app out. (live)
    Login(Login),
    /// List the account's cars. (live)
    Vehicles(Account),
    /// Ask a car for its status. This wakes the car. (live)
    Status {
        #[command(flatten)]
        car: Car,
        /// Print where the car is.
        #[arg(long)]
        show_position: bool,
    },
    /// Read the last status the server stored. This does not wake the car. (live)
    StatusCached {
        #[command(flatten)]
        car: Car,
        /// Print where the car is.
        #[arg(long)]
        show_position: bool,
    },
    /// Ask a car about its battery and charging. This wakes the car. (live)
    Charging(Car),
    /// Read the stored status again and again. This does not wake the car. (live)
    Watch(Watch),
    /// Send one command to a car. (live)
    Command(SendCommand),
}

impl Action {
    /// Whether the command contacts SAIC.
    pub fn is_live(&self) -> bool {
        match self {
            Self::SelfTest
            | Self::InspectStatus { .. }
            | Self::InspectCached { .. }
            | Self::InspectCharging(_)
            | Self::EncodeCommand(_) => false,
            Self::Login(_)
            | Self::Vehicles(_)
            | Self::Status { .. }
            | Self::StatusCached { .. }
            | Self::Charging(_)
            | Self::Watch(_)
            | Self::Command(_) => true,
        }
    }
}

/// A saved answer.
#[derive(Debug, Args)]
pub struct Saved {
    /// The decrypted answer, or its data, as JSON.
    pub file: PathBuf,
    /// The car's series code, which changes how some fields read.
    #[arg(long, default_value = "")]
    pub series: String,
}

#[derive(Debug, Args)]
pub struct EncodeCommand {
    /// The region: eu, au, tr, br, th, il or maxus-eu.
    #[arg(long, default_value = "eu", value_parser = SaicRegion::parse)]
    pub region: SaicRegion,
    /// The car's series code, such as "EH32 S". Without it the car is an unknown model.
    #[arg(long, default_value = "")]
    pub series: String,
    /// The charging target the car holds, in percent. A current limit is sent with it.
    #[arg(long, value_parser = target_soc)]
    pub held_target: Option<TargetSoc>,
    #[command(subcommand)]
    pub command: CarCommand,
}

/// The files every live command needs.
#[derive(Debug, Args)]
pub struct Account {
    /// The app's OAuth client, as JSON with client_id and client_secret. You supply it.
    #[arg(long)]
    pub oauth: PathBuf,
    /// Where the session is stored. Whoever has this file can open the car: keep it to
    /// yourself.
    #[arg(long)]
    pub session: PathBuf,
    /// Print whole VINs.
    #[arg(long)]
    pub show_vin: bool,
}

#[derive(Debug, Args)]
pub struct Login {
    #[command(flatten)]
    pub account: Account,
    /// The region: eu, au, tr, br, th, il or maxus-eu.
    #[arg(long, value_parser = SaicRegion::parse)]
    pub region: SaicRegion,
    #[command(flatten)]
    pub username: UsernameArgs,
    /// The country code of the phone number, digits only.
    #[arg(long, requires = "phone", conflicts_with = "email")]
    pub country_code: Option<String>,
}

/// What the account signs in with.
#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
pub struct UsernameArgs {
    /// The address the account signs in with.
    #[arg(long)]
    pub email: Option<String>,
    /// The phone number the account signs in with, without its country code.
    #[arg(long, requires = "country_code")]
    pub phone: Option<String>,
}

#[derive(Debug, Args)]
pub struct Car {
    #[command(flatten)]
    pub account: Account,
    /// The car's VIN, or the end of it. Not needed for an account with one car.
    #[arg(long)]
    pub vin: Option<String>,
}

#[derive(Debug, Args)]
pub struct Watch {
    #[command(flatten)]
    pub car: Car,
    /// Seconds between reads.
    #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(60..))]
    pub interval: u64,
    /// Stop after this many reads.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub count: Option<u64>,
    /// Print where the car is.
    #[arg(long)]
    pub show_position: bool,
}

#[derive(Debug, Args)]
pub struct SendCommand {
    #[command(flatten)]
    pub car: Car,
    /// Confirm a command that opens or unlocks the car.
    #[arg(long)]
    pub confirm_open: bool,
    #[command(subcommand)]
    pub command: CarCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Move {
    Open,
    Close,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum WindowsMove {
    Open,
    Close,
    Vent,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LockMove {
    Lock,
    Unlock,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SeatName {
    FrontLeft,
    FrontRight,
    RearLeft,
    RearRight,
}

impl From<SeatName> for Seat {
    fn from(name: SeatName) -> Self {
        match name {
            SeatName::FrontLeft => Self::FrontLeft,
            SeatName::FrontRight => Self::FrontRight,
            SeatName::RearLeft => Self::RearLeft,
            SeatName::RearRight => Self::RearRight,
        }
    }
}

fn target_soc(text: &str) -> Result<TargetSoc> {
    // An unreadable number is not a target either: the error lists the ones there are.
    TargetSoc::from_percent(text.trim_end_matches('%').parse().unwrap_or(0))
}

/// What to tell the car.
#[derive(Debug, Clone, Subcommand)]
pub enum CarCommand {
    /// Lock the car.
    Lock,
    /// Unlock the doors. (opens)
    Unlock,
    /// Sound the horn and flash the lights.
    Find,
    /// Release the tailgate's latch. (opens)
    Trunk,
    /// Open (opens) or close a tailgate that moves by itself.
    Tailgate { action: Move },
    /// Open or ventilate (opens), or close the door windows.
    Windows { action: WindowsMove },
    /// Open (opens) or close the sunroof.
    Sunroof { action: Move },
    /// Heat or cool the cabin.
    ClimateOn {
        /// The setpoint in °C.
        #[arg(long, default_value_t = 21.0)]
        temperature: f64,
    },
    /// Stop heating, cooling and defrosting.
    ClimateOff,
    /// Defrost the windscreen. climate-off stops it.
    Defrost,
    /// Heat the rear window.
    RearWindowHeat { switch: Switch },
    /// Heat a seat.
    SeatHeat {
        seat: SeatName,
        /// 0 is off, 3 is the most.
        #[arg(value_parser = clap::value_parser!(u8).range(0..=3))]
        level: u8,
    },
    /// Heat the steering wheel.
    WheelHeat { switch: Switch },
    /// Start or stop charging.
    Charging { switch: Switch },
    /// Lock or unlock (opens) the charging cable.
    ChargingPort { action: LockMove },
    /// Stop charging at this charge: 40, 50, … or 100 percent.
    TargetSoc {
        #[arg(value_parser = target_soc)]
        percent: TargetSoc,
    },
    /// Draw no more than this from an AC charger: 6A, 8A, 16A or Max.
    CurrentLimit {
        #[arg(value_parser = ChargeCurrentLimit::parse)]
        limit: ChargeCurrentLimit,
    },
    /// Heat the battery.
    BatteryHeat { switch: Switch },
}

impl CarCommand {
    pub fn command(&self) -> Command {
        let on = |switch: Switch| matches!(switch, Switch::On);
        match *self {
            Self::Lock => Command::LockDoors,
            Self::Unlock => Command::UnlockDoors,
            Self::Find => Command::FindCar,
            Self::Trunk => Command::OpenTailgateLatch,
            Self::Tailgate { action } => Command::PowerTailgate(match action {
                Move::Open => TailgateAction::Open,
                Move::Close => TailgateAction::Close,
            }),
            Self::Windows { action } => Command::Windows(match action {
                WindowsMove::Open => WindowsAction::Open,
                WindowsMove::Close => WindowsAction::Close,
                WindowsMove::Vent => WindowsAction::Ventilate,
            }),
            Self::Sunroof { action } => Command::Sunroof(match action {
                Move::Open => SunroofAction::Open,
                Move::Close => SunroofAction::Close,
            }),
            Self::ClimateOn { temperature } => Command::ClimateOn {
                temperature_c: temperature,
            },
            Self::ClimateOff => Command::ClimateOff,
            Self::Defrost => Command::FrontDefrost,
            Self::RearWindowHeat { switch } => Command::RearWindowHeat(on(switch)),
            Self::SeatHeat { seat, level } => Command::HeatedSeat {
                seat: seat.into(),
                level,
            },
            Self::WheelHeat { switch } => Command::HeatedSteeringWheel(on(switch)),
            Self::Charging { switch } => Command::Charging(on(switch)),
            Self::ChargingPort { action } => {
                Command::ChargingPortLock(matches!(action, LockMove::Lock))
            }
            Self::TargetSoc { percent } => Command::SetTargetSoc(percent),
            Self::CurrentLimit { limit } => Command::SetChargeCurrentLimit(limit),
            Self::BatteryHeat { switch } => Command::BatteryHeating(on(switch)),
        }
    }
}

/// Refuse a command that opens the car, unless the person said so.
pub fn refuse_unconfirmed(send: &SendCommand) -> Result<()> {
    if send.command.command().is_opening_action() && !send.confirm_open {
        return Err(ProtocolError::InvalidInput(
            "this opens or unlocks the car: add --confirm-open if you mean it".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn the_grammar_is_sound() {
        Cli::command().debug_assert();
    }

    fn parse(line: &str) -> std::result::Result<Cli, clap::Error> {
        Cli::try_parse_from(line.split_whitespace())
    }

    #[test]
    fn a_watch_never_runs_faster_than_once_a_minute() {
        let watch = |more: &str| parse(&format!("opensaic watch --oauth o --session s {more}"));
        assert!(watch("--interval 59").is_err());
        assert!(watch("--interval 60").is_ok());
        assert!(watch("--count 0").is_err());
    }

    #[test]
    fn a_login_names_one_account() {
        let login = |more: &str| {
            parse(&format!(
                "opensaic login --oauth o --session s --region eu {more}"
            ))
        };
        assert!(login("--email a@example.com").is_ok());
        assert!(login("--phone 555 --country-code 49").is_ok());
        for bad in [
            "",
            "--phone 555",
            "--email a@example.com --phone 555 --country-code 49",
            "--email a@example.com --country-code 49",
            "--email a@example.com --region cn",
        ] {
            assert!(login(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_opening_command_needs_the_flag() {
        for (line, opens) in [
            ("lock", false),
            ("unlock", true),
            ("find", false),
            ("trunk", true),
            ("tailgate open", true),
            ("tailgate close", false),
            ("windows open", true),
            ("windows vent", true),
            ("windows close", false),
            ("sunroof open", true),
            ("sunroof close", false),
            ("climate-on --temperature 20", false),
            ("climate-off", false),
            ("defrost", false),
            ("rear-window-heat on", false),
            ("seat-heat front-left 2", false),
            ("wheel-heat off", false),
            ("charging on", false),
            ("charging-port lock", false),
            ("charging-port unlock", true),
            ("target-soc 80%", false),
            ("current-limit 8a", false),
            ("battery-heat on", false),
        ] {
            let sent = |flag: &str| {
                let line = format!("opensaic command --oauth o --session s {flag} {line}");
                match parse(&line).unwrap().action {
                    Action::Command(send) => refuse_unconfirmed(&send),
                    _ => unreachable!(),
                }
            };
            assert_eq!(sent("").is_err(), opens, "{line}");
            assert!(sent("--confirm-open").is_ok(), "{line}");
        }
        for bad in ["target-soc 45", "target-soc x", "seat-heat front-left 4"] {
            assert!(parse(&format!("opensaic encode-command {bad}")).is_err());
        }
    }
}
