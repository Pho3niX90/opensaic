# opensaic

A Rust implementation of SAIC's iSMART overseas API, the one behind the MG and MAXUS apps: reading a car's status and charging data, and sending it commands. It is ported from [saic-python-client-ng](https://github.com/SAIC-iSmart-API/saic-python-client-ng) and tested against it.

opensaic is unofficial. SAIC, MG and MAXUS neither made nor approved it.

## Status

| Crate | What it does | Tested |
|---|---|---|
| `opensaic-protocol` | Encryption, requests, answers, commands, models. No networking. | Offline, against saic-python-client-ng |
| `opensaic-client` | Sends the requests: TLS, sign-in, sessions, waiting for the car. | Offline, against a fake SAIC server on the same machine |
| `opensaic-cli` | The `opensaic` command. | The same |

Nothing in this repository has talked to a real server or a real car. The tests show that opensaic writes the same bytes as saic-python-client-ng at the pinned commit, and that the client handles the answers that library expects. They do not show that a server accepts any of it today. **Treat it as pre-release, above all for commands that act on a car.**

## What it covers

- **Regions:** MG in Europe, Australia and New Zealand, Türkiye, Brazil, Thailand and Israel, and MAXUS in Europe. The hosts for Thailand and Israel come from mg-saic-ha, and no vector covers them.
- **Sign-in:** an email address or a phone number, and a password.
- **Reading:** the account's cars, a live status, the last status the server stored, the battery and charging data, messages, and alarm switches.
- **Commands:** door locks, tailgate, windows, sunroof, climate, defrost, heated seats, steering wheel and rear window, charging, the charging cable's lock, charging target and current limit, battery heating, charging schedules, and find my car.

The API does not say what a car can do. [`profiles.rs`](crates/opensaic-protocol/src/profiles.rs) holds what is known about each model. A command the table rules out is refused before anything is sent. A model that is not in it is treated as an unknown one, with the settings that are safe on all of them.

## What you bring yourself

A sign-in names the app with an **OAuth client id and secret**, which belong to the vendor. This repository does not contain them and has no default for them. You build `OAuthClientCredentials` from values you supply.

## The command line

These commands never use the network:

```sh
opensaic self-test                                  # the client against a fake server on this machine
opensaic inspect-status status.json --series "EH32 S"   # a saved answer, as opensaic reads it
opensaic inspect-cached cached.json
opensaic inspect-charging charging.json
opensaic encode-command --series "EH32 S" lock      # the request a command would send
```

`login`, `vehicles`, `status`, `status-cached`, `charging`, `watch` and `command` contact SAIC. They do nothing without `--allow-live`:

```sh
opensaic --allow-live login --oauth oauth.json --session session.json --region eu --email you@example.com
opensaic --allow-live status-cached --oauth oauth.json --session session.json
opensaic --allow-live command --oauth oauth.json --session session.json lock
```

A command that opens or unlocks something also needs `--confirm-open`. VINs are shortened and the car's position is hidden unless you ask for them.

`oauth.json` holds the client you supply: `{"client_id": "", "client_secret": ""}`. `session.json` is written by `login`. Whoever has it can open the car, so treat it like a key. The password is never stored: it is asked for at each sign-in.

## The client

```rust
use std::sync::Arc;

use opensaic_client::protocol::Result;
use opensaic_client::protocol::commands::Command;
use opensaic_client::{LiveEnv, SaicClient, SaicConfig, SaicCredentials};

/// `config` holds the region, the account's name and the OAuth client you bring.
/// `credentials` gives the password when a sign-in needs it, and stores new sessions.
async fn lock_the_car(config: SaicConfig, credentials: Arc<dyn SaicCredentials>) -> Result<()> {
    let client = SaicClient::new(LiveEnv::default(), config, credentials);
    for car in client.list_vehicles().await? {
        let car = client.vehicle(&car);
        let status = car.status_cached().await?.status;
        if status.locked == Some(false) {
            car.send_command(&Command::LockDoors).await?;
        }
    }
    Ok(())
}
```

A few things to know before you use it:

- **A sign-in signs the phone app out**, and the phone app does the same in return. Share one client between tasks. It signs in only when it has no session that works, and tells your `SaicCredentials` why.
- **`status` and `charging_mgmt_data` wake the car** and can drain its 12 V battery. Read `status_cached` on a timer instead. It is only as fresh as the car's last report.
- **SAIC limits remote commands.** After too many, it refuses them until the car is started with its key.

## Safety

- **A command is sent once.** The request with event id `0` is the command. The ones after it carry the id the server gave, and only ask what came of it. If the connection drops or the answer cannot be read once the command has gone out, the result is `ProtocolError::OutcomeUnknown`: the car may have acted. The client never sends such a command again by itself.
- **There is one exception, and not for opening.** When the server turns a command away because the session had ended, the client signs in and sends it once more. It never does this for a command that opens or unlocks something, for which `Command::is_opening_action` is true.
- **An ignored setting is an error.** Some cars accept a charging target or current limit and do nothing. The client compares the car's answer with what was asked, and gives `ProtocolError::NotApplied`.
- **Trust fails closed.** Every server must have a publicly valid certificate, and redirects are refused.
- **Secrets do not print.** Passwords, tokens, the OAuth client, VINs and requests hide their contents in `Debug`, and `redact` cleans answers and logs.

## Building and testing

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --all --check
cargo run -p opensaic-cli -- self-test
```

The tests need no network and no account, and the recorded vectors are in the repository. [AGENTS.md](AGENTS.md) explains how the vectors are made and the rules for changing the code. [CI](.github/workflows/ci.yml) runs all of it, checks the vectors against saic-python-client-ng, and fails if a file or commit message holds the vendor's credential.

## Licence

MIT. See [LICENSE](LICENSE), and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the projects this work comes from.
