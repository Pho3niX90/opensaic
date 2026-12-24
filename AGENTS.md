# Working on opensaic

opensaic is a Rust port of the protocol in [saic-python-client-ng](https://github.com/SAIC-iSmart-API/saic-python-client-ng), an unofficial Python client for SAIC's iSMART overseas API. That library is the reference: opensaic must send the same bytes and read the same answers, and the parity tests check it.

Read this file before changing anything. It applies to people and to coding agents.

## Rules that do not bend

1. **No vendor credential.** The OAuth Basic credential in the reference never enters this repository: not in code, tests, vectors, comments, documents or commit messages, and not as text, base64 or hex. Callers supply `OAuthClientCredentials`. Tests use the invented one in `parity/oracle.py`.
2. **No live calls in tests.** Tests and the generator never contact a SAIC server. The command line contacts one only with `--allow-live`, and opens a car only with `--confirm-open` as well.
3. **The protocol crate is pure.** `opensaic-protocol` does no I/O, reads no clock and draws no random numbers. Timestamps, device ids and credentials are arguments.
4. **Only the region chooses a host.** Hosts and tenant ids are constants in `regions.rs`.
5. **A command is never sent twice** when the first may have arrived, and one that opens the car is never sent again at all. See [Sending](#sending).
6. **A TLS check is never loosened to make something work.** There is no option to skip one, and redirects are refused.
7. **No `unsafe`.** The workspace forbids it.

## Layout

| Path | What it is |
|---|---|
| `crates/opensaic-protocol` | The protocol crate |
| `crates/opensaic-protocol/tests/parity` | The tests that compare it with the reference |
| `crates/opensaic-protocol/tests/vectors` | What the reference did, one JSON file per group |
| `crates/opensaic-client` | The client: TLS, HTTP, sign-in, sessions, cars |
| `crates/opensaic-client/tests` | Its tests, over real sockets on loopback |
| `crates/opensaic-cli` | The `opensaic` command |
| `parity/UPSTREAM_REPO`, `parity/UPSTREAM_COMMIT` | The reference, and the commit to match |
| `parity/oracle.py` | Runs the reference offline with an invented OAuth client |
| `parity/cases.py` | The fixed cases of each group |
| `parity/generate.py` | Writes the vectors and scans for the vendor's credential |

The modules of `opensaic-protocol`:

| Module | Holds | Source |
|---|---|---|
| `wire` | `WireRequest`, `WireResponse`, `Effect` | |
| `regions` | Regions, hosts, tenant ids | The reference; Thailand and Israel from mg-saic-ha |
| `keys` | `OAuthClientCredentials`, supplied by the caller | |
| `crypto` | Body encryption and `APP-VERIFICATION-STRING` | `crypto_utils.py`, `net/crypto.py` |
| `requests` | Every request | `api/` |
| `responses` | Every answer, and the polling of events | `api/base.py`, `api/**/schema.py` |
| `commands` | What a car can be told | `api/vehicle/`, `api/vehicle_charging/`, mg-saic-ha |
| `profiles` | What is known about each model | mg-saic-ha |
| `models` | Telemetry in plain units | mg-saic-ha and saic-python-mqtt-gateway |
| `redact`, `error` | Masking, and typed errors | |

The modules of `opensaic-client`:

| Module | Holds |
|---|---|
| `env` | `Env`: the network, the clock and waiting. The client reaches the world only through it. |
| `tls` | `Trust`: the public roots |
| `http` | `HttpsTransport`, which writes a `WireRequest` as it stands |
| `client` | `SaicClient`, `SaicVehicle`, `SaicCredentials` |
| `testing` | The fake server, behind the `testing` feature |

## Requests

`WireRequest` holds the exact bytes to send, and header names keep their case. Many HTTP clients lowercase them, so `opensaic-client` writes HTTP/1.1 itself. Do not replace it with an HTTP library.

A body is encrypted under a key made from the path, the token and the time of the request. So a request that is sent again is built again, with a new time.

## Sending

A call that reaches a car is an event. The request with `event-id: 0` starts it, and the server names it in the answer. The same request with that id then asks what came of it.

- `Effect::Change` marks a request that may move a car or change a setting. For a command that is only the one with event id `0`. The later ones are `Effect::Read`, and are asked again when one is lost.
- `EventId::from_server` refuses an id of `0`, in any spelling. Asking with it would send the command again.
- Once any of an `Effect::Change` request was sent, a lost, late or unreadable answer is `OutcomeUnknown`. So is a session that ends while asking, and a car that has not answered after 30 seconds.
- The only thing that repeats a command is a `401` or `403` to the request that starts it, as the server did nothing with it. It is repeated once, with a new session, and never when `is_opening_action` is true.
- Codes `4` (no contact with the car) and `6` while asking do not end the event: a car that is waking up gives them too. If one still stands at the end, a command is `OutcomeUnknown`, because a car that wakes late may yet act. Code `8` at the end is a refusal.
- Signing in ends the session of the phone app. One task does it while the others wait. If it fails, the ones that waited get the same error, so that a wrong password is not tried once for each of them.
- `Command::is_opening_action` must be true for any new command that opens or unlocks something. Add it to the test in `commands.rs`, and to the one in the command line's `cli.rs`.

## The fake server

`testing::FakeServer` speaks real TLS as any host, and `testing::FakeSaic` answers as SAIC would. It decrypts every request and checks its `APP-VERIFICATION-STRING`, a new session ends the one before, and it keeps each command it carried out. Tests put a rule in front of it for the case at hand. Its account and car are invented.

When you change `tls`, `http` or a rule about sessions or commands, break it on purpose first and see a test fail.

## Parity

The vectors are the reference's own output. `oracle.py` replaces the OAuth credential in the syntax tree before any of the reference runs, holds the clock still, and catches each request before it reaches a socket.

To record again:

```sh
git clone "$(cat parity/UPSTREAM_REPO)" ../saic-python-client-ng
git -C ../saic-python-client-ng checkout "$(cat parity/UPSTREAM_COMMIT)"
pip install httpx tenacity dacite pycryptodome
python parity/generate.py ../saic-python-client-ng
```

Add `--check` to write nothing and fail if a file is out of date. Every run ends by reading the vendor's credential out of the checkout and searching this repository's files and commit messages for it. It fails if it finds one. **Run it before every commit that touches keys, tests or vectors.**

To add a case, add it to its function in `cases.py`, run the generator, and compare it in `tests/parity`. A case or a file that no test handles is a failure.

### Where opensaic differs on purpose

| Reference | opensaic |
|---|---|
| Reads an answer without a code as code -1 | `Decode`, or `OutcomeUnknown` for a command |
| Takes any event id from the server | An id of `0` is an error |
| Raises one kind of error when a car does not answer | `OutcomeUnknown` for a command, `VehicleUnreachable` for a read |
| Has a charging target and a current limit with the number 0 | No value |
| Ships the app's OAuth credential | The caller supplies one |

The vectors do not cover Thailand, Israel or `refresh_token`, which the reference does not have. The rules in `models` that turn fillers into missing values have no vectors either: they are tested in `models.rs`.

Do not weaken a comparison to make a test pass. If a new difference is right, write down why, in the test and in this table.

## Checks

```sh
cargo test --workspace --all-features
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p opensaic-client -- -D warnings
cargo fmt --all --check
cargo run -p opensaic-cli -- self-test
python parity/generate.py ../saic-python-client-ng --check
```

`opensaic-cli` turns the feature `testing` on, so a build of the whole workspace has it even without `--all-features`. The clippy run for `opensaic-client` alone checks the code without it.

## Commits

Say what changed and why, in plain sentences. Do not add a line that credits a tool.
