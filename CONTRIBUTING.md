# Contributing to Blindfold

What Blindfold is and how to install it: [README.md](README.md). How it is built, where its limits are and how to check it step by step: [docs/spec.md](docs/spec.md). This file is about making changes.

## What you need

- macOS: Blindfold keeps its key in the Keychain, asks for Touch ID and drives windows through `osascript`. On another system it builds and its test vault works; what differs between systems is in `src/platform/`.
- Rust 1.85 or newer (`edition = "2024"`).

## How work goes

1. **A task is an issue.** Tasks live in the repository's [issues](https://github.com/rbaranov/blindfold/issues). A new issue starts with what the vault's owner gets, not with what changes in the code.
2. **A branch off `main`.** Nobody writes to `main` directly.
3. **A pull request into `main`.** Its description follows the template: what the owner gets, what was done, what was checked, what was not. A `Refs #N` line ties the pull request to its issue.
4. **The maintainer merges.** A pull request from anyone else is assigned to [@rbaranov](https://github.com/rbaranov) for review by itself as soon as it is open and not a draft. Do not merge your own pull request.

A noticeable change (new behaviour, a new tool, a new kind of record or destination) comes with a section in `docs/spec.md` and steps in its step-by-step check: an action and the expected result. If what the owner sees changes, `README.md` changes too.

Everything in the repository and on GitHub is in English: code, comments, texts the program shows, documents, commit messages, pull request titles and descriptions, issues and comments on them. The rule and its details are in [AGENTS.md](AGENTS.md), which coding agents read by themselves.

## Build and checks

```bash
cargo build
```

```bash
cargo test
```

```bash
cargo clippy --all-targets
```

```bash
cargo fmt
```

A pull request is accepted when the tests are green and `clippy` and `fmt` have nothing to say.

## A test vault

Do not develop on your real vault. A separate vault is set with two variables; its key lies in a file, so the Keychain and Touch ID are not needed:

```bash
export BLINDFOLD_HOME=/tmp/bf-dev/home BLINDFOLD_KEY_FILE=/tmp/bf-dev/key
```

```bash
cargo run -- init
```

The page on its own port, so it does not get in the way of the real one:

```bash
cargo run -- ui --no-tray --no-open --port 47700
```

The command prints the address with its access token. `#items/mailbox` at the end of the address opens a form straight away.

While the vault key is in a file, environment variables stand in for the owner:

| Variable | What it stands in for |
|---|---|
| `BLINDFOLD_TEST_DECISION` | The answer in the approval dialog: `deny`, `once`, `days` (for 30 days); without the variable the request goes to the queue |
| `BLINDFOLD_TEST_PRESENCE=yes` | Touch ID |
| `BLINDFOLD_TEST_INPUT` | A value the owner would type into the hidden field |
| `BLINDFOLD_TEST_IDLE` | How many seconds the owner has been away from the keyboard |
| `BLINDFOLD_TEST_BROWSER` | A file that plays the part of Chrome |
| `BLINDFOLD_TEST_DESKTOP` | A file that plays the part of application windows |
| `BLINDFOLD_TEST_SHOWN` | A file that plays the part of the owner's eyes: a value shown only to him (the recovery code) is written there |

`BLINDFOLD_LANG` stands in for the language of macOS (`en`, `ru`) with any vault: it is a preference, not a protection.

With the key in the Keychain these variables do nothing. It must stay that way.

## Tests

- New behaviour gets an end-to-end test in `tests/e2e.rs`: it runs the real `blindfold` on a test vault and talks to it the way a session or the page does.
- A test of a protection must fail when the protection is removed. Check it by breaking it: comment the check out, see the test go red, put it back.
- Every secret value in a test gets `assert_never_seen`: the value is in no answer, not in the log, and not in the vault file in the clear.
- Stand-ins for the outside world live in the same file: `fake_cli`, `http_server`, `imap_server`.

## What must not break

These rules are the point of the project. A change that weakens one of them is not accepted without a separate decision by the owner.

- A hidden value does not reach the model: it is not in tool answers, not in error texts, not in the log and not on the page.
- Everything that widens what sessions may do (a grant, replacing a record, a new record under a grant already given) takes the owner's Touch ID.
- A grant is tied to a destination: a program with its arguments, a host, a site, a mail sender, an application window. No destination, no use.
- A mailbox record is read only by the mail code. It is not put into commands, requests or fields.
- A code from mail is not given to the session: Blindfold pastes it itself.
- The recovery code of the vault's copy reaches the owner's eyes and nothing else: no output, no answer of the page, no log line, no argument or environment of any process holds it.
- A restore never replaces a vault or a key that is already there, and the vault never waits for or fails because of a copy.
- Nothing is pasted into the windows of Claude, browsers, terminals and code editors.
- Blindfold does not solve or get around CAPTCHAs.
- Blindfold reads the owner's files but does not change or delete them.
- No real keys, passwords, addresses or tokens anywhere: not in code, tests, the spec or a pull request description. Values in tests are made up.

## Texts

- Everything the owner reads (the page, dialogs, errors, the README, the spec) is in plain words. An error says what happened and what to do.
- When the owner has to add something himself, the text sends him to the Blindfold window, not to a command with flags.
- A comment explains why the code is so, not what it says.
- A text the owner reads goes through `t("…")`: `lang.t("English {name}", &[("name", value)])` in Rust, `t("English {name}", { name })` on the page. The same English text, with its translation, goes into the `texts` part of every file in `locales/` in the same pull request; a test fails until it does. Word a count so that the number stands apart («Files found: 3»): languages decline differently.
- A refusal built in shared code is written once, in English, for the session. If the owner can meet it on the page, its English text goes into the `messages` part of the language files, with the same `{name}` placeholders as in the `format!`.
- What a session receives and what the commands print is never translated.

## Where things are

| File | What is in it |
|---|---|
| `src/main.rs` | The owner's commands |
| `src/mcp.rs` | The MCP server: the tools a session sees and the instructions for it |
| `src/broker.rs` | Every operation: the destination, the grant, the use, the log entry |
| `src/policy.rs` | Whether a grant covers this use |
| `src/model.rs` | Records, grants, requests |
| `src/store.rs`, `src/keys.rs` | The encrypted vault file and its key |
| `src/backup.rs` | The copy of the vault outside this Mac: the recovery code, the copy file, the restore |
| `src/owner.rs` | The owner's side: the approval dialog, Touch ID, hidden input |
| `src/run.rs`, `src/http.rs` | A value into a command and into an HTTPS request |
| `src/web.rs`, `src/desk.rs` | A field on a Chrome page and a field in an application window |
| `src/mail.rs` | A code or a link from a message |
| `src/scan.rs` | The search for files with keys |
| `src/platform/` | Everything that differs between operating systems: one file per system |
| `src/ui.rs`, `src/ui_page.html`, `src/tray.rs` | The owner's page and the menu bar icon |
| `src/audit.rs`, `src/redact.rs`, `src/otp.rs` | The log, striking values out of text, one-time codes |
| `src/lang.rs`, `locales/` | The language of what the owner reads: the choice, the translation, one file per language |
| `tests/e2e.rs` | End-to-end tests |
| `recipes/` | Ready scripts for delivering secrets |
