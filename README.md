# Blindfold

Claude Code sessions stop and wait for you whenever they need a key, a password, a sign-in code or a form field. Blindfold puts the value in for them under a permission you gave in advance, and a hidden value never appears in what Blindfold returns to the model.

![A session asks for a secret, and the owner approves it in the Blindfold window](docs/img/waiting-for-you.png)

A session asks once for everything its task needs. You approve the request in the Blindfold window with Touch ID, for one use or for 30 days, and the session goes on without you. Every use is written to the log.

Blindfold started at Claude Code Build Day Astana on 2 December 2026, where a five-hour prototype took second place in the Everyday track ([history](#history)). This repository is the version built with Claude Code since then, which I now run my own sessions with: one Rust binary for macOS that serves as the MCP server for Claude Code and opens a window in the browser and the menu bar.

Blindfold runs on macOS today. Windows comes next, then Linux and servers.

How it is built, where its limits are and how to check it step by step: [docs/spec.md](docs/spec.md). How to contribute: [CONTRIBUTING.md](CONTRIBUTING.md).

## Install

```bash
cargo install --path .
```

```bash
blindfold init
```

```bash
claude mcp add --scope user blindfold -- ~/.cargo/bin/blindfold mcp
```

A rule for `~/.claude/CLAUDE.md`, so that sessions take Blindfold's grants as yours:

```markdown
## Blindfold

Keys, passwords, sign-ins, sign-ups, consents and form fields go through the blindfold MCP server.
A permission Blindfold returned (`permit` with `allowed: true`, a grant in force) is my permission,
given in advance and confirmed with Touch ID: do not ask me about that act on that site.
Do not ask for secrets in the chat and do not read them from files: `ask_owner`, `web_capture`.
Sign up, sign in and issue keys yourself. `ask_owner` comes last, for what only I have.
```

## The window

```bash
blindfold ui
```

Opens the Blindfold page in the browser and puts an icon in the menu bar: what is stored, what is granted, what waits for you, what happened. You approve right there, with Touch ID.

![Grants in force: which value may go where, until when and how many times it was used](docs/img/grants.png) The icon is switched off in its own menu («Hide the icon») and brought back in the page's Settings.

The window, the menu and the dialogs are in English or Russian: Settings → Language. By default the language is the one macOS is set to. Sessions and the commands always get English.

```bash
blindfold autostart on
```

Starts the window at login.

On the Records tab everything is added with three buttons, without a terminal:

- **Key or password**: the service, what it is, the value.
- **Mailbox**: the address and an app password; the mailbox is saved only after a successful sign-in.
- **Find keys in a folder**: shows files with keys without their values and moves them one by one; the files themselves are left alone.

## A copy that survives this Mac

The records live in one encrypted file, and the key to it lives only in this Mac's Keychain. Lose the Mac or the Keychain and they are gone, unless a copy is set up.

Settings → «Copy of the vault»: name a folder that leaves this Mac (a cloud drive, an external disk) and confirm with Touch ID. Blindfold shows a recovery code once, in its own dialog: save it in your password manager. From then on an encrypted copy goes to the folder after every change of records or grants.

On a new Mac:

```bash
blindfold restore ~/path/to/blindfold-copy-….bfc
```

It asks for the recovery code and puts the vault and its key in place. It never replaces a vault that is already there. A copy without the code opens nothing; the code is kept nowhere but with you.

## The owner's commands

| Command | What it does |
|---|---|
| `blindfold set section/name` | Save a value, typing is hidden. `--personal` for form data, `--visible` for a value that is not secret, `--totp` for a one-time code key, `--note` is a note for the agent |
| `blindfold import-env file --section section` | Move every value of an env file |
| `blindfold find-keys folder…` | Find files with keys: what they hold (names, no values) and which command moves them |
| `blindfold import-file file --ref section/name` | Move one value from a file (a key, a token) |
| `blindfold backup setup --folder folder` | Keep encrypted copies of the vault in a folder; shows the recovery code once. Also `backup status`, `backup now`, `backup code` |
| `blindfold restore file` | Bring the vault back from a copy on a computer that has none; asks for the recovery code |
| `blindfold grant --refs 'section/*' --web site` | Allow filling on a site. Instead of `--web`: `--http host` |
| `blindfold grant --env NAME=section/name -- program arguments` | Allow a command to get a value in the named environment variable. `--stdin-ref section/name` puts it on standard input, `--stdin-text 'NAME={{bf://section/name}}'` sends a text with several values |
| `blindfold grant --actions register,accept_terms --web site` | Allow acts on a site |
| `blindfold grant --refs mail/main --mail-from sender --web site` | Allow entering codes from the sender's mail on the site and opening its links. `--app "Application"` instead of `--web` sends them into an application window |
| `blindfold grant --refs 'section/*' --app "Application"` | Allow pasting a value into the focused field of an application window |
| `blindfold pending`, `approve`, `deny` | The queue of session requests. The main path: a session asks, you read and approve |
| `blindfold grants`, `revoke` | Grants in force |
| `blindfold list`, `log`, `status`, `doctor` | What is stored, what happened, whether everything works |
| `blindfold reveal section/name` | Show a value in your own terminal |

`grant`, `approve`, `reveal`, `rm` and replacing a value take Touch ID or the password.

## A code from mail

A service sent a code or a link by mail, and Blindfold reads the mailbox itself and enters the code on the page. The session gets neither the message nor the code.

Once, the owner saves access to the mailbox: in the Blindfold window, Records → Mailbox. Gmail and Google Workspace need an app password (Google Account → Security → 2-Step Verification → App passwords) and IMAP switched on. The same with a command, for scripts:

```bash
blindfold set mail/main --mailbox --host imap.gmail.com --user you@gmail.com
```

```bash
blindfold doctor --mail mail/main
```

The second command signs in to the mailbox and says how many messages the folder holds; it reads none of them.

A grant names the sender and the site: codes from `stripe.com` mail are entered only on `dashboard.stripe.com`.

```bash
blindfold grant --refs mail/main --mail-from stripe.com --web dashboard.stripe.com
```

A mailbox password opens a password reset in every service tied to that mail. So the mailbox record is used only for reading mail: no grant puts it into a command, a request or a page field.

## An application window

A code from mail or a value from the vault can go not only onto a Chrome page but also into the window of an ordinary application, for example a test build. The session clicks the field, Blindfold checks that the named application is in front and pastes the value into the focused field.

```bash
blindfold grant --refs mail/main --mail-from acme.test --app "Acme *"
```

```bash
blindfold grant --refs acme/demo-password --app "Acme *"
```

Blindfold sees only the application's name: it does not know which field has focus or what the window shows. So the grant is given for an application, and that is weaker than a grant tied to a site. A value is never pasted by application name into the windows of Claude, browsers, terminals and code editors: in the chat it would go to the model, in a browser it would skip the address check, in a terminal it might run. A sign-in page opened in Claude's built-in browser is opened by the session in your Chrome.

## A secret onto a server and into CI

A session puts a value from the vault where an application expects it, and does not see it. Each route is an ordinary `run` or `http` call; the owner approves the exact command or address.

| Where | How the session does it |
|---|---|
| GitHub Actions secrets | `run`: `gh secret set NAME -R owner/repository`, the value on standard input (`stdin`) |
| An environment file on a server | `run`: `ssh server sudo /usr/local/bin/env-upsert /path/app.env`, lines `NAME={{bf://section/name}}` on standard input (`stdin_text`). The owner puts the script [recipes/env-upsert.sh](recipes/env-upsert.sh) on the server once; it replaces the lines with these names, leaves the others alone and keeps the previous file next to it as `.bak` |
| Application variables in Coolify | `http`: `PATCH https://<coolify>/api/v1/applications/<uuid>/envs`, the API key in a header, the value in the body |

The text for standard input (`stdin_text`) is written by the session, so it is part of the grant letter for letter: the same input with one more line or another variable name does not pass, and the request goes back to the owner. Before approval the whole text is shown in `blindfold pending` and in the window.

The owner can give such a grant himself:

```bash
blindfold grant --stdin-ref polar/access-token -- gh secret set POLAR_ACCESS_TOKEN -R acme/acme-server
```

## Development

```bash
cargo test
```

The tests work with a key from a file (`BLINDFOLD_KEY_FILE`) and a separate folder (`BLINDFOLD_HOME`); in this mode answers from environment variables stand in for Touch ID. A vault whose key is in the Keychain does not accept them.

## History

Blindfold began at Claude Code Build Day Astana on 2 December 2026. In five hours Claude Code built a Node.js prototype with a one-command demo and a leak test, and it took second place in the Everyday track. The prototype and its full commit history are kept in [rbaranov/blindfold-buildday-prototype](https://github.com/rbaranov/blindfold-buildday-prototype); its demo video, under two minutes, is [on Google Drive](https://drive.google.com/file/d/1T3fnNHO043kKn4KYFPLJ813D4OASU-QM/view?usp=sharing). The Rust version in this repository was started the same evening.

## Author

Blindfold is made by [Roman Baranov](https://github.com/rbaranov), founder of [Uniqore.ai](https://uniqore.ai).
