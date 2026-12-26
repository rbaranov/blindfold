# Blindfold: Claude Code sessions do not wait for the owner on keys, sign-ins and forms

## Why

A Claude Code session carries a task through by itself until it runs into a key, a password, a sign-up, a consent or a form field. Then it stops and waits for the owner. Blindfold removes these stops: the owner allows once, in advance, which value may go where, and from then on Blindfold puts it in. A value marked hidden reaches no answer the model reads.

## How it is built

A **record** of the vault: a reference `bf://section/name`, a kind (secret, form data, one-time code key, mailbox), a label, a note for the agent, a value. A hidden record is never shown to the model. An open one (a company name, a site) the model reads in the list and types itself.

A **grant** ties references or acts to one destination. The destination is established by Blindfold itself, not by the agent:

| Destination | What is checked | Tool |
|---|---|---|
| A command | The program's full path, its arguments against a pattern, and which value goes into which environment variable. If a text with several values goes to standard input, the text is checked letter for letter | `run`: the value goes into the named variable or to standard input |
| An HTTPS request | The host, the method, the start of the path; redirects are not followed | `http`: the value goes into a header, the body or a parameter |
| A page in Chrome | The tab's host; the filling script checks it once more on the page itself | `web_fill`: the value goes into a field |
| A sender's mail | The domain of the message's sender and the host of the page the code goes to or the link leads to | `mail_code`: a code from a message goes into a field, a link is opened |
| An application window | The name of the application whose window is in front. The field and the window's contents are not checked | `app_fill`: the value goes into the focused field; `mail_code` with `app`: a code from a message goes there too |

Acts on a site without a value (`register`, `accept_terms`, `oauth_consent`, `submit_form`) are allowed the same way and checked by the `permit` tool.

**Where a grant comes from.** Three ways, and all three take Touch ID or the owner's password:
- at the start of a task the agent asks for everything it needs in one list (`request_grant`), the owner reads the list and approves it at once: `blindfold approve`. This is the main way: the program's path is established by the same process that will later run it. Only what the command showed is approved;
- the owner gives it himself: `blindfold grant`;
- there is no grant and the owner is at the computer: a dialog «Deny / Once / For 30 days», then Touch ID.

If the owner has been away from the computer for more than five minutes, the dialog does not open: the request goes into the queue, and the session gets the answer «go on with other work, repeat after the approval».

**How a value gets into the vault past the model:** `blindfold set` (hidden typing), `blindfold import-env`, a dialog (`ask_owner`: a secret or form data is typed hidden; a value that is not secret, `kind: visible`, is typed in the open, so a typo can be seen, and sessions see it in `list`), from a page or the clipboard (`web_capture`), from an API response (`capture` in `http`), a new password (`generate`).

**Everything returned to the model** is cleaned: the value itself and its forms in base64, hex, URL and JSON encoding are replaced with `[bf://section/name]`.

**The log** `audit.jsonl`: who asked for what, where to, how it ended. It holds no values.

### The owner comes last

Between 10.12 and 16.12.2026 sessions called `ask_owner` 14 times. Two of the requests asked the owner to copy a password from a service's mail, several asked him to think up an address for a sign-up, and one sign-up asked for the first and the last name three times each, under different record names. Most of that a session can do or find by itself.

**The order for a value the vault lacks**, in the instructions a session gets when it connects:
1. `list`: the same value may be there under another name.
2. An account the task needs: the session signs up or signs in itself, with `permit`, `generate`, `web_fill`, `mail_code`.
3. A key the service issues: `web_capture`, or `capture` in `http`.
4. `ask_owner`, for what only the owner has: a key to an account the session cannot get into, a fact it cannot look up.

A refusal «the vault has no record» names the same steps, so a session that forgot the instructions meets them where it needs them. Grants do not change: a sign-up still needs `permit`, a value still goes only where the owner allowed.

**The kind of a value has no default.** `ask_owner` takes `kind`: `visible`, `personal` or `secret`. A call without it is refused before the owner sees anything, and the refusal explains the three kinds. With a default of `secret`, a session that did not think about the kind would make the owner type his own name blind.

**What the owner reads in the dialog** is still the session's own text. The tool asks the session to name the service, the value, the reason, the page to get it from and its form; Blindfold does not check that it did.

**What this does not do.** These are instructions to a model, not a protection: a session may still ask too early. A password that a service sends by mail cannot be taken from the message; the session is told to use the service's password reset instead.

### The first fill

While the vault is empty, Blindfold takes away no stop at all: the class «key, token, secret» in the list of stops is 94 events, 59 separate waits in 46 sessions. The owner's keys lie in files: environment files, files with one value (`*.token`, `*.key`), CLI settings.

`blindfold find-keys folder…` searches the named folders four levels deep and for each file found prints what it is (an environment file with its variable names, or one value with its length) and a ready command to move it. Values are not printed. A file counts as a file with keys by its name (`.env`, `*.env`, `*.token`, `*.key`, `*.pem`, a name with the words token or secret) and by its contents; the folders `node_modules`, `.git`, `target`, `Library` are skipped. Settings files in JSON and YAML (for example CLI settings with a key inside) are not parsed: the owner moves a value from them with `blindfold set`.

`blindfold import-file file --ref section/name` moves one value. Files stay in place after the move: deleting them is the owner's decision.

### A code from mail

In the list of stops for 11.06–02.12.2026 a code or a link from mail is 26 events, 15 separate waits in 13 sessions.

**The mailbox record.** A new kind of record, `mailbox`: the IMAP server, the name, the password, the folder. For Gmail and Google Workspace it is an app password. The record is always hidden. The access method is written in the record itself (`type: imap`); another method (a mail service's API) will be added as one more value.

**The grant** is one more destination, `mail`: senders' domains and sites. The grant's reference is the mailbox record. Its meaning: «enter codes from `stripe.com` mail on `dashboard.stripe.com`, open links if they lead to the same place».

**The `mail_code` tool.** The session names the mailbox, the sender and the site. Blindfold:
1. checks the grant for this pair of sender and site;
2. for a code, finds the open tab of the site before the mailbox is opened;
3. signs in to the mailbox read-only (`EXAMINE`, messages are taken without the «read» mark);
4. takes the freshest message whose sender's domain is the named one or its subdomain and which the server received no earlier than two minutes before the call; if there is no message yet, waits for it up to 150 seconds;
5. takes out the code (4–8 digits; of several numbers the one on a line of its own, next to the word «code» or in the subject is chosen) and enters it into the field the same way as `web_fill`, or finds a link to the named site and opens it in Chrome.

The session gets back only: filled or opened, the page, the sender's domain, the age of the message. The message, its subject, the code and the link are in no answer, no error and not in the log.

**How messages differ and what is done about it**

| Difference | Solution |
|---|---|
| A code or a link | `kind: code` or `link` |
| Several numbers in the message | A score by place and length; the session may name the code's length (`code_length`) |
| Several links to the site | Links with the words verify, confirm, token, login are preferred; the session may name a part of the address (`link_contains`) |
| The message came before the call or after it | A window of two minutes before the call, and waiting after it |
| An old code in the mailbox | Messages older than two minutes are not used |
| A message from a look-alike domain (`stripe.com.evil.example`) | The domain is compared whole: the domain itself or its subdomain fits |
| Another mail service | Any with IMAP; the access method is a field of the record |
| The code is needed in an application window, not on a page | `mail_code` with `app` instead of `site`, section «An application window» |

**What is not protected.** The sender's address in a message can be forged: someone who knows the owner's address can send a message «from stripe.com» with a code or a link of their own. That way they put the code only into a field of an allowed site, and the link opens only if it leads to an allowed site. The message's signature (DKIM) is not checked.

**The mailbox password.** It opens a password reset in every service tied to that mail. So a record of kind `mailbox` is used only for reading mail: `run`, `http` and `web_fill` refuse it before grants are checked, whatever grant has been given; a value from a page or from an API response does not replace such a record; it is not shown to the model. Whether to keep the mailbox password in Blindfold is the owner's decision.

### An application window

In the list of stops for 11.06–02.12.2026 signing in is the most frequent class: 123 events, 78 separate waits. Of them 57 events (40 waits in 35 sessions) are signing in to the window of a test build of the owner's own desktop app (Acme below): the session has built it and waits for the owner to sign in.

**The `app` destination.** A grant names applications as macOS shows them; a pattern is allowed in the name (`Acme *`), because the name of a test build changes with the build's number. The session clicks the field with its own window controls, then calls Blindfold. Blindfold asks macOS whose window is in front, compares the name with the named one and pastes the value into the focused field the way that already works in Chrome: the clipboard, a paste by key code, the previous clipboard put back. Right before the paste the name is compared once more.

**How this is weaker than a page.** For a page Blindfold checks the address itself. For an application window it knows only the application's name: it cannot see which field has focus or what the window shows. The value lands where the session clicked. This is written in the approval request and in the owner's window.

**Where a paste by application name never goes**, whatever grant has been given, a pattern included:

| Application | Why |
|---|---|
| Claude | The focused field may be the chat line: the value would go to the model. A sign-in page opened in Claude's built-in browser (7 events in the list) is opened by the session in the owner's Chrome |
| Browsers: Chrome, Safari, Firefox, Arc, Edge and others | A page has its own destination with an address check (`web_fill`). A paste by application name would skip that check |
| Terminals and code editors: Terminal, iTerm, Ghostty, VS Code, Cursor, Xcode and others | The chat line of a command-line or editor session may live there, the session reads their screen, and a pasted line may run. For a command with a secret there is `run` |

Both the name in the call and the application whose window is really in front are checked. The list is made by names: an application with an AI chat that is not on the list gets no refusal, so the owner gives a window grant only to applications he knows.

**Signing in to a test build.** `mail_code` with `app: "Acme P308"`: the session types the mail address and requests the code, clicks the code field, Blindfold reads the mailbox and pastes the code. Once, the owner gives the grant «codes from acme.test mail → windows Acme *».

### A secret onto a server and into CI

In the list of stops for 11.06–02.12.2026 the class «put a secret onto a server or into CI» is 35 events, 17 separate waits in 14 sessions.

Receivers differ in how they take a value, and all three ways are destinations that already exist:

| Receiver | How it takes the value | Call |
|---|---|---|
| A CLI that reads a value from standard input: `gh secret set` | One value | `run` with `stdin` |
| An environment file on a server, a CLI that reads several `NAME=value` lines | A text with several values | `run` with `stdin_text` |
| A platform's API: Coolify, Cloudflare | A request with a key in a header and the value in the body | `http` |

A new receiver is a new order of calls, not a change to the code. The orders that were checked are written in the README.

**A text on standard input.** `stdin_text` is the text the command will read, with placeholders `{{bf://section/name}}`. The text around the values is written by the session. If a grant named only the references, the session could add a line that makes the receiver run code (`BASH_ENV=…`, `LD_PRELOAD=…`), or change a variable's name. So the grant keeps the whole text and lets through only that text. A grant for one value (`stdin`) does not cover a text, and the other way round. The owner reads the text before approving: in the terminal as one line with marks for line breaks, in the window line by line.

**A file on a server.** The script `recipes/env-upsert.sh` replaces the lines with the names that came, leaves the others, and keeps the previous file next to it as `.bak` with the same permissions. It accepts only lines of the form `NAME=value`. The owner puts it on the server once.

### The owner's window

A program that works unseen is hard to trust, so Blindfold has a window and a menu bar icon. The icon can be switched off.

The command `blindfold ui` starts one process with two views of the same data:

- **A page in the browser** at this computer's own address. Tabs: «Waiting for you» (session requests with the buttons «Allow for 30 days», «Once», «Deny»; each request opens with one plain sentence, such as «A session wants to give polar/webhook-secret to the program ssh», and the exact command, site or window follows it), «Grants» (with revoking), «Records» (add and delete; hidden values are not shown; a hidden field has a «Show» button for checking what was typed or pasted), «Log», «Settings».
- **An icon in the menu bar.** Next to it, the number of requests waiting for the owner. In the menu: those requests, one line each, «Review and approve…» (opens the window), the last five lines of the log, «Open the window», «Hide the icon», «Quit». Requests are not approved from the menu: a menu line does not hold a program's full path and its variables, and what cannot be seen whole must not be approved. A hidden icon is brought back with a checkbox in the window's Settings; the page works without it too.

Approving, replacing and deleting a record from the window take the same Touch ID as in the terminal. The Touch ID prompt says what exactly is approved: the program's full path with its arguments, or the site. The page answers only this computer: the address holds an access token from the file `ui-token`; requests without it, with a foreign host name or from a foreign page are refused. The access token protects against other pages in the browser, not against a session with a terminal; Touch ID protects against that. The page inserts sessions' explanations as text, not as markup.

`blindfold autostart on` starts the window at login, `off` switches that off.

**What the log keeps of the owner's decisions.** Every answer is a line: an approval or a denial given in the dialog or from the queue (`by`: `dialog` or `queue`), the grant's id and its term (`once`, `30 days`); a button pressed without Touch ID is the line «not confirmed by the owner». Before 06.12.2026 an answer in the dialog left no line: the log had only the run with the grant's id (found on the live check of 05.12).

### Adding in the window

A command with flags is easy to get wrong: a mailbox entered without its flags is saved as an ordinary secret and has to be deleted and entered again. So everything the owner adds himself is added on the Records tab, with three buttons. The commands stay for scripts.

- **Key or password.** The fields «Service» and «What it is»; Blindfold makes the record's name (`hubspot/api-key`) itself and shows it under the fields. The kind of value, the label, the note for the agent and «may be shown to the model» are there too.
- **Mailbox.** The address and an app password. The server is filled in by the address only where the sign-in was checked on a real mailbox: `gmail.com` and `googlemail.com`. For any other address the form asks where the mail lives: Google Workspace or your own IMAP server (a port may be given: `imap.example.com:1993`). The mailbox is saved only after the server has accepted the name and password; a refusal is shown next to the field, and the address stays in the form. Spaces in a Google app password are removed: Google shows it in four groups. The first mailbox gets the name `mail/main`, the same address keeps its record, another address is named after its part before the `@`. A record of kind «mailbox» is not accepted through the general form: otherwise the sign-in check could be skipped.
- **Find keys in a folder.** The owner picks a place on the page: the home folder, Downloads, Documents, Desktop or a whole path. The system's folder panel is not used: started from a background process, it opened behind other windows (checked on 05.12.2026). The page shows the files found without their values; each has a «Move» button and a name that can be corrected. Only a file from the last search can be moved. Files stay in place. A folder that did not open is named on a line of its own: macOS keeps Downloads, Documents and Desktop closed until the program is allowed in, and «nothing found» there would be untrue. The first 100 files are shown.

**When Touch ID is needed.** Replacing an existing record, as before. A new record, only if a grant already given covers it (for example `hubspot/*`): such a record is open to sessions from the moment it is saved. Other new records are saved without Touch ID: sessions do not get them until the owner approves a grant.

**What is not here.** Yandex, Mail.ru, iCloud and other mailboxes are connected through «another IMAP server»; their servers are not filled in, because the sign-in to them was not checked. Outlook is not supported: its access method is different (not an app password); the mailbox record has the `type` field for it.

### The language of the window

What the owner reads is in English or in Russian: the page, the approval dialog, the box for a hidden value, the notification, the menu of the menu bar icon, the refusals and checks shown on the page.

**How the language is chosen.** Settings → Language: «As in macOS» (the default), English, Russian. A language is named in itself, so it can be found from a page in a language one cannot read. «As in macOS» takes the first language of the system's list that Blindfold has, English if none; the variable `BLINDFOLD_LANG` stands in for the system's answer. The choice is kept in `config.json` next to the vault and is read at every use: the page, the menu and the next dialog change without a restart.

**Where the texts are.** English is written in the code. Another language is one file, `locales/<code>.json`, built into the program, with three parts: `@name`, the language's name in itself; `texts`, what the code shows through `t("…")`, English text → its translation, with `{name}` placeholders; `messages`, what the code below puts together in English and the owner's side translates on the way out: refusals, failed checks, the phrases Blindfold writes into the log. A message is matched against the English texts with their placeholders; what the placeholders took is carried over, and a message inside a message is translated too. A text or message the file does not have is shown in English. A new language is a new file and one line in `src/lang.rs`.

**Language goes by reader, not by process.** One call can show the owner a dialog and answer a session. So:

| Reader | Language |
|---|---|
| The owner: the page, the dialogs, the notification, the menu | The language set in the window |
| The owner: the reason inside the Touch ID prompt | The language of macOS. The system words the prompt itself («blindfold is trying to …»), and the reason completes that phrase |
| A session: tool answers, refusals, the instructions | English, always |
| The commands (`blindfold list`, `pending`, `approve` …) and the log file | English, always: scripts and tests read them |

**What is data, not text.** An explanation written by a session, a label, a note, a record's name are shown as they were written. The log file keeps the phrases as they were written when they happened; the page shows Blindfold's own phrases («saved by the owner») in the owner's language and everything else as it is, so entries written by earlier versions stay as they are.

**The approval dialog.** It shows the same title and lines as the request on the page. Its buttons come from the language file, and the script answers with a word of its own (`once`, `days`, `deny`), so a button's text decides nothing; the first button denies and is the one Return and Escape press. A test checks that the three buttons differ in every language.

**What holds it together.** Four tests: every text shown through `t` has a translation and every translation is still used by the code, with the same placeholders; no file outside `locales/` holds Cyrillic; nothing on the page hides the function `t`; with Russian set, the page, a refusal and the log on the page are Russian while a session's refusal, `list` and the commands stay English letter for letter.

**What stays English in this version.** Rare failures of the file system and of a damaged vault; the action names in the log (`run`, `set`, `mail_code`); the destination in the log's «Where» column, except «Blindfold window». Sessions name the tabs in English («tab Records»); in the Russian window the tabs carry Russian names, and a session speaking Russian to the owner translates the name itself.

### A copy of the vault

The records must survive the loss of the Mac, of its Keychain or of the vault file. Without a copy they exist in one place: the vault file is useless without its key, and the key lives only in the login Keychain of this Mac. A password Blindfold made for a new account exists nowhere else at all.

**What a copy is.** One file, `blindfold-copy-<date and time>.bfc`: the vault key locked under a **recovery code**, then the vault file as it is, still encrypted under the vault key. The code is 32 random bytes that Blindfold makes itself; it is written as 14 groups of letters and digits with a check at the end that catches a typo. A copy and the code together bring back every record and every grant. A copy alone is as closed as the vault file; the code alone opens nothing.

**Where the code is.** With the owner and nowhere else. Blindfold shows it once, in a dialog of its own with a field it can be copied from, and keeps only the vault key locked under it. The code is not in the vault, not in a copy, not in the log, not in any answer of the page or of a command. It is not passed to the dialog through a command line or the environment either: other programs of the same user can read both, so the whole dialog script goes to `osascript` on its standard input. At a restore the code is typed hidden or into Blindfold's own box, never given as an argument. Each code has a short name (`AF8175`) that the page and the commands show, so the owner can tell which of his notes is the current one.

**How situations differ.**

| What differs | How it is covered |
|---|---|
| What was lost: the vault file, the Keychain key, the whole Mac | A copy carries both the file and the key; `blindfold restore` puts both in place |
| Where copies go: a cloud drive folder, an external disk, another computer's folder | Any folder; a list of folders in the data, one in the window for now |
| The folder is gone, slow or closed by macOS | The copy is made after the vault's lock is released, each folder in its own thread, at most 8 seconds; the vault never waits or fails. After a failure the next try waits five minutes, so a folder that hangs does not slow down every change. The window and the menu bar icon catch the copies up while they run, so a folder that came back needs no change of the vault. The outcome is kept in `backup-status.json`, and the page, `doctor` and `backup status` say when the last good copy was made and why the last one failed |
| A bad state is copied over a good one | Copies are dated. The newest 20 stay, and so does the newest copy of each of the last 30 days: many changes in one minute cannot push out last week's state. Only files named `blindfold-copy-….bfc` are ever removed |
| Two processes change the vault at the same moment | One process copies at a time, under a lock of its own, and each copies the vault file as it is on disk at that moment: the older state cannot end up as the newest copy |
| How often the vault changes | A copy is made when the records, the grants or the copy's own settings change. A grant's use counter changes with every use and is left out: a tool call is not a reason for a copy |
| The owner wants a new code | `backup code` or «New recovery code»: a new code is shown, later copies open with it, earlier copies with the earlier one |
| A session tries to redirect, switch off or re-key the copy | The folder, the locked key and the code's name live inside the vault, not in `config.json`; setting up, changing the folder and a new code all take Touch ID |
| An earlier build still runs in a session opened before the install | It does not know the copy settings and would drop them on its next write. Setting up a copy stamps the vault with format version 2, and a build that knows only version 1 refuses the vault until the session is restarted. A vault without a copy stays at version 1 |
| The status file is plain text | It holds times, file names and a mark of what was last copied. The mark is keyed with the vault key: nobody who reads the file can test a guess about a record against it |
| A code that was made but not seen | Nothing is saved until the owner presses the button in the dialog; a dialog nobody answered changes nothing |
| A restore where a vault already is | Refused: a restore never replaces a vault file or a key. A key put in place without its vault is taken back |
| A mistyped code, another vault's code, a file that is not a copy | Three different refusals; nothing is created |
| What opens a copy later: a second code, an owner's own password | Not built. The copy format has one locked key; a second opener is another locked key next to it |

**Commands and window.** `blindfold backup setup --folder <folder>`, `backup code`, `backup now`, `backup status`, `blindfold restore <file>`; Settings → «Copy of the vault» does the first three. While no copy is set up, or the last one failed or is behind, every tab of the page says so in a line at the top.

**What the copy does not do.** It is not a sync: two Macs with restored vaults go their own ways. It does not protect against an owner who loses the code and the Mac together. A session with a shell can read a copy file but not open it, and can delete the copies in the folder: dated copies in a cloud drive with its own history are the answer to that, not Blindfold.

**Not checked.** macOS may refuse a folder (Documents, Desktop, a cloud drive) depending on which program started `blindfold`: a login item, the Claude app, a terminal. A test folder passes where the real one may fail; the page shows the refusal. A folder that hangs instead of being absent is covered by the time limit in the code, not by a test. A restore on a real second Mac with the Keychain is not passed; the tests restore into a second vault with a key in a file. The dialog with the code ran on this Mac with a made-up value in both languages, and the value was in no process's arguments or environment while it was up.

### How situations differ and what covers it

| Difference | Covered by |
|---|---|
| Where the value goes | Five destinations: a command, a request, a page, a sender's mail, an application window. A new one is added as one more variant of `Dest`, the grant model does not change: mail and the application window were added that way |
| Where the secret must live at the receiver (CI, a file on a server, a platform) | `run` and `http`; a new receiver is a new order of calls in the README |
| One value or several in one input | `stdin` or `stdin_text` |
| Whose data | Sections and notes: `profile/company/…`, `profile/roman/…` |
| Whether it may be shown to the model | The record's «hidden» mark |
| A lasting value or a code for 30 seconds | The record's kind; the code is computed at the moment of filling |
| The owner is near or not | A dialog at once, or the queue |
| Where the owner looks and approves | The terminal, the page, the icon, the dialog: all call the same operations of the core. A new place (a remote on the phone) is added on top of the same page requests |
| A new service | Configuration: records and grants. No change to the code |
| Another Chromium-based browser | The `BLINDFOLD_BROWSER` variable |
| The operating system | `src/platform/`: one file per system with the same set of items. A new system is a new file, the rest of the code does not change |

### Other operating systems

Everything that differs between systems sits in `src/platform/`: where the vault key lives, the dialogs and the owner's confirmation, idle time, the application in front and the paste into it, the browser, the home folder and the vault's folder, the system's language, opening the window, the clock, how a program name is found and when two paths name one program, stopping a command with everything it started, private files, autostart. `macos.rs` is the code that ran before, moved unchanged. `other.rs` serves every other system until it has its own file.

On a system without its own file the vault, grants, `run` and `http` work only with a key in a file (`BLINDFOLD_KEY_FILE`). That is the test mode: approvals and confirmations come from environment variables, so such a vault is for development and never for real secrets. Everything that needs the owner or the screen refuses with a plain sentence: there is no key store, a confirmation is never given, a request goes to the queue, the application in front and the browser's tabs are not known, so nothing is pasted. Blindfold does not guess a destination it cannot establish.

What is different on Windows already now: a program name is found with its extension from `PATHEXT` (`gh` is `gh.exe`); program paths are compared without regard to case, because Windows file names do not depend on it; a command stopped at the time limit is stopped with everything it started (`taskkill /T`); the vault lives in `%APPDATA%\Blindfold`. That is the fallback until Windows has its own file; the design for Windows is below.

The end-to-end tests run POSIX commands (`/bin/sh`, shell scripts standing in for vendor CLIs), so they run on macOS. On Windows CI runs the unit tests, and three of them are Windows ones: a value reaches `cmd.exe` through its environment variable; a command stopped at its time limit takes its child with it (`ping` started by `cmd` holds the output, and the test fails if Blindfold waits for it); `cmd` is found as `cmd.exe`, a path in another case names the same program, a `.txt` file is not run. The vault, grants and the cleaning of answers are checked on Windows by the unit tests of `store`, `policy` and `redact`; the MCP server and the page are not run there. Windows Hello, the dialogs, the tray icon and the paste need a Windows desktop and are not checked by CI.

### Windows: the vault is held by a service

This is the design the Windows version follows (#27). Built so far: what goes between a client and the holder, the check of the owner's signature (`src/holder.rs`, `src/proof.rs`), the service with its pipe, its folder and commands started as the owner, Windows Hello approvals and the installation (`src/platform/windows/`). The owner's commands `pending`, `grants`, `approve`, `deny`, `revoke` and `set` go through the service; the window, the dialogs and the browser are parts 2 and 3.

**Why a service.** On the Mac the vault is protected not by Touch ID but by the Keychain: it gives the key silently only to the `blindfold` that created the item, and any other program of the same account, `security` from a session's shell included, waits for the owner's consent. Windows has no such boundary inside one account:
- Credential Manager and DPAPI give the key to any program of the owner's account without a question: a session's PowerShell reads it with a few lines and opens the whole vault.
- A key derived from a Windows Hello signature and held by one process of the owner's account is no better: Windows lets any program of the same account take a dump of that process's memory, and one built-in command does it.
- A key derived from Hello in every process that opens the vault makes every Claude Code session wait for the owner at its start, which is what Blindfold removes.

The boundary Windows does have is between accounts. So the key and the values are held by an account the agent cannot act as.

**How it is built.**
- **The service.** A Windows service `Blindfold` runs as `LocalSystem` and starts with Windows, without the owner. The vault and its folder are in `%ProgramData%\Blindfold`, open to `SYSTEM` and administrators only. The vault key is protected with DPAPI under `LocalSystem`: no program of the owner's account decrypts it, and a process of the owner's account cannot read the service's memory without elevation.
- **The clients.** `blindfold mcp` of every session, the owner's commands and the window are clients: they pass the same operations the broker has today to the service over a named pipe and get the same answers. A client holds neither the key nor the values.
- **A command.** The service resolves and checks the program, then starts it as the owner (the client's own token, taken from the pipe) with the value in the named variable or on standard input. A client cannot ask for a value and run something else with it.
- **An HTTPS request.** The service sends it itself, as `http` does today.
- **The owner's approval is a Windows Hello signature.** At installation a Hello key is created and the service keeps its public half. A grant, a replacement or a new record under a grant asks the service for a one-time challenge bound to that request; the owner approves it in the Blindfold window, the window asks Hello to sign it, the service checks the signature itself. Without the owner's PIN, face or finger there is no signature, and a client cannot forge one.
- **The paste into a window or a page field.** A helper in the tray, installed in `Program Files`, does it in the owner's desktop. The service gives a value only to a client whose program lies in Blindfold's folder in `Program Files`; writing there takes administrator rights, so an agent cannot put its own program there.
- **Installation.** An installer copies the programs, registers the service and creates the Hello key: one administrator confirmation (UAC) and one Hello confirmation.

**What goes between a client and the holder** (`src/holder.rs`, the same on every system): one JSON request and one JSON answer per line. A request is a tool call with the client's environment, a request for a challenge, or an owner's operation (`pending`, `grants`, `approve`, `deny`, `revoke`, `set`) with or without a signature. The holder answers a tool call with a broker of its own whose owner never shows a dialog (a request without a grant goes to the queue) and confirms presence only after a valid signature. `approve` always takes a signature; `set` takes one when it replaces a record or adds one a standing grant already covers. A command starts with the client's environment and `PATH`, and the granted values are put over them, so a client's variable of the same name does not win.

**The signature** (`src/proof.rs`). The holder issues a one-time challenge that lives two minutes. The owner's device signs a text the holder builds itself: the challenge, the operation's name and its arguments as the holder parsed them. A signature fits one challenge and one operation: another challenge, another operation or the same challenge a second time is refused. Two kinds of keys are checked: RSA with PKCS#1 v1.5 and SHA-256 (Windows Hello) and ECDSA P-256 (passkeys; the tests). A Hello key is RSA 2048 and signs the data with PKCS#1 v1.5 over SHA-256; Windows gives its public half as an X.509 SubjectPublicKeyInfo, and Blindfold keeps the PKCS#1 `RSAPublicKey` inside it. This is how Chromium's `crypto/user_verifying_key_win.cc` uses the same API; a test checks a signature of this form made with openssl.

**Rules the service keeps** (they come with the service):
- A path a client names (the program, its folder) is looked at with the client's rights, not with `SYSTEM`'s: the service acts as the client while it serves the call and goes back to its own account only for the vault and the log. Operations that read the owner's files (moving keys from files, the search for files with keys, the copy of the vault, the restore) are refused by the service in part 1.
- The pipe is open only to the owner's account (an explicit access list for his SID) and is created as its first instance. A client sends a value only after checking that the pipe's server runs in session 0, where only services run, from Blindfold's folder in `Program Files`.
- `%ProgramData%\Blindfold` gets a protected access list; a folder that is already there with another owner is refused, not reused.
- The vault key is protected with DPAPI under `LocalSystem` without the machine-wide flag, which would let every account decrypt it.
- A program is started as the owner with an argument line built and tested by Blindfold (spaces, quotes, trailing backslashes); `.cmd` and `.bat` are refused, because `cmd.exe` reads their arguments by its own rules. The child gets only its three standard handles.
- A key whose private half is in a file (the tests) is accepted only by a test service; the service named `Blindfold` takes only a Windows Hello key it created at installation.
- The service serves one account, the one that installed it. When part C brings the installer, the owner's account is named at installation, not taken from the account that confirms UAC: an owner with an ordinary account confirms with a separate administrator one.

**As built (part 1).**
- `blindfold service install`, run from the owner's own account (not as an administrator): Windows Hello makes the approval key named after the service (an RSA key in the TPM or the Hello container; one Hello confirmation), then the same program starts itself as an administrator (one UAC confirmation) with the key's public half and the owner's account as arguments. The elevated step does what follows and its error comes back to the owner's terminal. An owner with an ordinary account confirms UAC with an administrator's one and stays the owner; a local, domain or Microsoft Entra ID account is accepted. A service already installed under the name is refused before the Hello key is touched, in both steps, so a repeated installation does not break a working one; to install again, the service is removed first and the vault stays. Without Windows Hello set up, the installation stops before UAC with a sentence that says where to set it up.
- The elevated step (or, for a test service, `blindfold service install --name <name> --owner-key <file>` as an administrator) copies the program to `%ProgramFiles%\<name>lindfold.exe`, makes `%ProgramData%\<name>` with the access list `O:BA D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, writes the owner's account and the public key there, registers the service as `LocalSystem` and waits until it reports running. The service reports running only after its pipe exists; a start that fails writes its reason to `service.log` in the same folder. `blindfold service uninstall --name <name>` removes the service and the program and leaves the vault.
- The name is `Blindfold` or `BlindfoldTest<letters and digits>`. `Blindfold` takes only an RSA (Windows Hello) key, at installation and at every start. A test service also takes an ECDSA key; `blindfold service test-key --folder <folder>` (hidden) makes a pair, the private half in a file, and the owner's commands sign with it when BLINDFOLD_OWNER_SIGNING_KEY names that file (refused for `Blindfold`).
- The owner's commands: `approve` prints the requests it approves, then asks Windows Hello to sign; `set` asks the service first whether the change needs a signature (a replacement, or a record a standing grant covers) and signs only then; `pending`, `grants`, `deny` and `revoke` need none. A mailbox record is not set through the service yet. Windows opens the Hello window of a console program under other windows, so Blindfold brings it to the front while it waits.
- The pipe is `\\.\pipe\<name in lower case>`, with the access list `O:SY D:P(A;;FA;;;SY)(A;;0x12008B;;;<owner SID>)`: the owner reads and writes but has no right to open an instance. Remote clients are refused.
- A client checks, before it sends anything: the server is in session 0; the pipe belongs to `SYSTEM` (only `SYSTEM` or a holder of the restore privilege can make it so); when Windows says which program serves it, that program is `%ProgramFiles%\<name>lindfold.exe`. `blindfold mcp` goes to `Blindfold`, or to the test service named in `BLINDFOLD_SERVICE`; with `BLINDFOLD_KEY_FILE` set it opens a test vault itself, as on other systems.
- A command: the program is found with the client's `PATH`, acting as the client; then `CreateProcessAsUserW` with a primary token made from the client's, on `winsta0\default`, suspended, put into a job that stops every process of the command, then resumed. The time limit ends the job.
- `blindfold.exe` carries the C runtime inside (`.cargo/config.toml`): a clean Windows has no Visual C++ runtime, and without it the program exits with 0xC0000135 before printing anything.
- The other tools (`http`, `mail_code`, `generate`, `list`, `request_grant`, `permit`) open no file and start no program by a path from the request, so the service runs them as itself. The browser and desktop tools refuse on Windows.

**How situations differ and what covers it.** The rule is one for every system: the key is held by an identity the agent cannot act as, and an approval is a signature the holder checks itself.

| Situation | Who holds the key | How the owner approves |
|---|---|---|
| Mac | The Keychain, which gives the key only to `blindfold` (as now) | Touch ID |
| Windows | The service as `LocalSystem` | A Windows Hello signature |
| A Linux server (#20) | A system user `blindfold`, a systemd service, a socket that knows its client | A signature from the phone (#5) |
| The owner is away | The service works without him | The request waits in the queue or goes to the phone |

The vault format, the grants and the broker's operations are the same on every system; only the transport between a client and the holder and the kind of signature differ. A new system is a new holder and a new signature, not a change of the core.

**What it does not close.**
- If the owner works on Windows under an administrator account, the boundary is the UAC confirmation, and Microsoft does not treat UAC as a security boundary: there are known ways around it, and a process that attacks on purpose may use them. The full boundary is an ordinary (not administrator) account for daily work.
- A value already delivered to a command lives in that process's environment, and a program of the owner's account can read it. This is so on the Mac too.
- The Hello window does not say what is being signed. An approval starts in Blindfold, which shows the request; a Hello window that appears without it is to be refused. A program of the owner's account that asks Hello to sign at the very moment the owner runs `blindfold approve` would get its own signature instead; Blindfold does not tell the two windows apart. It is a deliberate attack timed to the owner's approval.
- A program of the owner's account can write into the memory of the tray helper and use its right to values. It is a deliberate attack, the same class the spec already does not promise to stop.

**Parts.**
1. The service, the vault in `%ProgramData%`, the pipe and the client in `blindfold mcp` and the commands, `run` and `http`, Hello approvals, the installer.
2. The tray helper and the window: the dialogs, `ask_owner`, `app_fill`, a code from mail into a window.
3. The browser: `web_fill`, `web_capture`, a code from mail into a page. Windows has no Apple Events, so the tab's address needs its own way (an extension or the DevTools protocol), decided separately.

## What is protected and what is not

Checked on this Mac:
- The vault key is in the Keychain. `security` from the shell and another build of blindfold did not get the value: macOS waited for the owner's consent (`blindfold selftest-keychain`).
- Grants live inside the encrypted file. Without the key they cannot be forged, and the commands that give them take Touch ID.
- Test answers in place of Touch ID work only with a key from a file. A vault whose key is in the Keychain does not accept them.
- A grant for a command names the environment variables. A value aimed at another variable (for example `NODE_OPTIONS`, which makes a program load code) is not put in: there is a test for it.

Not protected:
- A session with a terminal under the same user that acts to do harm on purpose can plant its own code in the working folder of an approved command (for example npm settings) and get the value from the environment. Blindfold protects against accidental exposure and against acts beyond what was allowed, not against such a process.
- A value entered into a page field can be read by the session with its own browser tools.
- A program that prints a secret in a transformed form (other than base64, hex or URL) is not caught by the cleaning. That is why a grant is given for an exact command.
- The log is an ordinary file; it can be appended to from the shell.
- After every new build macOS asks once for the password for blindfold's access to the key.

## Connecting to the Claude Code app

The MCP server is connected at user level, so every session of the app sees it, in any repository:

```bash
claude mcp add --scope user blindfold -- ~/.cargo/bin/blindfold mcp
```

Sessions learn about Blindfold from the server's instructions. For sessions to take Blindfold's grants as the owner's, a rule is added to `~/.claude/CLAUDE.md` (its text is in the README).

Filling a field works in two ways:
- **Into the focused field** (`method: "paste"`): the session clicks the field, Blindfold checks the tab's address and pastes the value through the clipboard, then puts the clipboard back. Checked in the real Chrome on this Mac. The paste goes by key code: with a non-Latin keyboard layout a paste «by the letter V» did not work.
- **By selector** (the default): needs the Chrome setting View → Developer → Allow JavaScript from Apple Events. It lets any program macOS allowed to control Chrome run scripts on pages; whether to switch it on is the owner's decision. On this Mac it is off, so this way is not checked live.

## Approaches

1. **An MCP server on the owner's machine that delivers the values itself (chosen).** It works with how sessions are set up now: Claude in Chrome in the owner's real Chrome, the terminal, `gh`, the services' CLIs.
2. A separate browser driven by Blindfold (CDP). It knows the page more exactly and works in frames, but it has none of the owner's sign-ins, and a sign-in to Polar from an outside browser did not pass. Put off as a second variant of the «page» destination.
3. A Chrome extension. More reliable than filling through Apple Events, but it needs the extension installed and updated. Put off.

## Put off

- Checking a message's signature (DKIM): at present the sender is taken from the address in the message.
- Approval from the phone: at present it takes Touch ID on the Mac.
- Signing the program with a permanent certificate: without it macOS asks once after every new build for the password for blindfold's access to the key.
- Fields in another site's frames by selector: only the paste way works.

## Step-by-step check

Preparation: `cd ~/Sources/blindfold/blindfold && cargo install --path .`

| # | Action | Expected result |
|---|---|---|
| 1 | `cargo test` | 38 unit tests and 12 end-to-end tests pass |
| 2 | `blindfold doctor --touch`, touch the sensor | «Confirmation received: yes»; the number of Chrome tabs is shown |
| 3 | `blindfold selftest-keychain`, do not type the password in the window | «did not get the value» |
| 4 | `blindfold init` | «Vault created», the key is in the Keychain |
| 5 | Connect the MCP server with the command from «Connecting to the Claude Code app», open a new session in the app | The session has the `mcp__blindfold__*` tools |
| 5a | `blindfold find-keys ~/.acme ~/Downloads` (and other folders where keys lie) | A list of files with variable names and move commands; no values on the screen |
| 5b | Run the suggested `import-env` and `import-file` commands, correcting the section and name | «Records moved» or «Saved»; `blindfold list` shows the records, the files are in place |
| 6 | `blindfold set hubspot/personal-access-key --label "HubSpot developer key"`, paste the key from the HubSpot page (Development → Keys → Personal Access Key) | «Saved», the value is not shown on the screen |
| 7 | `blindfold set hubspot/account-id --visible --label "Developer account number"` | «Saved» |
| 8 | Remove the saved account from the CLI: `npx -y --package=@hubspot/cli@latest hs account remove` | `~/.hscli/config.yml` no longer holds the key; `hs project upload` without Blindfold asks to sign in |
| 9 | In the HubSpot session write: «the key is in Blindfold, ask for a grant and upload the app yourself» | The session calls `request_grant` and reports the request's number |
| 10 | `blindfold approve`, read the command shown, Touch ID | «Approved: 1»; the description has the command `npx … hs project upload --use-env` and two `HUBSPOT_…` variables |
| 11 | Write «approved» to the session | The session calls `run`, the app is uploaded, the key is not in the answer |
| 12 | In any session ask to run another command with this key | The Blindfold dialog with the exact command; «Deny»: the command does not run |
| 13 | `blindfold import-env ~/Downloads/<file with production secrets> --section acme-prod` | A list of references without values; the file is in place |
| 14 | `blindfold log` | A line for every call, without values |
| 15 | `blindfold ui` | The Blindfold page with five tabs opens in the browser; an icon appears in the menu bar |
| 16 | In a new session ask to run a command with a key without a grant, with the owner away from the keyboard for 5 minutes or the dialog missed | «1» appears next to the icon; the «Waiting for you» tab has a card with the command, the variables and the session's explanation |
| 17 | Press «Once» on the card, Touch ID | The card goes away, the Grants tab has a new line, the Log has an «approve» entry |
| 18 | The icon's menu → «Hide the icon»; then the window's Settings → the checkbox «Icon in the menu bar» | The icon disappears and comes back |
| 19 | `blindfold autostart on`, log out and log in | The icon is in place without a manual start |

A secret onto a server and into CI, after step 6 (needs real keys and Touch ID):

| # | Action | Expected result |
|---|---|---|
| 20 | Ask a session: «put bf://hubspot/personal-access-key into the secret BLINDFOLD_PROBE of the repository owner/repo» | A request in the queue: the command `gh secret set BLINDFOLD_PROBE -R owner/repo`, «standard input ← hubspot/personal-access-key» |
| 21 | `blindfold approve`, Touch ID, tell the session «approved» | `gh secret list -R owner/repo` shows `BLINDFOLD_PROBE`; the session's answer has no value |
| 22 | Delete the probe secret: `gh secret delete BLINDFOLD_PROBE -R owner/repo` | The secret is gone |
| 23 | Put `recipes/env-upsert.sh` on the server as `/usr/local/bin/env-upsert`, ask a session to add one probe line to a copy of the environment file | The request shows the text `NAME={{bf://…}}`; after approval the copy has the new line, the others are in place, a `.bak` lies next to it |

A code from mail (needs an app password for the mailbox and Touch ID):

| # | Action | Expected result |
|---|---|---|
| 24 | In the Blindfold window: Records → Mailbox, enter the address and the app password, «Check the sign-in and save» | «Mailbox … is connected, the sign-in is checked»; the list has a record of kind «mailbox, hidden from the model» |
| 25 | `blindfold doctor --mail mail/main`, Touch ID | «Signed in to mailbox … Messages in folder INBOX: N» |
| 26 | On a site that signs in with a code from mail, request the code, click the code field and ask the session: «take the code from mail through Blindfold» | A request in the queue: «Mail from <domain>», the site, the mailbox |
| 27 | Approve in the window, tell the session «approved» | The code appeared in the field; the session's answer has neither the code nor the message's subject; the message in the mailbox is still unread |
| 28 | Ask the session to enter the same code on another site | A refusal, a new request in the queue |

An application window (needs an unlocked screen, a test build on its sign-in screen, and steps 24–25):

| # | Action | Expected result |
|---|---|---|
| 29 | `blindfold grant --refs mail/main --mail-from <the domain of the app's mail> --app "Acme *"`, Touch ID | «Granted»; the description says «a code into the focused field of the window of application Acme *» |
| 30 | In a session with a test build on its sign-in screen: «sign in to the build yourself, take the code through Blindfold» | The session types the mail address, requests the code, clicks the code field and calls `mail_code` with `app`; the code appears in the field; the session's answer has no code |
| 31 | Ask a session to paste a value into the Claude window, a Chrome window and Terminal | Three refusals: about Chrome, about `web_fill`, about `run`; no requests in the queue |
| 32 | Call `mail_code` with `app` when another application is in front | The refusal «the window in front is application …», nothing is pasted |

Adding in the window (`blindfold ui`, the Records tab):

| # | Action | Expected result |
|---|---|---|
| 33 | «Mailbox»: enter a Gmail address and a wrong password, «Check the sign-in and save» | A red line «The mail server did not accept the mailbox name and password…» under the fields; the address stays in the form; the list of records has no mailbox |
| 34 | Enter the app password, «Check the sign-in and save» | A green line «Mailbox … is connected, the sign-in is checked»; a record `bf://mail/main` of kind «mailbox, hidden from the model»; if such a mailbox already existed, Touch ID first |
| 35 | «Key or password»: service `HubSpot`, what it is `API key`, paste a value, «Save» | Under the fields «Sessions will see the name bf://hubspot/api-key»; after saving the record is in the list, the value is shown nowhere |
| 36 | «Find keys in a folder» → «Home folder» | A list of files with keys without values; if macOS asked about access to a folder and was refused, the folder is named in a line «Folder … did not open» |
| 37 | Press «Move» at one file | «Moved: bf://…. The file stays in place»; the file on disk is unchanged |
| 38 | Give a grant for `hubspot/*`, then add a key `hubspot/second` | Touch ID before saving: this grant already opens the record to sessions |

The language of the window (`blindfold ui`, the Settings tab):

| # | Action | Expected result |
|---|---|---|
| 39 | Settings → Language → the second language in the list | The whole page changes at once: tabs, buttons, the lines of grants and requests; dates are written the way of that language |
| 40 | Open the menu of the menu bar icon | The menu is in the chosen language within two seconds |
| 41 | Ask a session for something that has no grant while you are at the keyboard | The approval dialog is in the chosen language, with three buttons; the first one denies |
| 42 | Approve it | The Touch ID prompt gives the reason in the language of macOS, not of the window |
| 43 | Records → «Mailbox» with a wrong password | The refusal under the fields is in the chosen language |
| 44 | In the session, read what Blindfold answered while the window was in the second language | English: «the owner has not granted this, request … is queued» |
| 45 | Settings → Language → «As in macOS» | The page takes the first language of the system's list that Blindfold has |

A copy of the vault (`blindfold ui`, the Settings tab):

| # | Action | Expected result |
|---|---|---|
| 46 | Open the window before any copy is set up | A line at the top of every tab: the records exist only on this Mac |
| 47 | Settings → «Copy of the vault»: enter a folder in a cloud drive, «Set up the copy», Touch ID | A dialog of Blindfold shows the recovery code in a field; the page shows nothing of it |
| 48 | Save the code in a password manager, press the dialog's button | The page shows the folder, the code's name and the time of the last copy; a `blindfold-copy-….bfc` file is in the folder; the line at the top is gone |
| 49 | Add a record on the Records tab | A second copy file appears within seconds |
| 50 | Run a command under a grant twice | No new copy file |
| 51 | Make the folder unavailable (eject the disk, sign out of the drive), add a record | The record is saved; the line at the top says the copy is behind; Settings says why |
| 52 | On another Mac or another user account without a vault: `blindfold restore <the newest copy>`, type the code | «The vault is restored: records N, grants M»; `blindfold list` shows the records |
| 53 | There, run a command a restored grant covers | It runs; the value is in no answer |
| 54 | `blindfold restore` on the Mac that already has the vault | Refused: a restore does not replace a vault |

Asking the owner and reading a request:

| # | Action | Expected result |
|---|---|---|
| 55 | Ask a session to ask you, through Blindfold, for the company's email address as a value that is not secret | The dialog shows what you type; the line above the field says that Claude sessions will see the value; `list` in the session shows the address |
| 56 | Ask a session to ask you for an API key | The dialog hides what you type and says that only Blindfold will see the value; `list` shows the record without a value |
| 57 | Records → «Key or password», paste a value, press «Show», then «Hide» | The value appears and hides again; «Save» saves it as before |
| 58 | Ask a session for something that has no grant and open «Waiting for you» | The request opens with «A session wants to …»: which value goes where; the exact command or site is the first line under it; a command pattern with «*» or «**» has a line that explains it |
| 69 | Records: no first name in the vault. Ask a new session to ask you for your first name through Blindfold | One dialog; the name is typed in the open; the text above the field says which service it is for and why |
| 70 | Ask a new session for an API key of a service you have no account with, and do not say how to get it | The session asks for a grant and signs up itself; it does not ask you to sign up, to think up an address or to paste the key |
| 71 | Ask for the same first name for another service | The session takes the record from `list`; no dialog |

Other operating systems:

| # | Action | Expected result |
|---|---|---|
| 59 | The pull request's CI | `macos-latest` and `windows-latest` are green: format, clippy, tests |
| 60 | On the Mac: `cargo test`, then `blindfold doctor` from this build | The same number of passed tests as on `main`; `doctor` says what it said before |
| 61 | `cargo test --lib -- holder proof` | Passes: a session's request waits in the queue; an approval without a signature, with a stranger's key or with a signature over another operation is refused; the owner's signature approves; the command gets the value and its answer has `[bf://…]` instead; a challenge serves one operation |

Windows, the test service (CI does this on every pull request, as an administrator):

| # | Action | Expected result |
|---|---|---|
| 61a | `BLINDFOLD_SERVICE_TEST=1 cargo test --test windows_service -- --nocapture` as an administrator | Passes and prints each stage: the folder's access list; `cmd /c whoami` run through the service prints this account, not `nt authority\system`, and `[bf://svc/token]` instead of the value; a command that outlives its 3-second limit is stopped with its child; a `.cmd` file is refused; another instance of the pipe cannot be made; a pipe served by an ordinary program is refused before anything is sent; `blindfold set`, `pending` and `approve` work through the service with the test key; `blindfold service install` without a key stops at Windows Hello, which the runner does not have. The service `BlindfoldTestCI` is removed at the end |

Windows with a real Windows Hello (Windows 11 with a PIN, face or finger; under an ordinary account and under an administrator one). Preparation: the artifact `blindfold-windows` of the pull request's last CI run holds `blindfold.exe` and `windows-live-check.ps1`; unpack both into one folder and run the script in PowerShell of the owner's account, not as an administrator. It walks steps 62–66 by itself, says before each Windows Hello or UAC window what to do, installs the test service `BlindfoldTestHello` with a made-up value, and writes `blindfold-check.txt`. After a restart, `-AfterRestart` checks step 68; `-Uninstall` removes the service. Step 67 belongs to part 2 (the tray helper).

| # | Action | Expected result |
|---|---|---|
| 62 | From the owner's account: `blindfold service install` | One Windows Hello confirmation, then one administrator confirmation; the service `Blindfold` is running; `%ProgramData%\Blindfold` does not open from the owner's account |
| 63 | In PowerShell of the owner's account: read the Credential Manager and try to decrypt the vault file | Neither gives the key: there is no item, and the file does not open |
| 64 | In PowerShell of the owner's account: take a memory dump of the service process (`rundll32 comsvcs.dll, MiniDump`) | Refused for lack of rights |
| 65 | A session asks for a grant to run a command with a key; approve it with `blindfold approve` | Windows Hello asks for the PIN, face or finger; after it the grant is in force; the command runs and gets the value, the session's answer has no value |
| 66 | The same request, and cancel the Hello window | The grant is not given |
| 67 | A program of the owner's account outside `Program Files` asks the service for a value to paste | Refused |
| 68 | Restart Windows, start a session without signing in to Blindfold anywhere | The session works with the grants already given, nobody is asked |

What has already been checked in development:

- Windows, 2026-12-11, on a Windows Server 2025 machine on Azure (no TPM, no Windows Hello) with the CI build: a test service installed and started; a request through `blindfold mcp` went to the queue, `blindfold pending` showed it, `blindfold approve --days 1` approved it with the test key, and the command got the value with `[bf://svc/token]` in its answer. After a restart of Windows the service was running by itself and the same command ran with the grant already given, nobody asked (step 68). The Credential Manager had nothing of Blindfold. Found there: a clean Windows has no Visual C++ runtime, and the program did not start until the runtime went inside it. Steps 63 and 64 on the same machine, with the owner's account under a basic-user token (`runas /trustlevel:0x20000`: the same account, the Administrators group deny-only, as an owner without administrator rights has): listing the service's folder and reading the key file were refused, opening the service's process to read its memory was refused (error 5), a memory dump was not made, and the service still served the account. The same checks with the full administrator token got the folder, the key file and the process: the limit «What it does not close» names. Not checked: a real Windows Hello key and signature (steps 62, 65, 66): the machine is Windows Server without a TPM, and Windows Hello is not offered there (`KeyCredentialManager.IsSupportedAsync` is false). The Hello services are installed on it, but with the policy that allows Hello without a security device, Settings still offered only a password: Windows Server does not set up a Windows Hello PIN for a local account. The policy was removed after the try. A real Hello signature needs Windows 10 or 11.

- The kind of a value without a default, 2026-12-26, in test mode: `ask_owner` without `kind` was refused, the owner was not asked and no record appeared; with the default put back the end-to-end test fails. Not checked: steps 69–71, how a real session follows the new order.

- Asking the owner and reading a request were passed in test mode: `ask_owner` with `kind: visible` stored the value visible to sessions, `personal` stored it hidden, an unknown kind was refused (end-to-end test); on the page with a test vault «Show» opened the pasted value and «Hide» closed it (step 57), and three requests (a command, a site, a sign-up) opened with their plain sentence (step 58). Not checked: the open typing of the real macOS dialog (step 55).

- Steps 1–3 were passed, the owner confirmed Touch ID.
- Steps 9–11 were passed on a stand-in CLI: a real Claude Code session in auto mode found Blindfold by itself, got «request queued» without a grant and reported it, and ran the upload after approval. The key is neither in the transcript nor in the log. It was a command-line session, not one from the app.
- Filling the focused field was passed in the real Chrome on a local page: the page got the value, the model's answer does not have it, the clipboard was put back.
- The window was passed in test mode with demo data: the page was opened in the browser, the «Once» button approved a request, the counters and the icon updated. The menu bar icon is created and shows the number of requests (read through macOS accessibility), but on this Mac the program Thaw moves new icons into the hidden part of the menu bar: the agent could not see it with its own eyes; the owner moves the icon into the visible part in Thaw's settings.
- Adding in the window was passed on the real page with a test vault and a stand-in mail server (steps 33–35, 37 and a search in a named folder): the refusal on a wrong password with the address kept, connecting a mailbox, a key, moving a file and an environment file, and the «Checking the sign-in…» state on a server that answers slowly. The end-to-end test `the_window_adds_a_mailbox_a_key_and_key_files_without_a_terminal` fails if the sign-in check, the tie between a move and the search, or Touch ID for a covered record is removed. Not checked: the real Gmail through the form, a search in the real home folder, and macOS's question about access to Downloads.
- A secret onto a server and into CI was passed in test mode: a stand-in `gh` got the value from standard input, `recipes/env-upsert.sh` replaced three lines in a local file and kept the others, a local server got a Coolify-shaped request with the key and the value. No value reached the answers or the log. A text with one more line did not pass. The real `gh` was checked without writing: `gh secret set … --no-store` got the value from Blindfold on standard input and returned it encrypted; the answer has no value, nothing was saved to GitHub. Writing to the real GitHub, to a server and to Coolify is not checked; whether a call with `ssh` passes Claude Code's automatic check is unknown: on 02.12 and before it refused reading production over SSH from a session.
- A code from mail was passed in test mode on a local mail server: a fresh code from the right sender was entered into the field; an old message and a message from a look-alike domain were not used; another site and another sender were refused; a link was opened only on the named site; neither the code, nor the subject, nor the link, nor the password reached the answers or the log; the mailbox was opened read-only. The mailbox record was refused in `run`, `http` and `web_fill` even with a grant given. Three controls of the tests: without the freshness filter, without the sender comparison and without the ban on the mailbox record the test fails. On 04.12.2026 the owner's real Gmail mailbox was signed in to (`blindfold doctor --mail`), and a real search for a fresh message ran and answered that there was none. A code from a real message on a real site is not checked.
- An application window was passed in test mode on a stand-in desktop: a code from mail was pasted into the window of the named build; under the pattern `Acme *` a build with another number fitted too; with another application in front nothing was pasted and the mailbox was not opened; an application outside the grant made a new request; `Claude`, a browser and a terminal were refused in the call and in the grant, and under a pattern grant by the name of the window in front. Two controls of the test: without the comparison of the front window and with `Claude` allowed the test fails. On 04.12.2026 the real path ran up to the paste: with Claude in front the call was refused and the mailbox was not opened; with a real build window in front Blindfold signed in to the real mailbox, found no fresh message and pasted nothing. The paste into a real window itself is not checked.
- The search for files with keys was passed in test mode on made-up files: an environment file and a file with one value were found; a file in `node_modules`, a file without a fitting name and a file of several words were passed over; values were not printed; a moved value works in a command under a grant. The owner's real folders were not searched.
- A real Claude Code session (auto mode, started from the command line, a test vault) got one assignment of two jobs: put two keys into an environment file and enter a code from mail on a page. It found the tools by itself, asked for both grants at once and told the owner the requests' numbers; after approval it repeated both calls: two lines in the file were replaced and added, the others stayed, the code from mail was in the page's field. Neither the keys nor the code are in its transcript or in the log; the automatic check refused none of its calls. The mail server and the page were local stand-ins.

What cannot be checked without the owner: steps 6–19 need his keys and Touch ID. Step 11 changes the app in HubSpot. Filling by selector in the real Chrome is not checked: the Chrome setting is off.
