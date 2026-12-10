# Blindfold: rules for agents

Blindfold lets Claude Code sessions use keys, passwords and form data without seeing them.

- What it is and how to install it: [README.md](README.md).
- How it is built, where its limits are, the step-by-step check: [docs/spec.md](docs/spec.md).
- How work goes, the test vault, what must not break, where things are: [CONTRIBUTING.md](CONTRIBUTING.md). Read it before changing anything.

## Language

**Everything in the repository and on GitHub is in English** (owner, 2026-12-05): code, identifiers, comments, file names, texts the program shows, documents, commit messages, pull request titles and descriptions, issues and comments on them.

- **Another language lives only in its file in `locales/`**: `locales/ru.json` is the Russian text of the interface. No other file holds Cyrillic, and a test fails if one does. A word of another language that the code needs (a word to look for in a mail message) is written as character codes, as in `src/mail.rs`.
- **A text the owner reads is written in English in the code and translated in every file of `locales/`** in the same pull request. What a session receives and what the commands print stays English.
- **Talk to the person in the language they write in.** The rule is about what is stored, not about the conversation.
- **File names take a hyphen «-»**, never a dash.

## Work

- A task is an [issue](https://github.com/rbaranov/blindfold/issues). A branch off `main`, a pull request into `main`, the owner merges. Never merge yourself and never push to `main`.
- A noticeable change comes with a section in `docs/spec.md` and steps in its step-by-step check.
- Never develop on a real vault: `BLINDFOLD_HOME` and `BLINDFOLD_KEY_FILE` set a test one.
- The rules under «What must not break» in `CONTRIBUTING.md` are the point of the project. A change that weakens one needs the owner's separate decision.
