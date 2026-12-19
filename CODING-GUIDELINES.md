# Coding guidelines

One set of rules for every repository of Nokor IM and Veasna Messenger: nokor, nokor-server,
infra, nokor-game-phum, veasna-core, veasna-relay, veasna-desktop, veasna-android and veasna-ios.
They are for people and for every coding agent (Claude Code, Codex, ZCode, Antigravity, Cursor,
Copilot, Gemini and others). The same file sits in each repository; change it in all of them
together.

This file covers **how code is written**. Each repository's `AGENTS.md` (or `CLAUDE.md`) covers
its process: spec, versions, commands and CI. Where the two disagree, the repository's own file
wins for that repository, and the pull request says so.

Read the checklist before you open a pull request.

## The checklist

| # | Check | How to tell |
|---|-------|-------------|
| 1 | The change fits its place | No new code in a file over 3,000 lines; a new feature gets its own module |
| 2 | Functions stay short | A new function fits on a screen (about 80 lines); never over 150 |
| 3 | No error is dropped silently | Every ignored result has a comment saying why, or a log line |
| 4 | No crash on outside data | No `unwrap`, `expect`, `!!`, `try!`, `as!` or `!` on network, disk or user data |
| 5 | Formatter and linter are clean on what you touched | No new clippy, vet, lint or type warning |
| 6 | Nothing else was reformatted | The diff shows only lines the change needs |
| 7 | Tests come with the change | A test for each new rule; a settle test for any sync path |
| 8 | Nothing older breaks | No protocol bump, no removed field or call, older apps, agents and relays still work |
| 9 | Both messengers, every client | A P2P feature exists in Nokor IM and Veasna Messenger; every client in the matrix is named |
| 10 | The pull request is one topic and says what was not checked | One topic, under about 800 changed lines of code, "not run" written out |

## 1. Where code goes

- **Big files don't grow.** Some files are already far too large (in nokor: `core/src/api.rs`
  over 15,000 lines, `core/src/db.rs` over 10,000, `core/src/agent.rs` over 7,000, the desktop
  `src-tauri/src/lib.rs` near 6,000, `packages/ui/src/api.ts` over 3,000). Don't add to them.
  Put a new feature in its own module, the way `core/src/api/group_admins.rs` and
  `core/src/api/pins_sync.rs` do, and leave one line in the big file that calls into it.
- **Moving code is a change of its own.** When you split a big file, do it in a pull request
  that only moves code: no behaviour change, the tests unchanged and green.
- **A screen file stays under about 800 lines.** Split a long screen into components (Compose
  `@Composable` functions, SwiftUI views, Solid components) in the same folder.
- **Logic lives in the core.** Apps and the UI call the core (`imcloud-core`, `veasna-core`);
  they don't build envelopes, do crypto, talk to relays or decide sync. If a call is missing,
  add it to the core first.
- **One name for one thing.** Before you add a helper, search for one that exists (`git grep`).
  Don't add a second copy of a function that differs by one argument; give the first one the
  argument.

## 2. Functions and types

- A new function fits on one screen (about 80 lines). Past 150 lines, split it. A long `match`
  or `switch` that dispatches is fine if each arm calls a function.
- More than 7 arguments means a struct. Don't add `#[allow(clippy::too_many_arguments)]` to new
  code: pass a small options struct instead.
- A complex type (`Vec<(String, Vec<(i64, String)>)>`) gets a name: a `struct` or a `type` alias.
- Prefer early returns (`let ... else`, guard clauses) to deep nesting. Collapse `if` inside
  `if` when clippy says so.
- No `#[allow(dead_code)]` or unused functions in new code. Delete what nothing calls.
- Name things by what they mean to the user or the protocol (`group_removed`, `pin_for_me`), not
  by how they are built (`handle2`, `do_stuff_new`).

## 3. Errors

- **Never drop an error without a reason.** These hide failures:
  Rust `let _ = db.write(...)` and `.ok();`, Go `_ = x.Do()`, Swift `try?`, Kotlin
  `catch (e: Exception) {}`, TypeScript `.catch(() => {})` and an empty `catch {}`.
  Use them only when the failure truly does not matter, and say why in a short comment on the
  same line. When it might matter, log it (core: `dlog!`) or return it.
- **Outside data never crashes the app.** No `unwrap()`, `expect()`, `!!`, `try!`, `as!` or a
  TypeScript `!` on anything that came from the network, disk, the database, a file, or the user.
  `unwrap` is fine in tests, and on a value the line above just checked, with a comment.
- **Errors say what the user can do.** The text shown to a person is short and plain ("No
  connection to the server", "You left this group."). Detail goes to the log.
- Use the error type of the crate or package you are in (`CoreError` in nokor core, the crate's
  error enum in veasna-core). Don't invent a new one per module.

## 4. Concurrency and the database

- Never hold the database lock (or any `Mutex`) across a call that may take it again, across an
  `.await`, or across network I/O. Take the lock in its own block, copy what you need, let go.
- Background loops have a budget: a sleep, a back-off on failure, and a way to stop. No loop
  wakes itself up without a timer or an event.
- A migration only adds (tables, columns with defaults), is safe to run twice, and stamps its
  version last. Never renumber or edit a released migration.

## 5. Sync, delivery and relays

These rules have cost real CPU, battery and relay storage before. Every change to sync,
presence, delivery, drafts, status, agent lists or relay mailboxes follows them, and the pull
request names the loop the change could form:

- Receiving a record is not a change. Re-send or wake delivery only when this device's own state
  changed.
- Every "the other side lacks X, send it again" has a budget: once per X per window.
- Nothing answers a note with a note that could be answered again (no echo between devices,
  agents and relays).
- Failures keep their back-off; nothing re-dirties around it.
- Multi-route sending keeps the relays' anti-flood protection: no fan-out of one message to every
  route, no hint re-sent to every contact on a timer.
- The pull request carries a settle test: devices that start out disagreeing end in agreement,
  and a counter shows the sends stop.

Nokor: `docs/SYNC-LOOPS.md` has the details and the past incidents.

## 6. Compatibility and the wire

- **Only the owner bumps the protocol**, at a release. A new call, field or payload is gated on
  the next protocol (nokor: `NEXT_PROTOCOL`) and noted as "protocol: next".
- A new field is optional, ignored when unknown, and travels alone. Never add a value to a closed
  enum that older apps check (for example nokor's `EnvelopeKind`); use a new optional body field.
- Anything that would stop older apps, agents, servers or relays from working (a removed or
  renamed field or call, changed crypto or meaning, a raised minimum protocol, an iroh change the
  relays can't speak) is **not merged**: raise it with the owner first.
- veasna-core `PROTOCOL.md` is the contract between the two messengers. A P2P wire change agrees
  there first.
- **P2P parity.** Every P2P feature exists in both Nokor IM and Veasna Messenger (the Mini LAN
  Agent is the exception for now). A feature built in one is switched off until the other has it
  or the contract is agreed.

## 7. Security

- No secrets in code, tests, logs, screenshots, pull requests or chat: keys, tokens, passwords,
  recovery words, plaintext of messages. Test keys are fixed patterns (`0x01 × 32`).
- Public repositories (the veasna-* ones) carry no private hostnames, internal IP addresses or
  personal paths.
- Never weaken a check to make something work: no skipped signature or certificate check, no
  "debug" bypass, no logging of keys.
- Decrypt on a copy and store nothing until every check has passed.

## 8. Style by language

Formatting is the formatter's job. Run it on the files you change, and don't hand-format.

- **Rust.** `cargo fmt` and `cargo clippy --all-targets -- -D warnings` where the repository is
  clean (veasna-core, veasna-relay, veasna-desktop). nokor `core/` and the nokor desktop crate are
  not formatted yet: **don't run `cargo fmt` on them** (it rewrites thousands of lines and breaks
  every open branch). Keep new lines under 110 characters there, and add no new clippy warning.
  Edition 2024 idioms (`let ... else`, `if let ... &&` chains) are welcome.
- **Go** (nokor-server). `gofmt`, `go vet ./...`. Handle every `err`. One handler per message
  type: don't grow the big `handle` switch with inline logic, call a function.
- **TypeScript and Solid** (nokor `packages/ui`, apps; veasna-desktop). `strict` stays on. No
  `any`, no `as any`, no `!` on values that can be missing. The build runs `tsc --noEmit`; it
  must pass. Components stay small; shared look comes from the design tokens, not inline styles.
- **Kotlin and Compose** (Android). No `!!` on anything from the core or the system. State lives
  in a view model or the core, not in a 1,000-line screen. Strings in resources.
- **Swift and SwiftUI** (iOS). No `try!` or `as!`. `try?` only with a comment. Views stay small;
  work goes through the core.
- **Python and shell** (infra, scripts). `set -euo pipefail` in shell; quote every variable.
  Python 3 standard library first; `python3 -I` for scripts that read untrusted files.

## 9. Comments and docs

- A comment says **why**, or which spec section a piece implements (`// PROTOCOL §4.8.9`,
  `// SPEC §6.2.10`). The code says what.
- Keep one line of history at most: the issue that asked for it (`nokor #285`). The full story
  goes in the pull request, not in the code.
- A public item gets one or two plain lines on what it is for.
- When behaviour changes, the spec changes in the same pull request (nokor `docs/spec/`,
  veasna-core `PROTOCOL.md`).

## 10. Tests

- Each new rule gets a test. Test rules as sequences: every arrival order, through the real
  function, and the invariant after each step.
- Tests live next to the code (`#[cfg(test)]`, `_test.go`, `*.test.ts`).
- A flaky test is fixed or quarantined with an issue, never retried until green.
- Before a long build, type-check and read each assertion through once.

## 11. Pull requests

- One topic. Under about 800 changed lines of code where you can (docs and tests don't count).
  A large feature lands as a series: rules, then actions, then screens, each switched off until
  the series is done.
- Fill in the repository's template: what changed, clients affected, protocol, compatibility,
  spec sections, tests run and **what was not run**.
- Squash merges only. **Never force-push or rewrite history** on `main` or on someone else's
  branch. When a stacked pull request's base is squash-merged, cut a new branch from `main` and
  cherry-pick your commits instead of rewriting the old one.
- Delete your branch after the merge.
- Don't bump product versions; add the repository's change note (nokor and nokor-server:
  `changes/` fragment; veasna-*: `CHANGELOG.md` Unreleased).
- Say which agent wrote or helped. A reviewer who didn't write it merges it.

## 12. When you are unsure

Ask in the issue or the pull request instead of guessing. Ask first for anything in §5 and §6.
When you get something wrong, write it down so the next agent doesn't repeat it (nokor:
`docs/LESSONS.md`).
