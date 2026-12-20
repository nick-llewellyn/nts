# Contributing

Contributions are welcome. This repository has an established set of
conventions, and changes are expected to conform to them — the rules
below are prescriptive, not a starting point for negotiation. Reading
this page end to end takes a few minutes and avoids almost every
avoidable round of review.

[DEVELOPMENT.md](DEVELOPMENT.md) is the authoritative reference for the
toolchain, the CI matrix, and the branch-protection configuration. This
page is the short path; where the two disagree, `DEVELOPMENT.md` wins.

## Prerequisites

- **Flutter ≥ 3.47.0** (Dart ≥ 3.13) on the `stable` channel — that is
  the constraint `pubspec.yaml` declares. CI runs the latest `stable`
  plus 3.47.9 (the latest patch of the floor line) as a second matrix
  leg.
- **`rustup` on your `PATH`.** Do not install or select a Rust
  toolchain manually — `rust/rust-toolchain.toml` pins the version and
  rustup resolves it automatically on the first build. See the
  README's [Prerequisites](README.md#prerequisites) for the install
  steps.
- **`cargo-tarpaulin`**
  (`cargo install cargo-tarpaulin --locked --version 0.35.2`, the
  version CI pins), only if your change touches `rust/**`.
- **`cargo-audit`** (`cargo install cargo-audit --locked`), only if
  your change touches `Cargo.toml` or `Cargo.lock` under `rust/` or
  `rust/fuzz/`.
- **`flutter_rust_bridge_codegen`** for changes to `rust/src/api/**`,
  `lib/src/ffi/**`, `rust/src/frb_generated.rs` or `tool/check_bindings.dart`.
  The check regenerates both Dart and Rust bindings, even when verifying
  existing output. The generator must match the `flutter_rust_bridge`
  pin in `pubspec.yaml` exactly;
  `tool/check_bindings.dart` refuses to run when the binary is missing
  or its version differs:

  ```bash
  cargo install flutter_rust_bridge_codegen --version "=2.13.0" --locked
  ```

  Never invoke it directly; the script wraps it and applies patch
  passes that bare codegen reverts.
- **The [GitHub CLI](https://cli.github.com) (`gh`)** is optional. The
  commands below use it because it is the shorter path; every step it
  performs can be done from the GitHub web UI instead.

Nothing else is required to build, test, or submit a change. In
particular, the issue-tracking services the maintainer runs — Beads,
Dolt, and Linear — are **not** contributor prerequisites: `.beads/` is
inert in a clone that has no `bd` installed, and no git hook or CI job
invokes any of the three. SonarCloud does run as a CI step, but it
probes for `SONAR_TOKEN` and skips itself when the secret is absent,
which is always the case for pull requests from a fork; it is not a
required check. Sections of `AGENTS.md` and `CLAUDE.md` that describe
those tools are maintainer workflow and carry a **`Maintainer-only`**
note under their heading — or, for the generated Beads block, just
above it; ignore them.

## One-time setup per clone

```bash
git config core.hooksPath tool/hooks
```

Git deliberately does not version `.git/hooks/`, so this opt-in has to
be re-run on every fresh clone. The hooks refuse commits and pushes on
`main` and `master`, and they are the only guard you can rely on: a
fork does not inherit the canonical repository's branch-protection
rule, so nothing remote-side stops a direct push to your fork's
`main`. Even against the canonical repository the rule covers `main`
only — `master` has no remote-side rule here.

Verify with `git config --get core.hooksPath`, which must print
`tool/hooks`.

## The change loop

Unless you have write access, fork the repository first and clone your
fork, so that `origin` is a remote you can push to. `main` is
protected; never commit to it directly — start every change by
branching:

```bash
git switch -c <type>/<short-slug>
# ... make edits, run the gates below ...
git push -u origin HEAD
gh pr create --fill   # or open the PR from the GitHub web UI
```

`<type>` is one of `feat`, `fix`, `refactor`, `chore`, `test`, or
`docs`, matching the commit-message convention. The PR title follows
`<type>: <imperative summary>`.

Pull requests are squash-merged; `main` keeps a linear history. Keep
each PR to a single coherent change — a refactor and a behaviour fix
belong in separate pull requests.

## Quality gates

New functionality and bug fixes are expected to add or update automated
tests covering the changed behaviour — Rust unit tests under
`rust/src/**` and/or Dart tests under `test/**` (and `example/test/**`
for example or CLI changes).

Run the gates relevant to your change before pushing. The full list,
with the conditions under which each applies, is in
[DEVELOPMENT.md](DEVELOPMENT.md#contribution-workflow); the common
subset is:

```bash
dart format --output=none --set-exit-if-changed .
dart analyze .
flutter test --coverage

# Any Dart change touching the public surface
(cd example && flutter pub get && flutter analyze && flutter test)

# Any change to rust/**
(cd rust && cargo build --locked && cargo test --lib --locked)
(cd rust && cargo clippy --lib --tests --locked -- -D warnings)
(cd rust && cargo tarpaulin --lib --locked --skip-clean \
            --out Lcov --output-dir coverage)

# Any change to rust/Cargo.toml or rust/Cargo.lock
(cd rust && cargo audit)

# Any change to rust/fuzz/Cargo.toml or rust/fuzz/Cargo.lock
(cd rust/fuzz && cargo audit)

# Changes to rust/src/api/**, lib/src/ffi/**, rust/src/frb_generated.rs
# or tool/check_bindings.dart
dart run tool/check_bindings.dart

# Any change to a Markdown file
dart run tool/check_doc_snippets.dart

# Any change to tool/hooks/**
sh -n tool/hooks/pre-commit tool/hooks/pre-merge-commit tool/hooks/pre-push
sh tool/hooks/test_hooks.sh
```

`.github/pull_request_template.md` carries the canonical checklist.
Tick the boxes you actually ran; do not blanket-check the rest.

## What CI requires

Eight status checks gate the merge: `Detect changed paths`,
`Dart tests gate`, `Verify FRB bindings are in sync`, `Rust build +
tests + coverage`, `Hooks shell-syntax check`, `Hooks behaviour
check`, `Android KGP gate matrix`, and `Dependency review`.
A root README edit still runs the workflow, but the heavy jobs skip
and count as passing. Markdown under `example/` also triggers the Dart
matrix. See [path filters](DEVELOPMENT.md#filter-driven-gating).

Approvals are not required — green CI is the gate. Two further
conditions apply before the merge button unblocks, and both are on the
author:

- **The branch must be up to date with `main`.** If `main` advances
  while your pull request is open, rebase onto it and force-push your
  branch. This catches semantic conflicts that a green CI run against
  a stale base would miss.
- **Every review conversation must be resolved.** That includes
  automated review comments. Reply to each one, then mark the thread
  resolved.

Contributors holding write access self-merge their own pull requests
once those conditions hold; that is the expected default. A pull
request from a fork carries no merge access, so a maintainer performs
the merge — resolve your threads and rebase first, or the merge stays
blocked for them too.

## Code conventions

- **Dart** — single-quoted string literals (`prefer_single_quotes` is
  enforced), dartdoc on every public member (`public_member_api_docs`
  is enforced by the analyzer), 80-column lines.
- **Rust** — no new `#[allow(...)]` in hand-written code. Local
  suppressions use `#[expect(lint, reason = "...")]`; see
  [Lint suppression policy](DEVELOPMENT.md#lint-suppression-policy).
- **Secret material** — AEAD keys, NTS cookies, TLS exporter output,
  and custom root bytes are subject to the zeroization rules in
  `AGENTS.md` ("Security: Zeroization"). Read that section before
  touching anything under `rust/src/nts/`.
- **Generated bindings** — never hand-edit `lib/src/ffi/**` or
  `rust/src/frb_generated.rs`. Change the Rust API and regenerate with
  `dart run tool/check_bindings.dart`, committing the result.

## Changelog and versioning

Add an entry to `CHANGELOG.md` under the next intended release header
(e.g. `## 9.2`). Do **not** create an `## Unreleased` section.

Cite the pull request, linked in full — for example
`([#328](https://github.com/nick-llewellyn/nts/pull/328))` — rather
than a bare `#328`, which pub.dev does not auto-link. Cite the issue
instead when the entry is better explained by the report than by the
change. The same applies to `README.md`, `example/example.md`, and
dartdoc on public API.

Do **not** bump the `version:` field in `pubspec.yaml` or the
`version = ` field in `rust/Cargo.toml`. This project bumps versions
only in a dedicated release commit; a bump in a feature PR will be
reverted. The full policy is in `AGENTS.md` under "Versioning &
Release Policy".

## Reporting bugs and security issues

Functional bugs and feature requests belong in
[GitHub issues](https://github.com/nick-llewellyn/nts/issues).

Do **not** report security vulnerabilities publicly. Use the process in
[SECURITY.md](SECURITY.md) — private vulnerability reporting or email.

## Licence

Contributions are accepted under the repository's MIT
[LICENSE](LICENSE).
