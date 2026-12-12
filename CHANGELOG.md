# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [15.1.15] - 2026-12-13

### Added

- `FreeBSD::Privsep` (#8): privilege-separated process graphs with typed RPC,
  declared with `process` / `serves` / `talks_to` in `FreeBSD::Sandbox.define`.
- `FreeBSD::Jail` (`require "freebsd/jail"`): jail management on libjail(3).
  `Jail.create` / `.find` / `.all` / `.set`, `Jail::Handle` (`#get`, `#[]`,
  `#to_h`, `#update`, `#remove` and typed helpers), and the kernel parameter
  catalogue (`Jail.params`, `Jail.describe`). Unknown names and bad values
  are rejected before any syscall. Kernel errors carry the kernel's message.
- `Jail::Handle#spawn` / `#run` / `#fork` / `#attach!` (and `Jail.attach!`): run
  commands or Crystal blocks inside a jail via `Capsicum.pdfork`, with
  `Process.run`-style args, env, chdir and stdio redirection. Failures while
  entering the jail or executing the command are raised in the parent
  (`ExecError`, `NotFoundError`, …).
- DSL for declaring jails (`Jail.create "name" do … end`, `Jail.spec`,
  `Jail.update`, `Handle#update { … }`) with typed directives (`path`,
  `hostname`, `ip4`, `allow`, `deny`, `children max:`, …) and a `param`
  escape hatch.
- Jail descriptors (FreeBSD 15): `Jail.open`, `Jail.create(..., descriptor: true
  / owning: true)`, `Jail::Descriptor`. Handles with a descriptor route every
  operation through it. `Jail.with` scopes an ephemeral jail to a block via an
  owning descriptor.
- `jail` directive for `FreeBSD::Sandbox.define` (main and privsep `process`
  blocks): a process enters its own ephemeral jail (or joins an existing one)
  after its resources are open and before hardening, privilege drop and
  `cap_enter`. Backed by `Jail.enter`.

## [15.1.12] - 2026-10-11

### Changed

- Bumped the `ameba` dev dependency from `~> 1.6.0` to `~> 1.7.0`.

### Fixed

- Resolved new `ameba` 1.7.0 lint findings: added spacing around macro
  expressions (`Lint/WhitespaceAroundMacroExpression`) across the `casper`
  bindings, removed redundant `nil` returns in `Capsicum::Directory`
  (`Style/RedundantNilInControlExpression`), switched a multi-line curly
  block to `do`/`end` in a spec (`Style/MultilineCurlyBlock`), dropped an
  unused `rescue` variable in a sandbox spec fixture
  (`Lint/UnusedRescueVariable`), and removed a now-unneeded
  `ameba:disable Metrics/CyclomaticComplexity` directive
  (`Lint/UnneededDisableDirective`).
