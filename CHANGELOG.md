# Changelog

All notable changes to this fork are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

> Note: upstream's `v2.0.0` / `v2.0.1` tags live on a separate `v2` branch
> and are not part of this fork's `main`. This fork continues from `v1.0.0`.

## [Unreleased]

### Security

- Merged upstream `v2.0.1` control-plane hardening on top of 1.1.0:
  - Every daemon runs as its own system user (`nft-listener`,
    `nft-watchdog`, `nft-reporter`, ...) instead of a shared `fw-admin`.
  - Per-service sudo grants to narrow wrappers only; daemons no longer get
    the whole `/usr/local/bin/fw` CLI as root. Human admins keep `sudo fw`
    through their normal sudo rights.
  - systemd units are sandboxed (`PrivateTmp`, `ProtectKernelModules`,
    `UMask=0077`, ...).
  - Transactional safe-apply and dynamic set updates with root-controlled
    locks; threat feed fails closed; durable rollback artifacts.
  - New `threatfeed_ips` and `geo_blocked_ips` drop sets.
  - The report image is rendered in a private runtime dir and handed to the
    Keybase user via ACLs.

### Removed

- `nft-threat-update.service` / `.timer` (the threat feed runs through
  `nft-firewall-threatfeed.service`).

## [1.1.0] - 2026-12-12

### Security

- The installer no longer leaves personal settings in the source checkout.
  Re-installs stage the live `/opt/nft-firewall/config/firewall.ini`, and the
  staged `config/firewall.ini` (Keybase team/user, LAN, VPN endpoint) is
  deleted after a successful install, so it only lives in `/opt`.
- Test fixtures and comments now use documentation addresses
  (`192.0.2.0/24`, `198.51.100.10`) and generic names instead of real
  host values.

### Changed

- The status report now runs weekly: `nft-daily-report.timer` fires every
  Friday at 08:00 instead of every morning. Keybase titles and the image
  header say "Weekly" when the report carries the weekly auto-block section.
- Exposed ports in the status report show a live status icon (🟢 listening,
  🔴 nothing listening, ⚪ unknown), checked with `ss`. The icon comes first
  on each line so it lines up in Keybase, and ports are listed online first,
  then offline, then unknown.
- Default port labels: VPN `32400` is labelled "Plex", and the configured
  `ssh_port` is labelled "SSH" when it is opened in `extra_ports`.

### Fixed

- Fixed Keybase messages arriving as one long line. The
  `nft-keybase-notify` wrapper used `sudo -iu`, whose login shell turns every
  newline into a line continuation; it now uses `sudo -u` with an explicit
  HOME/XDG/DBUS environment.
- Report image fixes: unlabelled ports show their real scope instead of
  "Unknown" (and no longer show the scope as the service name), each scope
  has its own colour, the scope dot is green/red for online/offline with the
  text in the normal colour, the weekly auto-block counts get their own
  panel, failing items (MISSING/ERROR/🔴) get red dots, a long DEGRADED
  reason stays inside the header, and empty space at the bottom is trimmed.
- The installer's VPN hostname resolution (step 7) now writes the resolved IP
  to the installed config; it used to update the checkout copy after it had
  already been installed.
- Port Manager prompt shows `[0-6]` when no torrent port is configured
  instead of always `[0-7]`.

### Tests

- Isolated the doctor tests from the host's real file ownership (the
  privilege-boundary check is stubbed) and the setup step 3 tests from the
  real `/var/lib`, `/var/log` and `/etc` runtime dirs.
- Added tests for port online/offline status and ordering, report image
  scope parsing, weekly/daily title, red status dots, installer config
  staging and cleanup, and the Keybase wrapper not using `sudo -i`.

## [1.0.0] - 2026-07-07

### Security

- Hardened geowhitelist lockdown mode. `geowhitelist_ips` no longer creates a
  blanket physical-interface accept rule. It now allows only explicit TCP
  services from whitelisted sources: SSH and configured web ingress on 80/443.
- Preserved default-drop behavior for all other non-LAN physical-interface
  traffic in lockdown mode.
- Added persisted ruleset checksum verification for watchdog-managed
  auto-repair. `watchdog-markers.json` now records the SHA-256 of
  `/etc/nftables.conf` after successful apply; a mismatch degrades health and
  prevents auto-repair from loading a drifted persisted ruleset.

### Fixed

- Changed the curl entrypoint to clone the public Git repository and run
  `setup.sh` from that checkout instead of fetching a second raw GitHub script.
  The installer now prints the checked-out commit and supports
  `NFT_FIREWALL_REF`, `NFT_FIREWALL_BRANCH`, and `NFT_FIREWALL_REPO_URL`.
- Added update-only installer mode with existing `firewall.ini` preservation,
  post-install validation, and no configuration wizard.
- Quieted update-only installer noise when `fw-admin` is already running
  services and when Keybase is not logged in.
- Fixed `fw doctor` false positives for source-restricted physical-interface
  80/443 rules, including LAN-only and geowhitelist-gated rules.
- Isolated doctor unit tests from the host's live ruleset so mocked interface
  names do not conflict with the deployed physical interface.
- Made Keybase listener polling configurable with bounded parsing to reduce
  journal/sudo noise without changing command authorization or firewall
  behavior.
- Removed Debian 13 bootstrap package assumptions that caused noisy or unsafe
  clean-host behavior: `wireguard-dkms` is no longer requested, and
  `openresolv` is no longer installed by default so `systemd-resolved` is not
  replaced.
- Optional Cosmos integration now simulates the generated nftables ruleset
  before any automatic apply. If required runtime interfaces such as `wg0` are
  missing, it reports the validation failure and skips automatic apply.
- Keybase wrapper pins its runtime dir after the inner sudo; listener
  `whoami` goes through the wrapper; identity check and channel provisioning
  are cached.
- SSH alert follows journald when `auth.log` is absent and matches
  `sshd-session`.
- Atomic config writes preserve file ownership.

### Added

- Added curl-accessible uninstall modes: `--uninstall`, `--uninstall --with-keybase`,
  and `--keybase-only`. Normal uninstall preserves Keybase; Keybase package and
  local account state are removed only when explicitly requested.
- Added guided installer modes for update-only, core firewall, Cosmos/media,
  full server, and full server with interactive Keybase login.
- Added smarter Keybase preparation during install/update: the installer starts
  the configured user's Keybase service with `run_keybase -g`, then optionally
  launches interactive `keybase login` when requested.
- Added best-effort JSONL audit logging for successful dynamic set mutations
  at `/var/log/nft-firewall/audit.jsonl`. This records actor, uid/euid,
  action, set name, item count, and mutated items without changing
  `/var/lib/nft-firewall/dynamic-sets.json`.
- Extended watchdog health output with persisted ruleset integrity status:
  `ok`, `untracked`, `missing`, or `mismatch`.
- Added a `fw doctor` config sanity check for explicitly configured topology,
  CIDR, boolean, port, listener, watchdog, and safety values while preserving
  the existing ConfigParser-based configuration flow.
- Added a narrow Ruff developer check for undefined-name diagnostics only, so
  maintenance can catch high-signal Python mistakes without broad style churn.
- Added public `install.sh` curl entrypoint:
  `curl -fsSL https://raw.githubusercontent.com/unknown0152/nft-firewall-public/main/install.sh | sudo bash`
- Added optional curl install flow for Cosmos/Keybase integration via
  `--with-integrations`.
- Added clean-host safety tests for the public bootstrap URL, local install
  entrypoint preservation, Debian 13 package list, and simulate-before-apply
  behavior.
- Web UI: threat overview panel, response caching, responsive phone/tablet
  layout, large-monitor scaling, command-deck redesign, btop-style live
  monitoring, drops-per-minute graph, disk I/O card and uptime.
- `fw-docker` shim.
- Strict trusted-only 80/443 with timeout-based `!allow`, and a `!access`
  command listing who has 80/443 access and the time left.
- Lockdown geo-gating extended to the VPN interface.
- `fw doctor` continuous privilege-escalation boundary check.

### Removed

- Legacy `cosmos_tcp` / `cosmos_udp` exposure paths.

### Tests

- Added regression coverage proving geowhitelist cannot emit
  `ip saddr @geowhitelist_ips accept`.
- Added doctor invariant tests for source-restricted versus unrestricted
  physical-interface web exposure.
- Added state-management tests for ruleset simulation, apply failure cleanup,
  config persistence, backup/restore, dynamic set persistence, set mutation,
  and audit logging.
- Added watchdog checksum tests for backward-compatible untracked markers,
  matching checksums, mismatches, and missing persisted rulesets.
- Added config sanity tests for clean configs, malformed operator values, and
  `fw doctor` failure reporting.
- `scripts/dev-check.sh` now runs the local Ruff check when Ruff is installed.
- Restored missing source `systemd/` templates and `setup.sh` so the full unit
  suite runs cleanly from `/opt/nft-firewall`.
- Added `pyproject.toml` with pytest and coverage configuration.
- Clean Debian 13 VM validation covered core bootstrap, interactive config
  wizard, systemd unit deployment, sudoers validation, optional Cosmos
  standalone service install, DNS preservation, no Cosmos iptables mutation,
  safe skip when `wg0` is missing, and successful ruleset apply with a dummy
  `wg0` interface.

### Operational Notes

- Public export excludes live config, runtime state, generated rulesets,
  backup artifacts, logs, and host-local history.
- Current local `make check`: passing.
- Current unit collection: `251` tests.
- Core coverage target remains 80% for `src/core`.

[Unreleased]: https://github.com/Veneziaisking/nft-firewall-public/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/Veneziaisking/nft-firewall-public/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/Veneziaisking/nft-firewall-public/releases/tag/v1.0.0
