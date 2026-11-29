//! Facts checked against the public zcode-acp repository on 2026-11-29.
//!
//! Source: <https://github.com/william0wang/zcode-acp> (default branch `main`).
//! License file is Apache-2.0. `package.json` name `zcode-acp-server`, version
//! `0.97.0`, `engines.node` `>=22`, bins `zcode-acp` and `zcode-acp-server`.
//! README install line: `npm install -g zcode-acp-server`.
//! `src/cli.ts`: bare `zcode-acp` is the TUI on a TTY; `zcode-acp server` and
//! the `zcode-acp-server` bin speak ACP on stdio. `--version` is handled
//! before subcommands.
//! README version table: Zcode CLI `< 0.14.8` incompatible, `>= 0.16.0` is the
//! current full-support row. That table was not executed against a Zcode binary.
//! `registry/zcode-acp/agent.json` still says `0.17.1` while `package.json` says
//! `0.97.0`. The install command is left unpinned, matching the README.

/// SPDX id of the LICENSE file retrieved from the repository.
pub const BRIDGE_LICENSE: &str = "Apache-2.0";

pub const BRIDGE_REPOSITORY: &str = "https://github.com/william0wang/zcode-acp";

pub const BRIDGE_NPM_PACKAGE: &str = "zcode-acp-server";

/// `package.json` `version` on `main` when this crate was written.
pub const BRIDGE_PACKAGE_VERSION_OBSERVED: &str = "0.97.0";

/// `registry/zcode-acp/agent.json` `version`. It does not match package.json.
pub const BRIDGE_REGISTRY_VERSION_OBSERVED: &str = "0.17.1";

pub const INSTALL_COMMAND: &str = "npm install -g zcode-acp-server";

/// README's first manual account example. `bigmodel` is the other documented provider.
pub const LOGIN_COMMAND: &str = "zcode-acp setup --provider zai";

pub const NODE_MIN_MAJOR: u64 = 22;

/// Current "full support" row in the bridge README. Not a version we ran.
pub const ZCODE_CLI_FULL_SUPPORT_FROM: &str = "0.16.0";

/// Versions below this are marked incompatible by the bridge README.
pub const ZCODE_CLI_INCOMPATIBLE_BELOW: &str = "0.14.8";

pub const VERIFIED_ON: &str = "2026-11-29";

/// A prompt that completes against a real `zcode-acp` and Zcode install.
/// This crate's tests use a fake ACP peer. The live path is unverified.
pub const LIVE_ROUND_TRIP_VERIFIED: bool = false;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeTrust {
    /// Repository, license, install command, and stdio entrypoint were read.
    UpstreamChecked,
}

pub fn bridge_trust() -> BridgeTrust {
    BridgeTrust::UpstreamChecked
}
