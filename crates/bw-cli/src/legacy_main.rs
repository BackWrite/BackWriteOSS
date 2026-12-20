// SPDX-License-Identifier: Apache-2.0
// Preserve script compatibility during the executable naming transition.
fn main() -> std::process::ExitCode {
    bw_cli::entrypoint()
}
