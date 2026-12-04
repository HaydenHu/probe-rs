use anyhow::Context as _;
use probe_rs::probe::DebugProbeSelector;
use probe_rs_rpc::probe::SelectProbeResult;
use probe_rs_rpc_client::RpcClient;

use crate::rpc::functions::probe::convert::to_wire_debug_probe_selector;

#[derive(clap::Parser)]
pub struct Cmd {
    /// Only show probes matching this selector.
    ///
    /// Network probes (elaphureLink / CMSIS-DAP TCP) cannot be enumerated over
    /// USB, so they are only visible when named here, for example
    /// `--probe elaphurelink:dap.local` or `--probe 0000:0002:dap.local`.
    #[arg(long, value_name = "PROBE")]
    probe: Option<DebugProbeSelector>,
}

impl Cmd {
    pub async fn run(self, client: RpcClient) -> anyhow::Result<()> {
        let probes = match self.probe {
            Some(selector) => {
                // `list_probes()` deliberately has no selector, so use the
                // same selector-aware listing that `select_probe` uses. This
                // is how a network probe becomes visible in the CLI.
                let result = client
                    .select_probe(Some(to_wire_debug_probe_selector(selector)))
                    .await
                    .context("无法按选择器列出探针")?;
                match result {
                    SelectProbeResult::Success(entry) => vec![entry],
                    SelectProbeResult::MultipleProbes(entries) => entries,
                }
            }
            None => client.list_probes().await?,
        };

        if !probes.is_empty() {
            println!("The following debug probes were found:");
            for (num, link) in probes.iter().enumerate() {
                let marker = if link.inaccessible {
                    " (inaccessible)"
                } else {
                    ""
                };
                println!("[{num}]: {link}{marker}");
            }
        } else {
            println!("No debug probes were found.");
        }

        // Nudge the user about their setup if we found nothing, or found a probe we can't access.
        if probes.is_empty() || probes.iter().any(|probe| probe.inaccessible) {
            crate::util::setup_hints::print_setup_hints();
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;

    #[test]
    fn list_accepts_a_probe_selector() {
        let cmd = Cmd::try_parse_from(["list", "--probe", "elaphurelink:dap.local"]).unwrap();
        let selector = cmd.probe.unwrap();
        assert_eq!(selector.product_id, 0x0002);
        assert_eq!(selector.serial_number.as_deref(), Some("dap.local"));

        let cmd = Cmd::try_parse_from(["list", "--probe", "0000:0002:dap.local"]).unwrap();
        assert_eq!(cmd.probe.unwrap().serial_number.as_deref(), Some("dap.local"));

        assert!(Cmd::try_parse_from(["list"]).unwrap().probe.is_none());
    }
}
