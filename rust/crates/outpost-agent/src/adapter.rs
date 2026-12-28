//! Executes strictly read-only external adapters by absolute path.

use std::time::Duration;

use crate::backup;
use crate::osquery;
use crate::report::ModuleReport;
use crate::sources;
use crate::tools::{ToolError, run_readonly};
use crate::trivy;

const TOOL_TIMEOUT: Duration = Duration::from_secs(120);

pub struct AdapterSpec {
    pub name: String,
    pub tool: String,
    pub target: Option<String>,
    pub profile: Option<String>,
    pub script: Option<String>,
    pub subset: Option<String>,
    pub cache_dir: Option<String>,
}

pub enum AdapterFailure {
    Rejected,
    NoData(&'static str),
    NotSupported(&'static str),
}

impl AdapterFailure {
    pub fn status(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Rejected => None,
            Self::NoData(reason) => Some(("no_data", reason)),
            Self::NotSupported(reason) => Some(("not_supported", reason)),
        }
    }
}

fn missing_tool(lynis: bool) -> AdapterFailure {
    if lynis {
        AdapterFailure::NotSupported("lynis_not_installed")
    } else {
        AdapterFailure::NoData("tool_unavailable")
    }
}

fn map_tool_error(error: ToolError, lynis: bool) -> AdapterFailure {
    match error {
        ToolError::Spawn => missing_tool(lynis),
        ToolError::InvalidPath => AdapterFailure::Rejected,
        ToolError::Timeout => AdapterFailure::NoData("tool_timeout"),
        ToolError::OutputTooLarge => AdapterFailure::NoData("output_too_large"),
        ToolError::Read | ToolError::Wait => AdapterFailure::NoData("tool_failed"),
    }
}

pub fn run_backup(spec: &AdapterSpec, now: u64) -> Result<ModuleReport, AdapterFailure> {
    let (args, source) = match spec.name.as_str() {
        "pgbackrest" => {
            let stanza = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            (
                backup::pgbackrest_args(stanza).map_err(|_| AdapterFailure::Rejected)?,
                "pgbackrest",
            )
        }
        "restic" => {
            let repo = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            let subset = spec.subset.as_deref().ok_or(AdapterFailure::Rejected)?;
            (
                backup::restic_args(repo, subset).map_err(|_| AdapterFailure::Rejected)?,
                "restic",
            )
        }
        "wal-g" => (backup::wal_g_args(), "wal-g"),
        "dbatools" => {
            let script = spec.script.as_deref().ok_or(AdapterFailure::Rejected)?;
            let instance = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            (
                backup::dbatools_args(&spec.tool, script, instance)
                    .map_err(|_| AdapterFailure::Rejected)?,
                "dbatools",
            )
        }
        _ => return Err(AdapterFailure::Rejected),
    };
    let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
        .map_err(|error| map_tool_error(error, false))?;
    backup::adapter_report(source, &run.stdout, run.success, now)
        .map_err(|_| AdapterFailure::NoData("unparsed_output"))
}

pub fn run_evidence(module: &str, spec: &AdapterSpec) -> Result<Vec<String>, AdapterFailure> {
    match (module, spec.name.as_str()) {
        ("vulnerabilities", "trivy") => {
            let target = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            let args = trivy::scan_args(target, spec.cache_dir.as_deref())
                .map_err(|_| AdapterFailure::Rejected)?;
            let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
                .map_err(|error| map_tool_error(error, false))?;
            if !run.success {
                return Err(AdapterFailure::NoData("scan_failed"));
            }
            trivy::report_evidence(&run.stdout)
                .map_err(|_| AdapterFailure::NoData("unparsed_output"))
        }
        ("osquery", "osquery") => {
            let mut lines = Vec::new();
            for id in ["disk_encryption", "secure_boot", "os_version"] {
                let args = osquery::args(id).map_err(|_| AdapterFailure::Rejected)?;
                let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
                    .map_err(|error| map_tool_error(error, false))?;
                if !run.success {
                    return Err(AdapterFailure::NoData("query_failed"));
                }
                let evidence = osquery::rows_evidence(id, &run.stdout)
                    .map_err(|_| AdapterFailure::NoData("unparsed_output"))?;
                let (_, hash) = osquery::query(id).ok_or(AdapterFailure::Rejected)?;
                lines.push(format!("sql {id} {hash}"));
                lines.extend(evidence);
            }
            Ok(lines)
        }
        ("baseline", "openscap") => {
            let profile = spec.profile.as_deref().ok_or(AdapterFailure::Rejected)?;
            let datastream = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            let args = sources::openscap_args(profile, datastream)
                .map_err(|_| AdapterFailure::Rejected)?;
            let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
                .map_err(|error| map_tool_error(error, false))?;
            let (checked, failed, not_checked) = sources::parse_openscap_xml(&run.stdout)
                .map_err(|_| AdapterFailure::NoData("unparsed_output"))?;
            Ok(vec![format!(
                "oscap_result {checked} {failed} {not_checked}"
            )])
        }
        ("baseline", "hardeningkitty") => {
            let script = spec.script.as_deref().ok_or(AdapterFailure::Rejected)?;
            let output = spec.target.as_deref().ok_or(AdapterFailure::Rejected)?;
            let args = sources::hardeningkitty_args(&spec.tool, script, output)
                .map_err(|_| AdapterFailure::Rejected)?;
            let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
                .map_err(|error| map_tool_error(error, false))?;
            let (checked, failed) = sources::parse_hardeningkitty_csv(&run.stdout)
                .map_err(|_| AdapterFailure::NoData("unparsed_output"))?;
            Ok(vec![format!("hk_result {checked} {failed}")])
        }
        ("baseline", "lynis") => {
            let args = sources::lynis_args();
            let run = run_readonly(&spec.tool, &args, TOOL_TIMEOUT)
                .map_err(|error| map_tool_error(error, true))?;
            let (warnings, index) = sources::parse_lynis_output(&run.stdout)
                .map_err(|_| AdapterFailure::NoData("unparsed_output"))?;
            Ok(vec![format!("lynis_summary {warnings} {index}")])
        }
        _ => Err(AdapterFailure::Rejected),
    }
}
