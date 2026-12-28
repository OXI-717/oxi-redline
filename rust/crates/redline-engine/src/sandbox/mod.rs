//! Full Linux sandbox for adapters: `net`, `mount`, `pid` and `user`
//! namespaces, an empty root, no host `$HOME`, `/run`, D-Bus or `docker.sock`.
//!
//! The builder produces an argument list for `bwrap`; nothing is passed
//! through a shell.

pub mod openapi;

use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

/// CA matrix used by Python, Requests and Node inside the sandbox image.
pub const CA_ENV_NAMES: &[&str] = &["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];
/// Inside the sandbox the ephemeral CA is mounted here.
pub const CA_CONTAINER_PATH: &str = "/etc/oxi-redline/ca.pem";
/// Clean environment variables an adapter may receive.
const ENV_ALLOWLIST: &[&str] = &[
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    InvalidProgram(String),
    ForbiddenMount(String),
    ForbiddenEnv(String),
    ForbiddenPath(String),
    MissingPath(String),
}

impl std::fmt::Display for SandboxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidProgram(reason) => write!(f, "invalid sandbox program: {reason}"),
            Self::ForbiddenMount(path) => write!(f, "forbidden sandbox mount: {path}"),
            Self::ForbiddenEnv(name) => write!(f, "environment variable {name} is not allowed"),
            Self::ForbiddenPath(path) => write!(f, "forbidden path: {path}"),
            Self::MissingPath(path) => write!(f, "path does not exist: {path}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Everything the sandbox needs to start one adapter.
#[derive(Clone, Debug)]
pub struct SandboxSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// Copy of the inputs, mounted read-only at `/work/input`.
    pub input_dir: PathBuf,
    /// Writable copy of the work directory, mounted at `/work`.
    pub work_dir: PathBuf,
    /// Proxy address inside the sidecar network namespace.
    pub proxy_url: String,
    /// Ephemeral CA certificate of the `dast-mitm` profile.
    pub ca_file: Option<PathBuf>,
    /// Extra variables; only names from the closed list are accepted.
    pub env: Vec<(String, String)>,
}

impl SandboxSpec {
    pub fn validate(&self) -> Result<(), SandboxError> {
        if !self.program.is_absolute() {
            return Err(SandboxError::InvalidProgram(
                "program must be an absolute path".to_owned(),
            ));
        }
        if self.program.to_string_lossy().contains('\0') {
            return Err(SandboxError::InvalidProgram("nul byte".to_owned()));
        }
        for (name, value) in &self.env {
            if !ENV_ALLOWLIST.contains(&name.as_str())
                && !matches!(
                    name.as_str(),
                    "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
                )
            {
                return Err(SandboxError::ForbiddenEnv(name.clone()));
            }
            if value.contains('\0') {
                return Err(SandboxError::ForbiddenEnv(name.clone()));
            }
        }
        check_mount_source(&self.input_dir)?;
        check_mount_source(&self.work_dir)?;
        if let Some(ca) = &self.ca_file {
            check_mount_source(ca)?;
        }
        if self.proxy_url.contains(['\r', '\n', '\0']) {
            return Err(SandboxError::ForbiddenEnv("proxy_url".to_owned()));
        }
        Ok(())
    }

    /// Environment of the adapter, without any host variable.
    pub fn environment(&self) -> Vec<(String, String)> {
        let mut env = vec![
            ("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned()),
            ("HOME".to_owned(), "/tmp".to_owned()),
            ("LANG".to_owned(), "C.UTF-8".to_owned()),
            ("LC_ALL".to_owned(), "C.UTF-8".to_owned()),
            ("HTTP_PROXY".to_owned(), self.proxy_url.clone()),
            ("HTTPS_PROXY".to_owned(), self.proxy_url.clone()),
            ("ALL_PROXY".to_owned(), self.proxy_url.clone()),
            ("NO_PROXY".to_owned(), String::new()),
        ];
        if self.ca_file.is_some() {
            for name in CA_ENV_NAMES {
                env.push(((*name).to_owned(), CA_CONTAINER_PATH.to_owned()));
            }
        }
        for (name, value) in &self.env {
            env.retain(|(existing, _)| existing != name);
            env.push((name.clone(), value.clone()));
        }
        env
    }

    /// Builds the `bwrap` argument list. The root filesystem starts empty and
    /// only read-only runtime paths, the input copy and the work copy are
    /// mounted.
    pub fn bwrap_args(&self) -> Result<Vec<String>, SandboxError> {
        self.validate()?;
        let mut args = vec![
            "--unshare-all".to_owned(),
            "--die-with-parent".to_owned(),
            "--new-session".to_owned(),
            "--clearenv".to_owned(),
            "--tmpfs".to_owned(),
            "/".to_owned(),
            "--proc".to_owned(),
            "/proc".to_owned(),
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--tmpfs".to_owned(),
            "/tmp".to_owned(),
        ];
        for runtime in [
            "/usr",
            "/bin",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/etc/alternatives",
            "/etc/ssl",
        ] {
            let path = Path::new(runtime);
            if path.exists() {
                args.push("--ro-bind".to_owned());
                args.push(runtime.to_owned());
                args.push(runtime.to_owned());
            }
        }
        // Inputs are read-only; the work copy is the only writable mount.
        args.push("--ro-bind".to_owned());
        args.push(self.input_dir.display().to_string());
        args.push("/work/input".to_owned());
        args.push("--bind".to_owned());
        args.push(self.work_dir.display().to_string());
        args.push("/work".to_owned());
        if let Some(ca) = &self.ca_file {
            args.push("--ro-bind".to_owned());
            args.push(ca.display().to_string());
            args.push(CA_CONTAINER_PATH.to_owned());
        }
        args.push("--chdir".to_owned());
        args.push("/work".to_owned());
        for (name, value) in self.environment() {
            args.push("--setenv".to_owned());
            args.push(name);
            args.push(value);
        }
        args.push("--".to_owned());
        args.push(self.program.display().to_string());
        args.extend(self.args.iter().cloned());
        Ok(args)
    }

    /// Builds the ready-to-run `Command` for `bwrap`. The argument list is
    /// passed directly; no shell is involved.
    pub fn command(&self) -> Result<Command, SandboxError> {
        let args = self.bwrap_args()?;
        let mut command = Command::new("bwrap");
        command.args(args);
        Ok(command)
    }
}

fn check_mount_source(path: &Path) -> Result<(), SandboxError> {
    let text = path.to_string_lossy();
    if text.is_empty() || !path.is_absolute() {
        return Err(SandboxError::ForbiddenMount(text.into_owned()));
    }
    if text.contains('\0') || text.contains("..") {
        return Err(SandboxError::ForbiddenMount(text.into_owned()));
    }
    let canonical =
        std::fs::canonicalize(path).map_err(|_| SandboxError::MissingPath(text.into_owned()))?;
    let canonical_text = canonical.to_string_lossy();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let forbidden_exact = [
        "/",
        "/run",
        "/var/run",
        "/proc",
        "/sys",
        "/root",
        "/etc",
        "/var/run/docker.sock",
        "/run/docker.sock",
    ];
    if forbidden_exact
        .iter()
        .any(|candidate| canonical == Path::new(candidate))
    {
        return Err(SandboxError::ForbiddenMount(canonical_text.into_owned()));
    }
    let forbidden_prefixes = ["/run/", "/var/run/", "/proc/", "/sys/", "/root/", "/etc/"];
    if forbidden_prefixes
        .iter()
        .any(|prefix| canonical_text.starts_with(prefix))
    {
        return Err(SandboxError::ForbiddenMount(canonical_text.into_owned()));
    }
    if canonical_text.ends_with("docker.sock")
        || canonical_text.contains("/nscd/socket")
        || canonical_text.contains("/dbus/")
        || canonical_text.contains("/systemd/resolve")
    {
        return Err(SandboxError::ForbiddenMount(canonical_text.into_owned()));
    }
    if let Some(home) = home
        && canonical == home
    {
        return Err(SandboxError::ForbiddenMount(canonical_text.into_owned()));
    }
    Ok(())
}

/// Summary printed by a sandbox launcher for the coverage ledger.
#[derive(Clone, Debug, Serialize)]
pub struct SandboxGuarantees {
    pub unshare_net: bool,
    pub unshare_mount: bool,
    pub unshare_pid: bool,
    pub unshare_user: bool,
    pub empty_root: bool,
    pub host_home_mounted: bool,
    pub docker_socket_mounted: bool,
    pub ca_env: Vec<String>,
}

impl SandboxSpec {
    pub fn guarantees(&self) -> SandboxGuarantees {
        SandboxGuarantees {
            unshare_net: true,
            unshare_mount: true,
            unshare_pid: true,
            unshare_user: true,
            empty_root: true,
            host_home_mounted: false,
            docker_socket_mounted: false,
            ca_env: if self.ca_file.is_some() {
                CA_ENV_NAMES.iter().map(|name| (*name).to_owned()).collect()
            } else {
                Vec::new()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SandboxSpec {
        let root = std::env::temp_dir().join(format!(
            "oxi-redline-sandbox-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("input")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::write(root.join("ca.pem"), "cert").unwrap();
        SandboxSpec {
            program: PathBuf::from("/usr/bin/python3"),
            args: vec!["-c".to_owned(), "print(1)".to_owned()],
            input_dir: root.join("input"),
            work_dir: root.join("work"),
            proxy_url: "http://proxy.invalid:18080".to_owned(),
            ca_file: Some(root.join("ca.pem")),
            env: vec![("TZ".to_owned(), "UTC".to_owned())],
        }
    }

    #[test]
    fn bwrap_uses_all_namespaces_and_an_empty_root() {
        let spec = spec();
        let args = spec.bwrap_args().unwrap();
        assert!(args.contains(&"--unshare-all".to_owned()));
        assert!(args.contains(&"--clearenv".to_owned()));
        assert!(args.contains(&"--die-with-parent".to_owned()));
        let root_tmpfs = args
            .windows(2)
            .position(|pair| pair == ["--tmpfs", "/"])
            .expect("tmpfs root");
        assert!(root_tmpfs > 0);
        // No host home directory, /run, /var/run or docker socket is mounted.
        let joined = args.join(" ");
        assert!(!joined.contains("/home/"));
        assert!(!joined.contains("/run/docker.sock"));
        assert!(!joined.contains("/var/run"));
        assert!(joined.contains("--ro-bind"));
        assert!(joined.contains(CA_CONTAINER_PATH));
        assert_eq!(args.last().unwrap(), "print(1)");
    }

    #[test]
    fn environment_has_the_ca_matrix_and_no_host_variables() {
        let spec = spec();
        let env = spec.environment();
        let names: Vec<&str> = env.iter().map(|(name, _)| name.as_str()).collect();
        for name in CA_ENV_NAMES {
            assert!(names.contains(name), "{name}");
        }
        assert!(names.contains(&"HTTPS_PROXY"));
        assert!(names.contains(&"HTTP_PROXY"));
        assert!(!names.contains(&"AWS_SECRET_ACCESS_KEY"));
        assert!(!names.contains(&"SSH_AUTH_SOCK"));
        for (_, value) in &env {
            if value.starts_with('/') {
                assert!(!value.contains("/home/"));
            }
        }
    }

    #[test]
    fn forbidden_mounts_and_variables_are_refused() {
        let mut spec = spec();
        spec.input_dir = PathBuf::from("/");
        assert!(matches!(
            spec.validate(),
            Err(SandboxError::ForbiddenMount(_))
        ));

        let mut spec = self::spec();
        spec.env = vec![("AWS_SECRET_ACCESS_KEY".to_owned(), "x".to_owned())];
        assert!(matches!(
            spec.validate(),
            Err(SandboxError::ForbiddenEnv(_))
        ));

        let mut spec = self::spec();
        spec.program = PathBuf::from("python3");
        assert!(matches!(
            spec.validate(),
            Err(SandboxError::InvalidProgram(_))
        ));

        let mut spec = self::spec();
        spec.input_dir = PathBuf::from("/run");
        assert!(matches!(
            spec.validate(),
            Err(SandboxError::ForbiddenMount(_))
        ));
    }

    #[test]
    fn guarantees_match_the_ledger() {
        let guarantees = spec().guarantees();
        assert!(guarantees.unshare_net);
        assert!(guarantees.empty_root);
        assert!(!guarantees.host_home_mounted);
        assert!(!guarantees.docker_socket_mounted);
        assert_eq!(guarantees.ca_env.len(), 3);
    }
}
