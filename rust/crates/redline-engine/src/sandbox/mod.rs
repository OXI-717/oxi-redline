//! Full Linux sandbox for adapters: `net`, `mount`, `pid` and `user`
//! namespaces, an empty root, no host `$HOME`, `/run`, D-Bus or `docker.sock`.
//! The only host data inside are copies below the dedicated directory of one
//! run.
//!
//! The builder produces an argument list for `bwrap`; nothing is passed
//! through a shell.

pub mod openapi;

use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;

/// CA matrix used by Python, Requests and Node inside the sandbox image.
pub const CA_ENV_NAMES: &[&str] = &["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"];
/// Inside the sandbox the ephemeral CA is mounted here.
pub const CA_CONTAINER_PATH: &str = "/etc/oxi-redline/ca.pem";
/// Inside the sandbox the socket of `proxy --unix-socket` is mounted here. It
/// is the only way out: the network namespace has no route at all.
pub const PROXY_SOCKET_PATH: &str = "/run/redline/proxy.sock";
/// Clean environment variables an adapter may receive.
/// Directories of `$HOME` that hold credentials; no run lives inside them.
const CREDENTIAL_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".config", ".docker", ".kube"];
/// System trees a run directory never belongs to.
const SYSTEM_TREES: &[&str] = &[
    "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/run", "/sbin", "/sys",
    "/usr", "/var/run",
];
/// Shared directories: a run directory may be created inside them, never be one.
const SHARED_DIRS: &[&str] = &["/", "/home", "/tmp", "/var", "/var/tmp"];
/// Upper bound of entries in the trees that are mounted.
const MAX_MOUNT_ENTRIES: usize = 100_000;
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
    /// Directory created for this run. Every mounted path lies inside it.
    pub run_root: PathBuf,
    /// Copy of the inputs, mounted read-only at `/work/input`.
    pub input_dir: PathBuf,
    /// Writable copy of the work directory, mounted at `/work`.
    pub work_dir: PathBuf,
    /// Proxy address inside the sidecar network namespace.
    pub proxy_url: String,
    /// Ephemeral CA certificate of the `dast-mitm` profile.
    pub ca_file: Option<PathBuf>,
    /// Socket of `proxy --unix-socket`, below the run directory and outside the
    /// input and work copies.
    pub proxy_socket: Option<PathBuf>,
    /// Extra variables; only names from the closed list are accepted.
    pub env: Vec<(String, String)>,
}

impl SandboxSpec {
    /// Mounts the socket of the proxy at [`PROXY_SOCKET_PATH`].
    #[must_use]
    pub fn with_proxy_socket(mut self, socket: impl Into<PathBuf>) -> Self {
        self.proxy_socket = Some(socket.into());
        self
    }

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
        self.mounts()?;
        if self.proxy_url.contains(['\r', '\n', '\0']) {
            return Err(SandboxError::ForbiddenEnv("proxy_url".to_owned()));
        }
        Ok(())
    }

    /// The canonical host paths that are mounted; `bwrap` gets these, not the
    /// spelling of the caller.
    fn mounts(&self) -> Result<Mounts, SandboxError> {
        let root = check_run_root(&self.run_root)?;
        let input = check_mount_source(&self.input_dir, &root)?;
        let work = check_mount_source(&self.work_dir, &root)?;
        let ca = self
            .ca_file
            .as_ref()
            .map(|ca| check_mount_source(ca, &root))
            .transpose()?;
        let socket = self
            .proxy_socket
            .as_ref()
            .map(|socket| check_socket_source(socket, &root))
            .transpose()?;
        // The work copy is writable: nothing read-only may be reachable there.
        let overlap = input.starts_with(&work)
            || work.starts_with(&input)
            || ca.as_ref().is_some_and(|ca| ca.starts_with(&work));
        if overlap {
            return Err(forbidden(&work));
        }
        let mut budget = MAX_MOUNT_ENTRIES;
        check_tree(&input, &mut budget)?;
        check_tree(&work, &mut budget)?;
        Ok(Mounts {
            input,
            work,
            ca,
            socket,
        })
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
        let mounts = self.mounts()?;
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
            // Public certificates only, never /etc/ssl/private.
            "/etc/ssl/certs",
            "/etc/ssl/openssl.cnf",
        ] {
            let path = Path::new(runtime);
            if path.exists() {
                args.push("--ro-bind".to_owned());
                args.push(runtime.to_owned());
                args.push(runtime.to_owned());
            }
        }
        // The work copy is the only writable mount. It comes first: a later
        // mount on /work would hide the read-only inputs below it.
        args.push("--bind".to_owned());
        args.push(mounts.work.display().to_string());
        args.push("/work".to_owned());
        args.push("--ro-bind".to_owned());
        args.push(mounts.input.display().to_string());
        args.push("/work/input".to_owned());
        if let Some(ca) = &mounts.ca {
            args.push("--ro-bind".to_owned());
            args.push(ca.display().to_string());
            args.push(CA_CONTAINER_PATH.to_owned());
        }
        if let Some(socket) = &mounts.socket {
            args.push("--bind".to_owned());
            args.push(socket.display().to_string());
            args.push(PROXY_SOCKET_PATH.to_owned());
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

struct Mounts {
    input: PathBuf,
    work: PathBuf,
    ca: Option<PathBuf>,
    socket: Option<PathBuf>,
}

fn forbidden(path: &Path) -> SandboxError {
    SandboxError::ForbiddenMount(path.display().to_string())
}

fn canonical(path: &Path) -> Result<PathBuf, SandboxError> {
    let text = path.to_string_lossy();
    if !path.is_absolute()
        || text.contains('\0')
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(forbidden(path));
    }
    std::fs::canonicalize(path).map_err(|_| SandboxError::MissingPath(text.into_owned()))
}

/// The run directory must be a directory of its own: not the home directory or
/// one of its parents, not a system tree, not a shared temporary directory.
fn check_run_root(path: &Path) -> Result<PathBuf, SandboxError> {
    let root = canonical(path)?;
    // Without HOME it cannot be told apart from the run directory.
    let home = std::env::var_os("HOME")
        .filter(|value| !value.is_empty())
        .ok_or_else(|| forbidden(&root))?;
    let home = canonical(Path::new(&home))?;
    let shared = SHARED_DIRS.iter().any(|dir| root == Path::new(dir));
    let system = SYSTEM_TREES.iter().any(|tree| root.starts_with(tree));
    let credentials = CREDENTIAL_DIRS
        .iter()
        .any(|dir| root.starts_with(home.join(dir)));
    if shared || system || credentials || home.starts_with(&root) || !root.is_dir() {
        return Err(forbidden(&root));
    }
    Ok(root)
}

/// A mounted path lies strictly inside the run directory, after every symlink.
fn check_mount_source(path: &Path, root: &Path) -> Result<PathBuf, SandboxError> {
    let source = canonical(path)?;
    if source == root || !source.starts_with(root) {
        return Err(forbidden(&source));
    }
    let kind = std::fs::metadata(&source)
        .map_err(|_| forbidden(&source))?
        .file_type();
    if !kind.is_dir() && !kind.is_file() {
        return Err(forbidden(&source));
    }
    Ok(source)
}

/// The one socket that may enter the sandbox: itself no symlink, a socket of
/// this user, strictly inside the run directory.
fn check_socket_source(path: &Path, root: &Path) -> Result<PathBuf, SandboxError> {
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|_| SandboxError::MissingPath(path.display().to_string()))?;
    if !metadata.file_type().is_socket() || metadata.uid() != nix::unistd::geteuid().as_raw() {
        return Err(forbidden(path));
    }
    let source = canonical(path)?;
    if !source.starts_with(root) {
        return Err(forbidden(&source));
    }
    Ok(source)
}

/// Refuses sockets, devices and pipes anywhere in a mounted tree: a socket is a
/// way out of the sandbox whatever its name is. Symlinks are not followed, they
/// resolve inside the sandbox.
fn check_tree(path: &Path, budget: &mut usize) -> Result<(), SandboxError> {
    let mut pending = vec![path.to_path_buf()];
    while let Some(current) = pending.pop() {
        *budget = budget.checked_sub(1).ok_or_else(|| forbidden(path))?;
        let kind = std::fs::symlink_metadata(&current)
            .map_err(|_| forbidden(&current))?
            .file_type();
        if kind.is_dir() {
            for entry in std::fs::read_dir(&current).map_err(|_| forbidden(&current))? {
                pending.push(entry.map_err(|_| forbidden(&current))?.path());
            }
        } else if !kind.is_file() && !kind.is_symlink() {
            return Err(forbidden(&current));
        }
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

    /// A spec with a run directory of its own. The directory goes away with the
    /// value, also when the test fails.
    struct TestSpec {
        spec: SandboxSpec,
        _run: tempfile::TempDir,
    }

    impl std::ops::Deref for TestSpec {
        type Target = SandboxSpec;
        fn deref(&self) -> &SandboxSpec {
            &self.spec
        }
    }

    impl std::ops::DerefMut for TestSpec {
        fn deref_mut(&mut self) -> &mut SandboxSpec {
            &mut self.spec
        }
    }

    fn spec() -> TestSpec {
        // A place the sandbox accepts, short enough for a Unix socket path inside. The tests look for `/home/`.
        let base = check_run_root(&std::env::temp_dir())
            .ok()
            .filter(|temp| temp.as_os_str().len() <= 60 && !temp.starts_with("/home"))
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let run = tempfile::Builder::new()
            .prefix("rl-sb-")
            .tempdir_in(base)
            .unwrap();
        let root = run.path().to_path_buf();
        std::fs::create_dir_all(root.join("input")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::write(root.join("ca.pem"), "cert").unwrap();
        let spec = SandboxSpec {
            program: PathBuf::from("/usr/bin/python3"),
            args: vec!["-c".to_owned(), "print(1)".to_owned()],
            run_root: root.clone(),
            input_dir: root.join("input"),
            work_dir: root.join("work"),
            proxy_url: "http://proxy.invalid:18080".to_owned(),
            ca_file: Some(root.join("ca.pem")),
            proxy_socket: None,
            env: vec![("TZ".to_owned(), "UTC".to_owned())],
        };
        TestSpec { spec, _run: run }
    }

    #[test]
    fn run_directories_do_not_outlive_a_test() {
        let root = spec().run_root.clone();
        assert!(!root.exists(), "{}", root.display());
        let failed = std::panic::catch_unwind(|| {
            let spec = spec();
            std::panic::panic_any(spec.run_root.clone());
        });
        let root = failed.unwrap_err().downcast::<PathBuf>().unwrap();
        assert!(!root.exists(), "{}", root.display());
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

    fn refused(spec: &SandboxSpec) -> bool {
        matches!(spec.validate(), Err(SandboxError::ForbiddenMount(_)))
    }

    /// B9: a parent of `$HOME`, the shared temporary directories and anything
    /// outside the run directory are never mounted.
    #[test]
    fn mounts_stay_inside_the_dedicated_run_directory() {
        let home = std::fs::canonicalize(std::env::var_os("HOME").unwrap()).unwrap();
        let parent = home.parent().unwrap().to_path_buf();
        let outside = spec();
        for dir in [
            parent.clone(),
            home.clone(),
            PathBuf::from("/tmp"),
            PathBuf::from("/var"),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/"),
            outside.input_dir.clone(),
        ] {
            let mut as_input = spec();
            as_input.input_dir = dir.clone();
            assert!(refused(&as_input), "input {}", dir.display());
            let mut as_work = spec();
            as_work.work_dir = dir.clone();
            assert!(refused(&as_work), "work {}", dir.display());
        }
        for root in [parent, home, PathBuf::from("/tmp"), PathBuf::from("/var")] {
            let mut as_root = spec();
            as_root.run_root = root.clone();
            assert!(refused(&as_root), "run root {}", root.display());
        }

        // A symlink inside the run directory does not lead out of it.
        let mut linked = spec();
        let link = linked.run_root.join("link");
        std::os::unix::fs::symlink(&outside.input_dir, &link).unwrap();
        linked.input_dir = link;
        assert!(refused(&linked));
    }

    #[test]
    fn sockets_inside_a_mounted_tree_are_refused() {
        let spec = spec();
        let socket = spec.input_dir.join("engine.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(refused(&spec));
    }

    #[test]
    fn writable_and_read_only_mounts_never_overlap() {
        let mut nested = spec();
        nested.work_dir = nested.run_root.clone().join("input");
        assert!(refused(&nested));
        let mut ca_in_work = spec();
        let ca = ca_in_work.work_dir.join("ca.pem");
        std::fs::write(&ca, "cert").unwrap();
        ca_in_work.ca_file = Some(ca);
        assert!(refused(&ca_in_work));
    }

    fn bwrap_works() -> bool {
        std::process::Command::new("bwrap")
            .args(["--unshare-all", "--ro-bind", "/", "/", "true"])
            .output()
            .is_ok_and(|output| output.status.success())
    }

    /// Runs the real sandbox where the machine allows unprivileged namespaces.
    #[test]
    fn a_real_sandbox_has_no_network_and_read_only_inputs() {
        if !bwrap_works() {
            eprintln!("skipped: bwrap cannot create namespaces here");
            return;
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut spec = spec();
        spec.ca_file = None;
        std::fs::write(spec.input_dir.join("data.txt"), "input").unwrap();
        let host_canary = spec.run_root.join("canary.txt");
        std::fs::write(&host_canary, "canary").unwrap();
        spec.program = PathBuf::from("/bin/sh");
        spec.args = vec![
            "-c".to_owned(),
            format!(
                "test \"$(cat /work/input/data.txt)\" = input || exit 10; \
                 if echo x > /work/input/data.txt 2>/dev/null; then exit 11; fi; \
                 echo ok > /work/result || exit 12; \
                 if test -e {canary}; then exit 13; fi; \
                 if /usr/bin/python3 -c 'import socket; socket.create_connection((\"127.0.0.1\", {port}), 1)' 2>/dev/null; then exit 14; fi; \
                 test \"$(tail -n +3 /proc/net/dev | grep -vc 'lo:')\" = 0 || exit 15",
                canary = host_canary.display()
            ),
        ];
        let status = spec.command().unwrap().status().unwrap();
        assert_eq!(status.code(), Some(0));
        assert!(spec.work_dir.join("result").is_file());
        assert_eq!(
            std::fs::read_to_string(spec.input_dir.join("data.txt")).unwrap(),
            "input"
        );
    }

    fn proxy_socket(spec: &SandboxSpec) -> (PathBuf, std::os::unix::net::UnixListener) {
        std::fs::create_dir_all(spec.run_root.join("proxy")).unwrap();
        let path = spec.run_root.join("proxy/proxy.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        (path, listener)
    }

    #[test]
    fn only_the_socket_of_the_proxy_is_mounted() {
        let spec = spec();
        let (path, _listener) = proxy_socket(&spec);
        let args = spec.clone().with_proxy_socket(&path).bwrap_args().unwrap();
        let source = std::fs::canonicalize(&path).unwrap().display().to_string();
        assert!(
            args.windows(3)
                .any(|three| three == ["--bind", source.as_str(), PROXY_SOCKET_PATH])
        );
        assert!(!args.iter().any(|arg| arg == "--share-net"));
    }

    #[test]
    fn anything_but_a_socket_of_the_run_is_refused() {
        let spec = spec();
        let (path, _listener) = proxy_socket(&spec);
        let outside = self::spec();
        let (foreign, _other) = proxy_socket(&outside);
        let link = spec.run_root.join("linked.sock");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        for socket in [
            foreign,
            link,
            spec.run_root.join("ca.pem"),
            spec.run_root.join("proxy"),
        ] {
            let tried = spec.clone().with_proxy_socket(&socket);
            assert!(refused(&tried), "{}", socket.display());
        }
    }

    /// The one way out of the real sandbox is the mounted socket.
    #[test]
    fn a_real_sandbox_reaches_the_proxy_socket_and_has_no_route() {
        use std::io::{Read, Write};
        if !bwrap_works() {
            eprintln!("skipped: bwrap cannot create namespaces here");
            return;
        }
        let mut spec = spec();
        spec.ca_file = None;
        let (path, listener) = proxy_socket(&spec);
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut ping = [0; 4];
            stream.read_exact(&mut ping).unwrap();
            stream.write_all(b"pong").unwrap();
            ping
        });
        spec.program = PathBuf::from("/usr/bin/python3");
        let script = format!(
            "import os, socket\n\
             assert len(open('/proc/net/route').readlines()) <= 1\n\
             assert os.listdir('/run') == ['redline']\n\
             assert os.listdir('/run/redline') == ['proxy.sock']\n\
             assert not os.path.exists('/home')\n\
             s = socket.socket(socket.AF_UNIX)\n\
             s.settimeout(5)\n\
             s.connect('{PROXY_SOCKET_PATH}')\n\
             s.sendall(b'ping')\n\
             assert s.recv(4) == b'pong'\n"
        );
        spec.args = vec!["-c".to_owned(), script];
        let status = spec
            .clone()
            .with_proxy_socket(&path)
            .command()
            .unwrap()
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(0));
        assert_eq!(&server.join().unwrap(), b"ping");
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
