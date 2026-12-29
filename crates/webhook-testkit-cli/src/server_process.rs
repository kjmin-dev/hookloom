//! The user's server under `webhook-testkit ci-gate`: started through the shell, watched until it accepts
//! connections, and stopped together with everything it spawned.

use std::collections::VecDeque;
use std::io;
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Uri;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::time::Instant;

const LOG_LINES: usize = 200;
const POLL: Duration = Duration::from_millis(100);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
/// Time between asking the server to stop and killing it.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Runs `command` as a user would type it in a terminal.
pub fn shell(command: &str) -> Command {
    let (program, flag) = if cfg!(windows) {
        ("cmd", "/C")
    } else {
        ("sh", "-c")
    };
    let mut shell = Command::new(program);
    shell.arg(flag).arg(command);
    shell
}

/// Whether anything accepts TCP connections at the URL's host and port.
pub async fn accepts_connections(url: &Uri) -> bool {
    let default_port = if url.scheme_str() == Some("https") {
        443
    } else {
        80
    };
    let host = url.host().unwrap_or_default();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port = url.port_u16().unwrap_or(default_port);
    tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .is_ok_and(|connected| connected.is_ok())
}

#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("cannot start `{command}`: {source}")]
    Spawn { command: String, source: io::Error },
    #[error("the server command failed before it accepted connections ({0})")]
    ExitedEarly(ExitStatus),
    #[error(
        "nothing accepted connections at {url} within {seconds} s; check --url, or raise --ready-timeout-sec"
    )]
    NotReady { url: String, seconds: u64 },
    #[error(
        "--crash-points kills the server and starts it again, but the command left it running in the background; pass a command that stays in the foreground"
    )]
    NotInForeground,
}

type Log = Arc<Mutex<VecDeque<String>>>;

pub struct ServerProcess {
    command: String,
    env: Vec<(String, String)>,
    child: Child,
    /// Of every process this server has been, across restarts.
    log: Log,
    /// Process group of everything the command started; `None` once it was stopped.
    group: Option<u32>,
}

impl ServerProcess {
    pub fn spawn(command: &str, env: &[(String, String)]) -> Result<Self, ServerError> {
        let log = Log::default();
        let child = start(command, env, &log)?;
        let group = child.id();
        Ok(Self {
            command: command.to_owned(),
            env: env.to_vec(),
            child,
            log,
            group,
        })
    }

    /// Ends the server at once, as a crash or the OOM killer would. Fails when there is no process
    /// to kill: the command started the server in the background and is gone.
    pub fn kill(&mut self) -> Result<(), ServerError> {
        match self.group {
            Some(group) if matches!(self.child.try_wait(), Ok(None)) => {
                signal_group(group, GroupSignal::Kill);
                Ok(())
            }
            _ => Err(ServerError::NotInForeground),
        }
    }

    /// Starts a killed server again and waits until it accepts connections.
    pub async fn restart(&mut self, url: &Uri, timeout: Duration) -> Result<(), ServerError> {
        let _ = self.child.wait().await;
        self.group = None;
        let deadline = Instant::now() + STOP_GRACE;
        while accepts_connections(url).await {
            if Instant::now() >= deadline {
                return Err(ServerError::NotInForeground);
            }
            tokio::time::sleep(POLL).await;
        }
        self.child = start(&self.command, &self.env, &self.log)?;
        self.group = self.child.id();
        self.wait_ready(url, timeout).await
    }

    /// Waits until the URL accepts connections. A command that exits with success may have started
    /// the server in the background (`docker compose up -d`), so only a failure ends the wait.
    pub async fn wait_ready(&mut self, url: &Uri, timeout: Duration) -> Result<(), ServerError> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Ok(Some(status)) = self.child.try_wait()
                && !status.success()
            {
                return Err(ServerError::ExitedEarly(status));
            }
            if accepts_connections(url).await {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ServerError::NotReady {
                    url: url.to_string(),
                    seconds: timeout.as_secs(),
                });
            }
            tokio::time::sleep(POLL).await;
        }
    }

    /// The last `count` lines the server printed.
    pub fn log_tail(&self, count: usize) -> Vec<String> {
        let Ok(log) = self.log.lock() else {
            return Vec::new();
        };
        log.iter()
            .skip(log.len().saturating_sub(count))
            .cloned()
            .collect()
    }

    /// Asks the whole process group to stop, then kills whatever is left after a grace period.
    pub async fn stop(mut self) {
        let Some(group) = self.group else { return };
        signal_group(group, GroupSignal::Terminate);
        let deadline = Instant::now() + STOP_GRACE;
        while Instant::now() < deadline {
            // Reap the shell, or it would keep the group alive as a zombie.
            let exited = matches!(self.child.try_wait(), Ok(Some(_)));
            if exited && !group_exists(group) {
                self.group = None;
                return;
            }
            tokio::time::sleep(POLL).await;
        }
        signal_group(group, GroupSignal::Kill);
        let _ = self.child.kill().await;
        self.group = None;
    }
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        if let Some(group) = self.group {
            signal_group(group, GroupSignal::Kill);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupSignal {
    Terminate,
    Kill,
}

#[cfg(unix)]
fn group_pid(group: u32) -> Option<rustix::process::Pid> {
    i32::try_from(group)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
}

#[cfg(unix)]
fn signal_group(group: u32, signal: GroupSignal) {
    let signal = match signal {
        GroupSignal::Terminate => rustix::process::Signal::TERM,
        GroupSignal::Kill => rustix::process::Signal::KILL,
    };
    if let Some(pid) = group_pid(group) {
        // An error means the group is already gone.
        let _ = rustix::process::kill_process_group(pid, signal);
    }
}

#[cfg(unix)]
fn group_exists(group: u32) -> bool {
    group_pid(group).is_some_and(|pid| rustix::process::test_kill_process_group(pid).is_ok())
}

/// Windows has no process groups to signal; `taskkill /T` ends the process tree.
#[cfg(not(unix))]
fn signal_group(group: u32, signal: GroupSignal) {
    let mut taskkill = std::process::Command::new("taskkill");
    taskkill.args(["/T", "/PID", &group.to_string()]);
    if signal == GroupSignal::Kill {
        taskkill.arg("/F");
    }
    let _ = taskkill
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(unix))]
fn group_exists(_group: u32) -> bool {
    false
}

fn start(command: &str, env: &[(String, String)], log: &Log) -> Result<Child, ServerError> {
    let mut shell = shell(command);
    shell
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // `npm start` runs the server as a grandchild. A group of its own lets us stop them all.
    #[cfg(unix)]
    shell.process_group(0);
    let mut child = shell.spawn().map_err(|source| ServerError::Spawn {
        command: command.to_owned(),
        source,
    })?;
    if let Some(stdout) = child.stdout.take() {
        collect_lines(stdout, Arc::clone(log));
    }
    if let Some(stderr) = child.stderr.take() {
        collect_lines(stderr, Arc::clone(log));
    }
    Ok(child)
}

fn collect_lines(stream: impl AsyncRead + Unpin + Send + 'static, log: Log) {
    tokio::spawn(async move {
        let mut reader = BufReader::new(stream);
        let mut line = Vec::new();
        // Read bytes, not UTF-8 lines: one invalid byte must not end the capture, because a server
        // whose pipe is no longer drained eventually blocks on its own logging.
        while let Ok(read) = reader.read_until(b'\n', &mut line).await {
            if read == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&line).trim_end().to_owned();
            line.clear();
            if let Ok(mut log) = log.lock() {
                if log.len() == LOG_LINES {
                    log.pop_front();
                }
                log.push_back(text);
            }
        }
    });
}
