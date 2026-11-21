//! Action execution boundary. Event fields only enter the bounded JSON stdin.
use crate::notification::Notification;
use crate::rules::{Action, RuleEngine, Target};
use crate::state::Error;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const OUTPUT_LIMIT: usize = 16384;
#[derive(Debug)]
pub struct ProcessOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
pub trait ProcessRunner {
    fn run(
        &self,
        program: &str,
        args: &[OsString],
        input: &[u8],
        timeout: Duration,
    ) -> Result<ProcessOutput, Error>;
}
pub struct SystemRunner;
impl ProcessRunner for SystemRunner {
    fn run(
        &self,
        program: &str,
        args: &[OsString],
        input: &[u8],
        timeout: Duration,
    ) -> Result<ProcessOutput, Error> {
        bounded_process(program, args, input, timeout)
    }
}
fn bounded_read(reader: impl Read, limit: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    reader.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(format!("process output exceeds {limit} bytes").into());
    }
    Ok(bytes)
}
pub fn bounded_process(
    program: &str,
    args: &[OsString],
    input: &[u8],
    timeout: Duration,
) -> Result<ProcessOutput, Error> {
    bounded_process_environment(program, args, input, timeout, false, OUTPUT_LIMIT)
}
pub(crate) fn privileged_process(
    program: &str,
    args: &[OsString],
    timeout: Duration,
) -> Result<ProcessOutput, Error> {
    privileged_process_limit(program, args, timeout, OUTPUT_LIMIT)
}

pub(crate) fn privileged_process_limit(
    program: &str,
    args: &[OsString],
    timeout: Duration,
    limit: usize,
) -> Result<ProcessOutput, Error> {
    bounded_process_environment(program, args, b"", timeout, true, limit)
}
fn bounded_process_environment(
    program: &str,
    args: &[OsString],
    input: &[u8],
    timeout: Duration,
    clear: bool,
    output_limit: usize,
) -> Result<ProcessOutput, Error> {
    let mut command = Command::new(program);
    if clear {
        command.env_clear();
    }
    let mut child = command
        .args(args)
        .env("LC_ALL", "C")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or("process stdin missing")?;
    let stdout = child.stdout.take().ok_or("process stdout missing")?;
    let stderr = child.stderr.take().ok_or("process stderr missing")?;
    let payload = input.to_vec();
    let (tx, rx) = mpsc::channel();
    let out_tx = tx.clone();
    let err_tx = tx.clone();
    let writer = thread::spawn(move || {
        let _ = tx.send((
            0,
            stdin
                .write_all(&payload)
                .map(|_| Vec::new())
                .map_err(|e| -> Error { e.into() }),
        ));
    });
    let out = thread::spawn(move || {
        let _ = out_tx.send((1, bounded_read(stdout, output_limit)));
    });
    let err = thread::spawn(move || {
        let _ = err_tx.send((2, bounded_read(stderr, OUTPUT_LIMIT)));
    });
    let deadline = Instant::now() + timeout;
    let mut outputs: [Option<Vec<u8>>; 3] = [None, None, None];
    let result = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok((n, Ok(bytes))) => outputs[n] = Some(bytes),
            Ok((_, Err(e))) => break Err(e),
            Err(mpsc::RecvTimeoutError::Disconnected) if outputs.iter().any(Option::is_none) => {
                break Err("process output interrupted".into())
            }
            _ => {}
        }
        match child.try_wait() {
            Ok(Some(status)) if outputs.iter().all(Option::is_some) => {
                break Ok(ProcessOutput {
                    success: status.success(),
                    stdout: outputs[1].take().unwrap_or_default(),
                    stderr: outputs[2].take().unwrap_or_default(),
                })
            }
            Ok(_) => {}
            Err(e) => break Err(e.into()),
        }
        if Instant::now() >= deadline {
            break Err("process timed out".into());
        }
        if outputs.iter().all(Option::is_some) {
            thread::sleep(Duration::from_millis(20));
        }
    };
    if result.is_err() {
        if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = writer.join();
    let _ = out.join();
    let _ = err.join();
    result
}
pub fn ssh_args(target: &Target) -> Result<Vec<OsString>, Error> {
    target.validate()?;
    let mut args: Vec<OsString> = [
        "-F",
        "/dev/null",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "PasswordAuthentication=no",
        "-o",
        "KbdInteractiveAuthentication=no",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ServerAliveInterval=3",
        "-o",
        "ServerAliveCountMax=1",
        "-o",
        "LogLevel=ERROR",
        "-o",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    // Separate option argument; validated paths contain no newline or traversal.
    let pinned = target
        .known_hosts_file
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    args.push(format!("UserKnownHostsFile=\"{pinned}\"").into());
    args.extend([
        OsString::from("-i"),
        target.identity_file.as_os_str().to_owned(),
        "-p".into(),
        target.port.to_string().into(),
        "-l".into(),
        target.user.clone().into(),
        "--".into(),
        target.host.clone().into(),
    ]);
    args.push(format!("{} notify receive", target.receiver_binary).into());
    Ok(args)
}
pub struct ActionExecutor<R = SystemRunner> {
    pub runner: R,
}
impl Default for ActionExecutor {
    fn default() -> Self {
        Self {
            runner: SystemRunner,
        }
    }
}
impl<R: ProcessRunner> ActionExecutor<R> {
    pub fn execute(
        &self,
        action: &Action,
        engine: &RuleEngine,
        notification: &Notification,
    ) -> Result<(), Error> {
        let bytes = notification.encode()?;
        match action {
            Action::Console => {
                let mut out = std::io::stdout().lock();
                out.write_all(&bytes)?;
                out.write_all(b"\n")?;
                out.flush()?;
            }
            Action::Ssh { target } => {
                let target = engine.targets.get(target).ok_or("SSH target missing")?;
                let output =
                    self.runner
                        .run("ssh", &ssh_args(target)?, &bytes, Duration::from_secs(15))?;
                if output.stdout.len() > OUTPUT_LIMIT || output.stderr.len() > OUTPUT_LIMIT {
                    return Err("SSH output exceeds limit".into());
                }
                if !output.success {
                    return Err("SSH action failed; receiver delivery is unconfirmed (check target/key/host key/receiver)".into());
                }
                if output.stdout != b"received\n" {
                    return Err(
                        "SSH receiver acknowledgement is missing; delivery is unconfirmed".into(),
                    );
                }
            }
        }
        Ok(())
    }
}
