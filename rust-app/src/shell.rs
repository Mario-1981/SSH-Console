use crate::models::{ExecutionLog, JumpHost, UserCertificateSecret};
use crate::AppState;
use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::{mpsc, RwLock};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct ShellTicket {
    pub user_id: String,
    pub username: String,
    pub server_id: Option<String>,
    pub server_label: String,
    pub ip_address: String,
    pub port: u16,
    pub ssh_user: String,
    pub certificate_id: String,
    pub passphrase: Option<Zeroizing<String>>,
    pub ignore_host_key: bool,
    pub post_quantum_kex: String,
    pub jump_hosts: Vec<JumpHost>,
    pub cols: u16,
    pub rows: u16,
    pub expires_at: Instant,
}

#[derive(Default)]
pub struct ShellTicketStore {
    inner: RwLock<HashMap<String, ShellTicket>>,
}

impl ShellTicketStore {
    pub async fn issue(&self, mut ticket: ShellTicket) -> String {
        let mut bytes = [0u8; 24];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
        let token = hex::encode(bytes);

        ticket.cols = ticket.cols.clamp(20, 400);
        ticket.rows = ticket.rows.clamp(8, 200);
        ticket.expires_at = Instant::now() + Duration::from_secs(30);

        let mut guard = self.inner.write().await;
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(token.clone(), ticket);
        token
    }

    pub async fn consume(&self, token: &str) -> Option<ShellTicket> {
        if token.is_empty() {
            return None;
        }
        let mut guard = self.inner.write().await;
        let now = Instant::now();
        guard.retain(|_, v| v.expires_at > now);
        guard.remove(token).filter(|t| t.expires_at > now)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellTicketRequest {
    pub server_id: Option<String>,
    pub ip_address: Option<String>,
    pub port: Option<u16>,
    pub ssh_user: Option<String>,
    #[serde(alias = "ignore_host_key")]
    pub ignore_host_key: Option<bool>,
    #[serde(default, alias = "post_quantum_kex")]
    pub post_quantum_kex: Option<String>,
    #[serde(default, alias = "jump_hosts")]
    pub jump_hosts: Option<Vec<JumpHost>>,
    pub certificate_id: String,
    #[serde(default, alias = "key_passphrase", alias = "keyPassphrase")]
    pub passphrase: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellTicketResponse {
    pub ticket: String,
    pub target_ip: String,
    pub target_port: u16,
    pub ssh_user: String,
    pub server_label: String,
    pub jump_hosts: Vec<JumpHost>,
    pub post_quantum_kex: String,
    pub certificate_name: String,
    pub openssh_available: bool,
}

#[derive(Deserialize)]
struct ClientWsMsg {
    #[serde(rename = "type")]
    kind: String,
    data: Option<String>,
    cols: Option<u16>,
    rows: Option<u16>,
}

fn open_posix_pty(cols: u16, rows: u16) -> Result<(OwnedFd, String), String> {
    unsafe {
        let raw_master = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        if raw_master < 0 {
            return Err("posix_openpt fehlgeschlagen.".into());
        }
        let master = OwnedFd::from_raw_fd(raw_master);
        if libc::grantpt(master.as_raw_fd()) != 0 {
            return Err("grantpt fehlgeschlagen.".into());
        }
        if libc::unlockpt(master.as_raw_fd()) != 0 {
            return Err("unlockpt fehlgeschlagen.".into());
        }
        let name_ptr = libc::ptsname(master.as_raw_fd());
        if name_ptr.is_null() {
            return Err("ptsname fehlgeschlagen.".into());
        }
        let slave_path = CStr::from_ptr(name_ptr)
            .to_string_lossy()
            .into_owned();

        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let _ = libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws);

        Ok((master, slave_path))
    }
}

fn set_pty_size(master_fd: i32, child_pid: i32, cols: u16, rows: u16) {
    let ws = libc::winsize {
        ws_row: rows.clamp(8, 200),
        ws_col: cols.clamp(20, 400),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        let _ = libc::ioctl(master_fd, libc::TIOCSWINSZ as _, &ws);
        if child_pid > 0 {
            let _ = libc::kill(-child_pid, libc::SIGWINCH);
        }
    }
}

pub async fn handle_ssh_websocket(
    socket: WebSocket,
    state: Arc<AppState>,
    ticket: ShellTicket,
    cert: UserCertificateSecret,
    private_key_plain: Zeroizing<Vec<u8>>,
    passphrase_plain: Option<Zeroizing<String>>,
) {
    let started = Instant::now();
    let (mut ws_tx, mut ws_rx) = socket.split();

    let tmp_dir = match TempDir::new() {
        Ok(d) => d,
        Err(e) => {
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("Temp-Verzeichnis fehlgeschlagen: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };

    if let Err(e) = fs::set_permissions(tmp_dir.path(), fs::Permissions::from_mode(0o700)) {
        let _ = ws_tx
            .send(Message::Text(
                json!({ "type": "error", "message": format!("chmod 0700 fehlgeschlagen: {e}") })
                    .to_string(),
            ))
            .await;
        return;
    }

    let key_path = tmp_dir.path().join("zertifikat");
    let pub_path = tmp_dir.path().join("zertifikat.pub");
    let cert_path = tmp_dir.path().join("zertifikat-cert.pub");
    let pass_path = tmp_dir.path().join("passphrase");
    let askpass_path = tmp_dir.path().join("askpass.sh");
    let ssh_config_path = tmp_dir.path().join("ssh_config");
    let kex_log_path = tmp_dir.path().join("kex.log");
    let _ = fs::write(&kex_log_path, b"");
    let _ = fs::set_permissions(&kex_log_path, fs::Permissions::from_mode(0o600));
    let has_cert = !cert.certificate.trim().is_empty();
    let effective_pass = passphrase_plain.as_deref().filter(|p| !p.is_empty());

    let wipe_secrets = || {
        let _ = fs::write(&key_path, vec![0u8; private_key_plain.len()]);
        let _ = fs::remove_file(&ssh_config_path);
        let _ = fs::remove_file(&kex_log_path);
        if pass_path.exists() {
            let len = effective_pass.map(|p| p.len()).unwrap_or(16).max(16);
            let _ = fs::write(&pass_path, vec![0u8; len]);
            let _ = fs::remove_file(&pass_path);
        }
        let _ = fs::remove_file(&askpass_path);
    };

    if let Err(e) = (if private_key_plain.ends_with(b"\n") {
        fs::write(&key_path, private_key_plain.as_slice())
    } else {
        let mut key_with_nl = Zeroizing::new(Vec::with_capacity(private_key_plain.len() + 1));
        key_with_nl.extend_from_slice(private_key_plain.as_slice());
        key_with_nl.push(b'\n');
        fs::write(&key_path, key_with_nl.as_slice())
    })
        .and_then(|_| fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)))
        .and_then(|_| fs::write(&pub_path, cert.public_key.as_bytes()))
        .and_then(|_| {
            if has_cert {
                fs::write(&cert_path, cert.certificate.as_bytes())
            } else {
                Ok(())
            }
        })
        .and_then(|_| {
            if let Some(pass) = effective_pass {
                let pass_line = Zeroizing::new(format!("{pass}\n"));
                fs::write(&pass_path, pass_line.as_bytes())?;
                fs::set_permissions(&pass_path, fs::Permissions::from_mode(0o600))?;
                let script = "#!/bin/sh\ncat \"$TRIXIESSH_PASS_FILE\"\n";
                fs::write(&askpass_path, script.as_bytes())?;
                fs::set_permissions(&askpass_path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        })
    {
        wipe_secrets();
        let _ = ws_tx
            .send(Message::Text(
                json!({ "type": "error", "message": format!("Schlüsseldateien konnten nicht vorbereitet werden: {e}") })
                    .to_string(),
            ))
            .await;
        return;
    }

    let (master_fd, slave_path) = match open_posix_pty(ticket.cols, ticket.rows) {
        Ok(pair) => pair,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("PTY konnte nicht geöffnet werden: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };

    let slave_file = match fs::OpenOptions::new().read(true).write(true).open(&slave_path) {
        Ok(f) => f,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("PTY-Slave konnte nicht geöffnet werden: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };

    let stdin_fd = match slave_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("PTY clone fehlgeschlagen: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };
    let stdout_fd = match slave_file.try_clone() {
        Ok(f) => f,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("PTY clone fehlgeschlagen: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };

    let known_hosts_path = if ticket.ignore_host_key {
        None
    } else {
        match crate::ssh::user_known_hosts_path(&state.data_dir, &ticket.user_id) {
            Ok(p) => Some(p),
            Err(e) => {
                wipe_secrets();
                let _ = ws_tx
                    .send(Message::Text(
                        json!({ "type": "error", "message": format!("known_hosts konnte nicht vorbereitet werden: {e}") })
                            .to_string(),
                    ))
                    .await;
                return;
            }
        }
    };

    let proxy_jump_spec = crate::ssh::format_proxy_jump_spec(&ticket.jump_hosts);
    let jump_display = if proxy_jump_spec.is_empty() {
        String::new()
    } else {
        format!(" -J {proxy_jump_spec}")
    };

    let host_key_display = if ticket.ignore_host_key {
        "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null"
    } else {
        "-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=<known_hosts>"
    };

    let kex_algorithms = match crate::ssh::resolve_kex_algorithms_option(&ticket.post_quantum_kex) {
        Ok(k) => k,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": e }).to_string(),
                ))
                .await;
            return;
        }
    };
    let kex_display = match &kex_algorithms {
        Some(k) => format!(" -o KexAlgorithms={k}"),
        None => String::new(),
    };

    let ssh_invocation = if has_cert {
        format!(
            "ssh -tt -i zertifikat -o CertificateFile=zertifikat-cert.pub -o IdentitiesOnly=yes{kex_display} {host_key_display}{jump_display} -p {} {}@{}",
            ticket.port, ticket.ssh_user, ticket.ip_address
        )
    } else {
        format!(
            "ssh -tt -i zertifikat -o IdentitiesOnly=yes{kex_display} {host_key_display}{jump_display} -p {} {}@{}",
            ticket.port, ticket.ssh_user, ticket.ip_address
        )
    };

    let mut cmd = StdCommand::new("/usr/bin/ssh");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", tmp_dir.path())
        .env("TERM", "xterm-256color")
        .env("LANG", "C.UTF-8");

    if effective_pass.is_some() {
        cmd.env("SSH_ASKPASS", &askpass_path)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", "none:0")
            .env("TRIXIESSH_PASS_FILE", &pass_path);
    }

    if !ticket.jump_hosts.is_empty() {
        let cfg_path = match crate::ssh::write_ephemeral_ssh_config(
            tmp_dir.path(),
            &key_path,
            if has_cert { Some(cert_path.as_path()) } else { None },
            ticket.ignore_host_key,
            known_hosts_path.as_deref(),
            kex_algorithms.as_deref(),
            effective_pass.is_some(),
            true,
        ) {
            Ok(p) => p,
            Err(e) => {
                wipe_secrets();
                let _ = ws_tx
                    .send(Message::Text(
                        json!({ "type": "error", "message": e }).to_string(),
                    ))
                    .await;
                return;
            }
        };
        let Some(proxy_cmd) =
            crate::ssh::build_jump_proxy_command("/usr/bin/ssh", &cfg_path, &ticket.jump_hosts)
        else {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": "Ungültige Jumphost-Konfiguration." })
                        .to_string(),
                ))
                .await;
            return;
        };
        cmd.arg("-tt")
            .arg("-v")
            .arg("-E")
            .arg(&kex_log_path)
            .arg("-F")
            .arg(&cfg_path)
            .arg("-o")
            .arg(format!("ProxyCommand={proxy_cmd}"))
            .arg("-p")
            .arg(ticket.port.to_string())
            .arg(format!("{}@{}", ticket.ssh_user, ticket.ip_address))
            .stdin(Stdio::from(stdin_fd))
            .stdout(Stdio::from(stdout_fd))
            .stderr(Stdio::from(slave_file));
    } else {
        cmd.arg("-tt")
            .arg("-v")
            .arg("-E")
            .arg(&kex_log_path)
            .arg("-i")
            .arg(&key_path);

        if has_cert {
            cmd.arg("-o")
                .arg(format!("CertificateFile={}", cert_path.display()));
        }

        cmd.arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("PasswordAuthentication=no")
            .arg("-o")
            .arg("KbdInteractiveAuthentication=no");

        if let Some(ref kex) = kex_algorithms {
            cmd.arg("-o").arg(format!("KexAlgorithms={kex}"));
        }

        if ticket.ignore_host_key {
            cmd.arg("-o")
                .arg("StrictHostKeyChecking=no")
                .arg("-o")
                .arg("UserKnownHostsFile=/dev/null");
        } else if let Some(ref kh_path) = known_hosts_path {
            cmd.arg("-o")
                .arg("StrictHostKeyChecking=accept-new")
                .arg("-o")
                .arg(format!("UserKnownHostsFile={}", kh_path.display()))
                .arg("-o")
                .arg("HashKnownHosts=no");
        }

        cmd.arg("-o")
            .arg("ConnectTimeout=10")
            .arg("-o")
            .arg("ServerAliveInterval=30")
            .arg("-o")
            .arg("ServerAliveCountMax=3")
            .arg("-p")
            .arg(ticket.port.to_string())
            .arg(format!("{}@{}", ticket.ssh_user, ticket.ip_address))
            .stdin(Stdio::from(stdin_fd))
            .stdout(Stdio::from(stdout_fd))
            .stderr(Stdio::from(slave_file));
    }

    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let _ = libc::ioctl(0, libc::TIOCSCTTY as _, 0);
            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            wipe_secrets();
            let _ = ws_tx
                .send(Message::Text(
                    json!({ "type": "error", "message": format!("OpenSSH konnte nicht gestartet werden: {e}") })
                        .to_string(),
                ))
                .await;
            return;
        }
    };

    let child_pid = child.id() as i32;
    let master_raw = master_fd.as_raw_fd();

    let master_writer_fd = unsafe { libc::dup(master_raw) };
    if master_writer_fd < 0 {
        let _ = child.kill();
        let _ = child.wait();
        wipe_secrets();
        return;
    }

    let mut reader_file = fs::File::from(master_fd);
    let mut writer_file = unsafe { fs::File::from_raw_fd(master_writer_fd) };

    let _ = ws_tx
        .send(Message::Text(
            json!({
                "type": "ready",
                "mode": "openssh-live",
                "target": format!("{}@{}:{}", ticket.ssh_user, ticket.ip_address, ticket.port),
                "jumpHosts": &ticket.jump_hosts,
                "postQuantumKex": &ticket.post_quantum_kex,
                "certificateName": cert.name,
            })
            .to_string(),
        ))
        .await;

    enum PtyCommand {
        Input(Vec<u8>),
        Resize(u16, u16),
    }

    let (out_tx, mut out_rx) = mpsc::channel::<String>(256);
    let (in_tx, mut in_rx) = mpsc::channel::<PtyCommand>(256);

    let reader_task = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader_file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if out_tx.blocking_send(text).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let writer_task = tokio::task::spawn_blocking(move || {
        while let Some(cmd_msg) = in_rx.blocking_recv() {
            match cmd_msg {
                PtyCommand::Input(bytes) => {
                    if writer_file.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = writer_file.flush();
                }
                PtyCommand::Resize(cols, rows) => {
                    set_pty_size(writer_file.as_raw_fd(), child_pid, cols, rows);
                }
            }
        }
    });

    let mut exit_reason = String::from("Interaktive SSH-Sitzung beendet");
    let mut kex_tick = tokio::time::interval(Duration::from_millis(150));
    let mut kex_polls: u32 = 0;
    let mut detected_kex = String::new();
    let mut kex_emitted = false;

    loop {
        tokio::select! {
            _ = kex_tick.tick(), if !kex_emitted && kex_polls < 100 => {
                kex_polls += 1;
                if let Ok(raw) = fs::read_to_string(&kex_log_path) {
                    let (neg, _) = crate::ssh::parse_ssh_debug_log(&raw);
                    if let Some(alg) = neg {
                        let pq_active = crate::ssh::is_post_quantum_kex_algorithm(&alg);
                        detected_kex = alg.clone();
                        kex_emitted = true;
                        if let Some(ref sid) = ticket.server_id {
                            let _ = state.db.record_server_last_kex(sid, &alg);
                        }
                        let _ = ws_tx
                            .send(Message::Text(
                                json!({
                                    "type": "kex",
                                    "negotiatedKex": alg,
                                    "postQuantumActive": pq_active,
                                })
                                .to_string(),
                            ))
                            .await;
                    }
                }
            }
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(text) => {
                        if ws_tx.send(Message::Text(json!({ "type": "output", "data": text }).to_string())).await.is_err() {
                            exit_reason = "Verbindung vom Browser getrennt".into();
                            break;
                        }
                    }
                    None => {
                        break;
                    }
                }
            }
            maybe_ws = ws_rx.next() => {
                match maybe_ws {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(parsed) = serde_json::from_str::<ClientWsMsg>(&txt) {
                            match parsed.kind.as_str() {
                                "input" => {
                                    if let Some(data) = parsed.data {
                                        if in_tx.send(PtyCommand::Input(data.into_bytes())).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                                "resize" => {
                                    let cols = parsed.cols.unwrap_or(100);
                                    let rows = parsed.rows.unwrap_or(30);
                                    let _ = in_tx.send(PtyCommand::Resize(cols, rows)).await;
                                }
                                "ping" => {
                                    let _ = ws_tx.send(Message::Text(json!({ "type": "pong" }).to_string())).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => {
                        exit_reason = "Verbindung vom Browser getrennt".into();
                        break;
                    }
                    Some(Err(_)) => {
                        exit_reason = "WebSocket-Verbindungsfehler".into();
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    drop(in_tx);

    let exit_code = match child.try_wait() {
        Ok(Some(status)) => status.code().unwrap_or(0),
        _ => {
            unsafe {
                let _ = libc::kill(-child_pid, libc::SIGHUP);
                let _ = libc::kill(-child_pid, libc::SIGTERM);
            }
            let _ = child.kill();
            child
                .wait()
                .ok()
                .and_then(|s| s.code())
                .unwrap_or(0)
        }
    };

    let mut stderr_text = String::new();
    if let Ok(raw) = fs::read_to_string(&kex_log_path) {
        let (neg, err_lines) = crate::ssh::parse_ssh_debug_log(&raw);
        if let Some(alg) = neg {
            if !kex_emitted {
                let pq_active = crate::ssh::is_post_quantum_kex_algorithm(&alg);
                detected_kex = alg.clone();
                if let Some(ref sid) = ticket.server_id {
                    let _ = state.db.record_server_last_kex(sid, &alg);
                }
                let _ = ws_tx
                    .send(Message::Text(
                        json!({
                            "type": "kex",
                            "negotiatedKex": alg,
                            "postQuantumActive": pq_active,
                        })
                        .to_string(),
                    ))
                    .await;
            }
        }
        if exit_code != 0 && !err_lines.is_empty() {
            stderr_text = err_lines.join("\n");
            let _ = ws_tx
                .send(Message::Text(
                    json!({
                        "type": "output",
                        "data": format!("\r\n\x1b[31m{}\x1b[0m\r\n", err_lines.join("\r\n")),
                    })
                    .to_string(),
                ))
                .await;
        }
    }

    let _ = ws_tx
        .send(Message::Text(
            json!({
                "type": "exit",
                "code": exit_code,
                "reason": format!("{exit_reason} (Exit-Code {exit_code})"),
            })
            .to_string(),
        ))
        .await;
    let _ = ws_tx.close().await;

    let _ = reader_task.await;
    let _ = writer_task.await;

    // Privatschlüssel und ggf. Passwortdatei vor dem Entfernen des TempDir mit Nullen überschreiben
    wipe_secrets();

    let log = ExecutionLog {
        id: uuid::Uuid::new_v4().to_string(),
        user_id: ticket.user_id,
        username: ticket.username,
        command_id: "interactive-shell".into(),
        command_name: "SSH-Shell (Interaktiv)".into(),
        command_text: "interactive-shell".into(),
        target_ip: ticket.ip_address,
        target_port: ticket.port,
        ssh_user: ticket.ssh_user,
        server_label: ticket.server_label,
        certificate_id: cert.id,
        certificate_key_id: if cert.key_id.is_empty() {
            cert.name
        } else {
            cert.key_id
        },
        mode: "openssh-live".into(),
        ssh_invocation,
        exit_code,
        stdout: exit_reason,
        stderr: stderr_text,
        duration_ms: started.elapsed().as_millis() as u64,
        negotiated_kex: detected_kex,
        executed_at: chrono::Utc::now().to_rfc3339(),
    };
    let _ = state.db.insert_log(&log);
}
