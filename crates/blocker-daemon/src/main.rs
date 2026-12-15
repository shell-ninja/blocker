use blocker_daemon::{crx_server, engine, ipc_server, notify, protect, redirect, rulesmgr};

use std::fs;
#[cfg(unix)]
use std::io::Read;
use std::io::{self, Write};
use std::process::Command;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::sync::watch;

use blocker_core::analytics::Analytics;
use blocker_core::config::{
    parse_endpoint, parse_time_hm, redirect_host, valid_redirect_url, Config, LockMode,
};
use blocker_core::curfew::{Curfew, CurfewAction, CurfewConfig};
use blocker_core::shield::BrowserShieldPolicy;
use blocker_core::ipc::{IpcPayload, IpcRequest, IpcResponse};
use blocker_core::lock::{AuthRecord, Lock};
use blocker_core::rules::{builtin_bypass_domains, parse_rule_line, parse_text, RuleSet};
use blocker_core::{embedded, paths, vault, VERSION};

use crx_server::{prepare_extension_packages, start_crx_server, CrxServerState};
use engine::{start_dns_server, DnsEngine};
use ipc_server::{start_ipc_server, DaemonCtx};
use notify::Notifier;
use redirect::{start_redirector, RedirectorState};
use rulesmgr::RulesMgr;

fn print_help() {
    println!(
        "blocker-daemon {VERSION} — Cross-platform DNS & Browser-Shield Blocker\n\n\
         USAGE:\n\
           blocker-daemon <command> [options]\n\n\
         COMMANDS:\n\
           daemon                  Run foreground DNS proxy & tamper-protection service\n\
           service                 Run as Windows Service (LocalSystem)\n\
           guard                   Watchdog health check & self-healing\n\
           install [options]       Install/upgrade service, vault, policies, and firewall\n\
           uninstall               Authorized uninstall (requires Lock Ratchet)\n\
           start                   Start system service\n\
           stop [--upgrade]        Authorized stop (requires Lock Ratchet)\n\
           status                  Show protection status & health matrix\n\
           check <host>            Check whether a host is blocked or SafeSearch-rewritten\n\
           add <rule>...           Add block rules (instant, no password required)\n\
           remove <rule>...        Remove block rules (requires Lock Ratchet)\n\
           allow <rule>...         Add whitelist exceptions (requires Lock Ratchet)\n\
           unallow <rule>...       Remove whitelist exceptions (instant)\n\
           unblock <domain>        Unblock and whitelist a domain (requires Lock Ratchet)\n\
           list                    Show rules (requires Lock Ratchet when hide_rules=yes)\n\
           unlock-request          Start delayed unlock countdown\n\
           unlock-cancel           Cancel active unlock countdown\n\
           test-alert              Test desktop notifications\n\
           lint <file>             Validate a rules file\n\
           diagnostics             Print full JSON diagnostics\n\
           version                 Print version"
    );
}

#[cfg(unix)]
fn send_ipc(req: &IpcRequest) -> Result<IpcResponse, String> {
    use std::os::unix::net::UnixStream;
    let paths_to_try = [paths::control_sock(), paths::legacy_run_sock()];
    let mut last_err = String::new();
    for p in paths_to_try {
        match UnixStream::connect(&p) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let mut payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
                payload.push(b'\n');
                stream.write_all(&payload).map_err(|e| e.to_string())?;
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let mut resp_bytes = Vec::new();
                stream.read_to_end(&mut resp_bytes).map_err(|e| e.to_string())?;
                return serde_json::from_slice(&resp_bytes)
                    .map_err(|e| format!("invalid daemon response: {}", e));
            }
            Err(e) => last_err = format!("{}: {}", p.display(), e),
        }
    }
    Err(format!("cannot reach blocker-daemon ({})", last_err))
}

#[cfg(windows)]
fn send_ipc(req: &IpcRequest) -> Result<IpcResponse, String> {
    use std::fs::OpenOptions;
    use std::io::BufRead;
    let pipe = paths::control_pipe_name();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&pipe)
        .map_err(|e| format!("cannot reach blocker-daemon pipe {}: {}", pipe, e))?;
    let mut payload = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    payload.push(b'\n');
    file.write_all(&payload).map_err(|e| e.to_string())?;
    file.flush().map_err(|e| e.to_string())?;

    let mut line = String::new();
    let mut reader = io::BufReader::new(file);
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(&line).map_err(|e| format!("invalid daemon response: {}", e))
}

fn prompt_password(prompt: &str) -> String {
    eprint!("{}", prompt);
    let _ = io::stderr().flush();
    let mut s = String::new();
    let _ = io::stdin().read_line(&mut s);
    s.trim_end_matches(&['\r', '\n'][..]).to_string()
}

fn call_with_prompt<F>(make_req: F) -> i32
where
    F: Fn(Option<String>) -> IpcRequest,
{
    match send_ipc(&make_req(None)) {
        Ok(resp) if resp.ok => {
            println!("{}", resp.message);
            0
        }
        Ok(resp) if resp.code == "PASSWORD_REQUIRED" => {
            let pw = prompt_password("Password: ");
            if pw.is_empty() {
                eprintln!("blocker: no password given");
                return 1;
            }
            match send_ipc(&make_req(Some(pw))) {
                Ok(r2) if r2.ok => {
                    println!("{}", r2.message);
                    0
                }
                Ok(r2) => {
                    eprintln!("blocker: {}", r2.message);
                    1
                }
                Err(e) => {
                    eprintln!("blocker: {}", e);
                    1
                }
            }
        }
        Ok(resp) => {
            eprintln!("blocker: {}", resp.message);
            1
        }
        Err(e) => {
            eprintln!("blocker: {}", e);
            1
        }
    }
}

fn random_password() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut buf = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut buf);
    let mut out = String::new();
    for (i, &b) in buf.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(ALPHABET[(b & 31) as usize] as char);
    }
    out
}


async fn query_sntp_unix_secs() -> Option<u64> {
    use tokio::net::UdpSocket;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let mut pkt = [0u8; 48];
    pkt[0] = 0x23; // LI=0, VN=4, Mode=3 (Client)
    for host in ["time.cloudflare.com:123", "pool.ntp.org:123"] {
        if sock.connect(host).await.is_err() {
            continue;
        }
        if sock.send(&pkt).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 48];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut resp)).await
        {
            if n >= 44 {
                let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as u64;
                const NTP_UNIX_OFFSET: u64 = 2_208_988_800;
                if ntp_secs > NTP_UNIX_OFFSET {
                    return Some(ntp_secs - NTP_UNIX_OFFSET);
                }
            }
        }
    }
    None
}

async fn run_daemon_async(mut ext_shutdown: Option<tokio::sync::oneshot::Receiver<()>>) -> i32 {
    let (cfg, warnings) = Config::load(&paths::conf());
    for w in warnings {
        eprintln!("[WARN] {}", w);
    }
    eprintln!(
        "[INFO] blocker-daemon {} starting (lock mode: {})",
        VERSION,
        cfg.lock_mode.as_str()
    );

    let _ = fs::remove_file(paths::disabled_flag());

    let analytics = Arc::new(Analytics::new());
    analytics.load();

    let lock = Arc::new(Lock::new(&cfg));
    lock.load();

    let notifier = Arc::new(Notifier::new(cfg.clone()));
    let redirect_state = Arc::new(RedirectorState::new(cfg.redirect_url.clone()));
    let engine = Arc::new(DnsEngine::new(
        cfg.clone(),
        analytics.clone(),
        Some(redirect_state.clone()),
        Some(notifier.clone()),
    ));

    let mgr = Arc::new(RulesMgr::new(engine.clone(), cfg.block_doh));
    mgr.init();

    let shield_policy = BrowserShieldPolicy::load_from_vault(&cfg);
    let crx_state = Arc::new(CrxServerState::default());
    crx_state.set_analytics(analytics.clone());
    crx_state.sync_shield(&shield_policy, &mgr);
    match prepare_extension_packages(&crx_state, protect::active() || paths::is_dev()) {
        Ok(ext_id) => {
            eprintln!("[INFO] shield extension packed (ID: {})", ext_id);
            let mut cur_cfg = engine.config();
            if cur_cfg.shield_ext_id.is_empty() {
                cur_cfg.shield_ext_id = ext_id;
                engine.update_config(cur_cfg);
            }
            if let Err(e) = start_crx_server(crx_state.clone()).await {
                eprintln!("[WARN] CRX HTTP server failed to bind :19288: {}", e);
            }
        }
        Err(e) => {
            eprintln!("[WARN] CRX package generation failed: {}", e);
        }
    }

    if cfg.redirect {
        match start_redirector(&cfg, redirect_state.clone()).await {
            Ok(()) => {
                let mut host = redirect_host(&cfg.redirect_url);
                if host.starts_with("www.") && host[4..].contains('.') {
                    host = host[4..].to_string();
                }
                if !host.is_empty() {
                    engine.set_exempt(vec![host]);
                }
                eprintln!("[INFO] redirect active -> {}", cfg.redirect_url);
            }
            Err(e) => {
                eprintln!(
                    "[WARN] redirect disabled (cannot bind {}): {}",
                    cfg.redirect_port, e
                );
            }
        }
    }

    if let Err(e) = start_dns_server(engine.clone(), cfg.listen).await {
        eprintln!("[ERROR] {}", e);
        return 1;
    }
    eprintln!("[INFO] DNS proxy listening on {} (UDP+TCP)", cfg.listen);

    let started_at = Instant::now();
    let curfew_cfg = CurfewConfig::load_from_vault(&cfg);
    let curfew = Arc::new(Mutex::new(Curfew::with_curfew_config(curfew_cfg)));
    let (shutdown_tx, mut shutdown_rx) = watch::channel::<Option<i32>>(None);

    let ctx = Arc::new(DaemonCtx {
        engine: engine.clone(),
        mgr: mgr.clone(),
        lock: lock.clone(),
        curfew: curfew.clone(),
        notifier: notifier.clone(),
        redirect_state,
        crx_state,
        analytics: analytics.clone(),
        shield_policy: RwLock::new(shield_policy),
        started_at,
        shutdown_tx,
    });

    if let Err(e) = start_ipc_server(ctx).await {
        eprintln!("[ERROR] IPC server failed: {}", e);
        return 1;
    }

    protect::arm(&engine.config());

    if lock.persisted_wait_state().pending_24h {
        let lock_ntp = lock.clone();
        tokio::spawn(async move {
            if let Some(ntp_unix) = query_sntp_unix_secs().await {
                let local_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                lock_ntp.apply_ntp_skew(ntp_unix, local_unix);
            }
        });
    }

    let mut tick: u64 = 0;
    let mut processed_acc: u32 = 0;
    let mut interval = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = interval.tick() => {
                tick += 1;
                lock.tick();
                mgr.poll(lock.window_open(), false);
                processed_acc |= mgr.take_processed();

                let actions = {
                    let mut c = curfew.lock().unwrap();
                    c.tick(started_at.elapsed().as_millis() as u64)
                };
                for act in actions {
                    match act {
                        CurfewAction::Alert { title, message, expire_secs, urgent } => {
                            notifier.broadcast_alert(&title, &message, expire_secs, urgent);
                        }
                        CurfewAction::Poweroff { reason } => {
                            eprintln!("[WARN] curfew triggering system shutdown: {}", reason);
                            analytics.save_if_dirty();
                            protect::trigger_poweroff();
                        }
                        CurfewAction::LockAndCutNetwork { reason } => {
                            eprintln!("[WARN] curfew enforcing LockAndCutNetwork: {}", reason);
                            engine.set_force_sinkhole(true);
                            protect::lock_sessions();
                        }
                        CurfewAction::ClearCutNetwork => {
                            engine.set_force_sinkhole(false);
                        }
                    }
                }

                let cur_cfg = engine.config();
                if tick.is_multiple_of(2) {
                    protect::maintain_fast(&cur_cfg, processed_acc);
                    processed_acc = 0;
                }
                if tick.is_multiple_of(10) {
                    protect::maintain_slow(&cur_cfg);
                }
                if tick.is_multiple_of(30) {
                    analytics.save_if_dirty();
                }
            }
            Ok(()) = shutdown_rx.changed() => {
                if let Some(code) = *shutdown_rx.borrow() {
                    analytics.save_if_dirty();
                    if code == 99 {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        protect::spawn_uninstall_cleanup();
                        return 0;
                    }
                    return code;
                }
            }
            _ = async {
                if let Some(ref mut rx) = ext_shutdown {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                analytics.save_if_dirty();
                return 0;
            }
        }
    }
}

fn cmd_daemon() -> i32 {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(run_daemon_async(None))
}

#[cfg(windows)]
fn cmd_service() -> i32 {
    use std::ffi::OsString;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    define_windows_service!(ffi_service_main, service_main_impl);

    fn service_main_impl(_args: Vec<OsString>) {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let tx_cell = Arc::new(Mutex::new(Some(tx)));
        let tx_handler = tx_cell.clone();

        let status_handle =
            match service_control_handler::register(blocker_daemon::protect_win::SERVICE_NAME, move |control| {
                match control {
                    ServiceControl::Stop | ServiceControl::Shutdown => {
                        if paths::disabled_flag().exists() || control == ServiceControl::Shutdown {
                            if let Some(sender) = tx_handler.lock().unwrap().take() {
                                let _ = sender.send(());
                            }
                            ServiceControlHandlerResult::NoError
                        } else {
                            // Refuse unauthorized service stop when locked
                            ServiceControlHandlerResult::Other(5)
                        }
                    }
                    ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                    _ => ServiceControlHandlerResult::NotImplemented,
                }
            }) {
                Ok(h) => h,
                Err(_) => return,
            };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let code = rt.block_on(run_daemon_async(Some(rx)));

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(if code == 0 || code == 42 { 0 } else { 1 }),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    if let Err(e) = service_dispatcher::start(blocker_daemon::protect_win::SERVICE_NAME, ffi_service_main) {
        eprintln!("[ERROR] Windows Service dispatcher failed: {}", e);
        return 1;
    }
    0
}

#[cfg(not(windows))]
fn cmd_service() -> i32 {
    cmd_daemon()
}

fn cmd_guard() -> i32 {
    if paths::disabled_flag().exists() {
        return 0;
    }
    if send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok) {
        return 0;
    }
    eprintln!("[WARN] watchdog: daemon is not answering");
    #[cfg(unix)]
    {
        protect::ensure_units();
        if protect::sysctl(&["is-active", "--quiet", "blocker.service"]) == 0 {
            std::thread::sleep(Duration::from_secs(3));
            if !send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok) {
                protect::sysctl(&["kill", "--signal=SIGKILL", "blocker.service"]);
            }
        } else {
            protect::sysctl(&["enable", "blocker.service"]);
            protect::sysctl(&["start", "blocker.service"]);
        }
    }
    #[cfg(windows)]
    {
        let _ = Command::new("sc").args(["start", blocker_daemon::protect_win::SERVICE_NAME]).status();
    }
    0
}

fn is_privileged() -> bool {
    if paths::is_dev() {
        return true;
    }
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        protect::active()
    }
}

#[cfg_attr(not(windows), allow(unused_variables, unused_assignments))]
fn cmd_install(args: &[String]) -> i32 {
    if !is_privileged() {
        eprintln!("blocker: install requires administrator/root privileges");
        return 1;
    }
    let mut cfg = if paths::conf().exists() {
        Config::load(&paths::conf()).0
    } else {
        Config::default()
    };
    let mut upgrade = false;
    let mut random_pw = false;
    let mut pw_stdin = false;
    let mut pw_file: Option<String> = None;
    let mut log_file: Option<String> = None;
    let mut explicit_pw: Option<String> = None;
    #[allow(unused_variables, unused_assignments)]
    #[allow(unused_assignments)]
    let mut enable_autostart = true;
    let mut unblock_items: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next_val = |idx: &mut usize| -> Option<String> {
            if *idx + 1 < args.len() {
                *idx += 1;
                Some(args[*idx].clone())
            } else {
                None
            }
        };
        match a {
            "--" | "--yes" | "-y" => {}
            "--upgrade" => upgrade = true,
            "--mode" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let Some(m) = LockMode::parse(&v) else {
                    eprintln!("blocker: --mode must be password, delay, or both");
                    return 2;
                };
                cfg.lock_mode = m;
            }
            "--delay-hours" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let Ok(h) = v.parse::<u64>() else { return 2; };
                if h == 0 { return 2; }
                cfg.unlock_delay = h * 3600;
            }
            "--window-minutes" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let Ok(m) = v.parse::<u64>() else { return 2; };
                if m == 0 { return 2; }
                cfg.unlock_window = m * 60;
            }
            "--upstream" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let mut ups = Vec::new();
                for part in v.split(',') {
                    if part.trim().is_empty() {
                        continue;
                    }
                    let Some(ep) = parse_endpoint(part, 53) else {
                        eprintln!("blocker: invalid upstream '{}'", part);
                        return 2;
                    };
                    ups.push(ep);
                }
                if !ups.is_empty() {
                    cfg.upstreams = ups;
                }
            }
            "--random-password" => random_pw = true,
            "--password-stdin" => pw_stdin = true,
            "--password-file" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                pw_file = Some(v);
            }
            "--install-log" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                log_file = Some(v);
            }
            "--password" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                explicit_pw = Some(v);
            }
            "--no-firewall" => cfg.firewall = false,
            "--firewall" => cfg.firewall = true,
            "--no-policies" => cfg.browser_policies = false,
            "--policies" => cfg.browser_policies = true,
            "--no-resolver" => cfg.takeover_resolver = false,
            "--resolver" => cfg.takeover_resolver = true,
            "--no-autostart" => enable_autostart = false,
            "--autostart" => enable_autostart = true,
            "--popup" => cfg.popup = true,
            "--no-popup" => cfg.popup = false,
            "--redirect-url" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                if !valid_redirect_url(&v) {
                    eprintln!("blocker: invalid --redirect-url");
                    return 2;
                }
                cfg.redirect_url = v;
            }
            "--no-redirect" => cfg.redirect = false,
            "--curfew" => cfg.curfew = true,
            "--no-curfew" => cfg.curfew = false,
            "--curfew-time" | "--curfew-start" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let Some((h, m)) = parse_time_hm(&v) else { return 2; };
                cfg.curfew_start_hour = h;
                cfg.curfew_start_min = m;
                cfg.curfew = true;
            }
            "--curfew-end" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                let Some((h, m)) = parse_time_hm(&v) else { return 2; };
                cfg.curfew_end_hour = h;
                cfg.curfew_end_min = m;
            }
            "--no-ig-block" => cfg.block_instagram_explore = false,
            "--ig-block" => cfg.block_instagram_explore = true,
            "--no-reddit-block" => cfg.block_reddit_nsfw = false,
            "--reddit-block" => cfg.block_reddit_nsfw = true,
            "--unblock" => {
                let Some(v) = next_val(&mut i) else { return 2; };
                unblock_items.push(v);
            }
            other => {
                eprintln!("blocker: unknown option '{}'", other);
                return 2;
            }
        }
        i += 1;
    }

    #[cfg(unix)]
    let legacy_sock = std::path::PathBuf::from("/run/blocker/control.sock");
    #[cfg(unix)]
    let legacy_running = !paths::is_dev() && legacy_sock.exists() && std::os::unix::net::UnixStream::connect(&legacy_sock).is_ok();
    #[cfg(not(unix))]
    let legacy_running = false;

    if send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok) || legacy_running {
        if upgrade {
            let _ = send_ipc(&IpcRequest::StopDaemon {
                password: None,
                upgrade: true,
            });
            #[cfg(unix)]
            if legacy_running {
                if let Ok(mut s) = std::os::unix::net::UnixStream::connect(&legacy_sock) {
                    let _ = s.write_all(b"UPGRADE\n");
                }
            }
            for _ in 0..15 {
                std::thread::sleep(Duration::from_millis(300));
                let rust_up = send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok);
                #[cfg(unix)]
                let leg_up = legacy_sock.exists() && std::os::unix::net::UnixStream::connect(&legacy_sock).is_ok();
                #[cfg(not(unix))]
                let leg_up = false;
                if !rust_up && !leg_up {
                    break;
                }
            }
            #[cfg(unix)]
            if !paths::is_dev() {
                let active = Command::new("systemctl")
                    .args(["is-active", "--quiet", "blocker.service"])
                    .status()
                    .is_ok_and(|s| s.success());
                if active {
                    let _ = fs::create_dir_all(paths::state_dir());
                    let _ = vault::write_atomic(&paths::disabled_flag(), b"paused\n", 0o600);
                    let _ = Command::new("systemctl").args(["stop", "blocker-guard.timer"]).status();
                    if let Ok(out) = Command::new("systemctl")
                        .args(["show", "-p", "MainPID", "--value", "blocker.service"])
                        .output()
                    {
                        if let Ok(pid) = String::from_utf8_lossy(&out.stdout).trim().parse::<i32>() {
                            if pid > 0 {
                                unsafe { libc::kill(pid, libc::SIGSTOP); }
                                let unit_path = paths::unit_dir().join("blocker.service");
                                protect::set_immutable(&unit_path, false);
                                if let Ok(unit_txt) = fs::read_to_string(&unit_path) {
                                    let cleaned: String = unit_txt
                                        .lines()
                                        .filter(|l| !l.trim_start().starts_with("RefuseManualStop"))
                                        .collect::<Vec<_>>()
                                        .join("\n") + "\n";
                                    let _ = vault::write_atomic(&unit_path, cleaned.as_bytes(), 0o644);
                                    let _ = Command::new("systemctl").arg("daemon-reload").status();
                                }
                                unsafe { libc::kill(pid, libc::SIGKILL); }
                                let _ = Command::new("systemctl").args(["stop", "blocker.service"]).status();
                            }
                        }
                    }
                }
            }
        } else {
            let msg = "blocker is already running; pass --upgrade or stop it first";
            eprintln!("{}", msg);
            if let Some(ref lf) = log_file { let _ = fs::write(lf, msg); }
            return 1;
        }
    }

    #[cfg(unix)]
    for p in [
        paths::conf(),
        paths::keywords(),
        paths::whitelist(),
        paths::auth(),
        paths::baseline(),
        paths::wl_baseline(),
        paths::vault_key(),
    ] {
        if p.exists() {
            protect::set_immutable(&p, false);
        }
    }

    for d in [paths::etc_dir(), paths::state_dir(), paths::vault_dir()] {
        let _ = fs::create_dir_all(&d);
    }

    if !paths::conf().exists() || !upgrade {
        if let Err(e) = vault::write_atomic(&paths::conf(), cfg.serialize().as_bytes(), 0o600) {
            let msg = format!("blocker: cannot write {}: {}", paths::conf().display(), e);
            eprintln!("{}", msg);
            if let Some(ref lf) = log_file { let _ = fs::write(lf, &msg); }
            return 1;
        }
    }

    // Verify embedded blocklist integrity
    let def_kw = embedded::default_keywords();
    let dp = parse_text(&def_kw, false, "embedded");
    let drs = RuleSet::build(&dp.rules, &[]);
    if !dp.warnings.is_empty() || drs.block_rules() < 100 {
        eprintln!("blocker: built-in blocklist integrity check failed");
        return 1;
    }

    if !vault::ensure_key(true) {
        eprintln!("blocker: cannot create rule vault");
        return 1;
    }
    vault::migrate_legacy();
    if !paths::keywords().exists() {
        vault::write(&paths::keywords(), &def_kw, 0o600);
    }
    if !paths::whitelist().exists() {
        vault::write(&paths::whitelist(), &embedded::default_whitelist(), 0o600);
    }

    if !unblock_items.is_empty() {
        for item in unblock_items {
            let t = item.trim().to_ascii_lowercase();
            if t.is_empty() {
                continue;
            }
            for p in [paths::whitelist(), paths::wl_baseline()] {
                let (k, mut cur) = vault::read(&p);
                if matches!(k, vault::VaultKind::Decoded | vault::VaultKind::LegacyDecoded) {
                    if !cur.is_empty() && !cur.ends_with('\n') {
                        cur.push('\n');
                    }
                    cur.push_str(&format!("!{}\n!*.{}\n", t, t));
                    vault::write(&p, &cur, 0o600);
                }
            }
        }
    }

    if cfg.lock_mode != LockMode::Delay && !paths::auth().exists() {
        let mut generated = None;
        let pw = if let Some(p) = explicit_pw {
            p
        } else if random_pw {
            let p = random_password();
            generated = Some(p.clone());
            p
        } else if let Some(ref pfp) = pw_file {
            let raw = fs::read_to_string(pfp).unwrap_or_default();
            let _ = fs::remove_file(pfp);
            raw.trim_end_matches(&['\r', '\n'][..]).to_string()
        } else if pw_stdin {
            let mut s = String::new();
            let _ = io::stdin().read_line(&mut s);
            s.trim_end_matches(&['\r', '\n'][..]).to_string()
        } else {
            let p1 = prompt_password("Choose an unlock password (min 8 chars): ");
            let p2 = prompt_password("Repeat password: ");
            if p1 != p2 {
                eprintln!("blocker: passwords do not match");
                return 1;
            }
            p1
        };
        if pw.len() < 8 || pw.contains(['\t', '\n', '\r']) {
            let msg = "blocker: password must be at least 8 characters without tabs/newlines";
            eprintln!("{}", msg);
            if let Some(ref lf) = log_file { let _ = fs::write(lf, msg); }
            return 1;
        }
        let rec = AuthRecord::create(&pw, cfg.kdf_iterations);
        if vault::write_atomic(&paths::auth(), rec.serialize().as_bytes(), 0o600).is_err() {
            eprintln!("blocker: cannot write {}", paths::auth().display());
            return 1;
        }
        if let Some(g) = generated {
            println!("GENERATED_PASSWORD={}", g);
        }
    }

    let crx_state = CrxServerState::default();
    if let Err(e) = prepare_extension_packages(&crx_state, true) {
        eprintln!("[WARN] extension packing failed: {}", e);
    }

    if !paths::is_dev() {
        let Ok(exe) = std::env::current_exe() else {
            return 1;
        };
        let dest = paths::daemon_bin();
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        #[cfg(unix)]
        let copy_atomic = |src: &std::path::Path, dst: &std::path::Path, mode: u32| -> bool {
            use std::os::unix::fs::PermissionsExt;
            protect::set_immutable(dst, false);
            if let Some(parent) = dst.parent() {
                let _ = fs::create_dir_all(parent);
                protect::set_immutable(parent, false);
            }
            let tmp = dst.with_extension("tmp.install");
            let _ = fs::remove_file(&tmp);
            if fs::copy(src, &tmp).is_err() {
                return false;
            }
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
            if fs::rename(&tmp, dst).is_err() {
                let _ = fs::remove_file(&tmp);
                return false;
            }
            true
        };

        #[cfg(unix)]
        if exe != dest && !copy_atomic(&exe, &dest, 0o755) {
            eprintln!("blocker: cannot copy binary to {}", dest.display());
            return 1;
        }
        #[cfg(windows)]
        if exe != dest {
            blocker_daemon::protect_win::stop_windows_service();
            if dest.exists() {
                let old = dest.with_extension(format!("exe.old.{}", std::process::id()));
                let _ = fs::remove_file(&old);
                let _ = fs::rename(&dest, &old);
            }
            if let Err(e) = fs::copy(&exe, &dest) {
                let msg = format!("blocker: cannot copy binary to {}: {}", dest.display(), e);
                eprintln!("{}", msg);
                if let Some(ref lf) = log_file { let _ = fs::write(lf, &msg); }
                return 1;
            }
        }
        #[cfg(all(not(unix), not(windows)))]
        if exe != dest && fs::copy(&exe, &dest).is_err() {
            eprintln!("blocker: cannot copy binary to {}", dest.display());
            return 1;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
            let legacy_link = paths::legacy_cli_bin();
            if legacy_link != dest {
                protect::set_immutable(&legacy_link, false);
                let _ = fs::remove_file(&legacy_link);
                let _ = std::os::unix::fs::symlink(&dest, &legacy_link);
            }
            if let Some(exe_dir) = exe.parent() {
                let lib_src = exe_dir.join("libtimeprotect.so");
                if lib_src.exists() {
                    let lib_dst = paths::timeprotect_lib();
                    let _ = copy_atomic(&lib_src, &lib_dst, 0o755);
                }
            }
            let old_crx_unit = paths::unit_dir().join("blocker-crxserve.service");
            if old_crx_unit.exists() {
                let _ = Command::new("systemctl")
                    .args(["disable", "--now", "blocker-crxserve.service"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
                protect::set_immutable(&old_crx_unit, false);
                let _ = fs::remove_file(&old_crx_unit);
            }
            let _ = fs::remove_file(paths::disabled_flag());
            for (name, body) in [
                ("blocker.service", embedded::SYSTEMD_SERVICE),
                ("blocker-guard.service", embedded::SYSTEMD_GUARD_SERVICE),
                ("blocker-guard.timer", embedded::SYSTEMD_GUARD_TIMER),
            ] {
                let p = paths::unit_dir().join(name);
                if p.exists() {
                    protect::set_immutable(&p, false);
                }
                let _ = vault::write_atomic(&p, body.as_bytes(), 0o644);
            }
            let _ = Command::new("systemctl").arg("daemon-reload").status();
            let _ = Command::new("systemctl")
                .args(["enable", "--now", "blocker.service"])
                .status();
            let _ = Command::new("systemctl")
                .args(["enable", "--now", "blocker-guard.timer"])
                .status();
        }

        #[cfg(windows)]
        {
            if let (Some(exe_dir), Some(dest_dir)) = (exe.parent(), dest.parent()) {
                for extra in ["blocker-gui.exe", "WebView2Loader.dll", "blocker.ico"] {
                    let s = exe_dir.join(extra);
                    let d = dest_dir.join(extra);
                    if s.exists() && s != d {
                        let _ = fs::copy(&s, &d);
                    }
                }
                blocker_daemon::protect_win::register_windows_integration(dest_dir, enable_autostart);
            }
            let _ = fs::remove_file(paths::disabled_flag());
            if let Err(e) = blocker_daemon::protect_win::install_or_update_service(&dest) {
                let msg = format!("blocker: failed to install/start Windows service: {}", e);
                eprintln!("{}", msg);
                if let Some(ref lf) = log_file { let _ = fs::write(lf, &msg); }
                return 1;
            }
        }

        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(400));
            if send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok) {
                println!("Blocker installed and active.");
                return 0;
            }
        }
        eprintln!("blocker: daemon installed, awaiting startup");
    }
    0
}

fn cmd_check(host: &str) -> i32 {
    if let Ok(resp) = send_ipc(&IpcRequest::CheckHost {
        host: host.to_string(),
    }) {
        if let Some(IpcPayload::Check(c)) = resp.data {
            if c.blocked {
                println!("{} -> BLOCKED ({})", c.host, c.reason);
            } else {
                println!("{} -> {}", c.host, c.reason);
            }
            return 0;
        }
    }
    // Offline fallback
    vault::ensure_key(false);
    let (_, kw_txt) = vault::read(&paths::keywords());
    let (_, wl_txt) = vault::read(&paths::whitelist());
    let mut rules = parse_text(&kw_txt, false, "rules").rules;
    rules.extend(parse_text(&wl_txt, true, "whitelist").rules);
    let rs = RuleSet::build(&rules, &builtin_bypass_domains());
    let v = rs.check(&host.trim().to_ascii_lowercase());
    println!(
        "{} -> {} (offline)",
        host,
        if v.blocked { "BLOCKED" } else { "allowed" }
    );
    0
}

fn collect_rule_lines(args: &[String]) -> Result<Vec<String>, i32> {
    let mut lines = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--file" {
            if i + 1 >= args.len() {
                return Err(2);
            }
            let content = fs::read_to_string(&args[i + 1]).map_err(|e| {
                eprintln!("blocker: cannot read {}: {}", args[i + 1], e);
                1
            })?;
            lines.extend(content.lines().map(|l| l.to_string()));
            i += 2;
        } else if args[i] == "--defaults" {
            lines.extend(embedded::default_keywords().lines().map(|l| l.to_string()));
            i += 1;
        } else {
            lines.push(args[i].clone());
            i += 1;
        }
    }
    Ok(lines)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "help" | "--help" | "-h") {
        print_help();
        std::process::exit(if args.is_empty() { 2 } else { 0 });
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];

    let code = match cmd {
        "version" | "--version" => {
            println!("blocker-daemon {}", VERSION);
            0
        }
        "daemon" => cmd_daemon(),
        "service" => cmd_service(),
        "guard" => cmd_guard(),
        "install" => cmd_install(rest),
        "start" => {
            if !is_privileged() {
                eprintln!("blocker: start requires root/administrator privileges");
                1
            } else {
                let _ = fs::remove_file(paths::disabled_flag());
                #[cfg(unix)]
                {
                    let rc = protect::sysctl(&["start", "blocker.service"]);
                    if rc == 0 { 0 } else { 1 }
                }
                #[cfg(windows)]
                {
                    let st = Command::new("sc")
                        .args(["start", blocker_daemon::protect_win::SERVICE_NAME])
                        .status();
                    if st.is_ok_and(|s| s.success()) { 0 } else { 1 }
                }
            }
        }
        "stop" => {
            let upgrade = rest.first().is_some_and(|a| a == "--upgrade");
            call_with_prompt(|pw| IpcRequest::StopDaemon {
                password: pw,
                upgrade,
            })
        }
        "upgrade" => call_with_prompt(|pw| IpcRequest::StopDaemon {
            password: pw,
            upgrade: true,
        }),
        "uninstall" => {
            if send_ipc(&IpcRequest::Ping).is_ok_and(|r| r.ok) {
                call_with_prompt(|pw| IpcRequest::Uninstall { password: pw })
            } else if paths::disabled_flag().exists() && is_privileged() {
                let cfg = Config::load(&paths::conf()).0;
                protect::disarm(&cfg, true);
                println!("blocker uninstalled");
                0
            } else {
                eprintln!("blocker: daemon is not running; start it first so the lock can be checked");
                1
            }
        }
        "status" => match send_ipc(&IpcRequest::Status) {
            Ok(resp) if resp.ok => {
                if let Some(IpcPayload::Status(st)) = resp.data {
                    println!(
                        "blocker {} ({}) up {}s\n  listening : {}\n  rules     : {} block, {} allow (+{} built-in)\n  queries   : {} total, {} blocked, {} cache hits, {} safesearch\n  curfew    : {} ({} - {})\n  lock      : {}",
                        st.version,
                        st.platform,
                        st.uptime_secs,
                        st.listen_addr,
                        st.block_rules_count,
                        st.allow_rules_count,
                        st.builtin_bypass_count,
                        st.total_queries,
                        st.blocked_queries,
                        st.cache_hits,
                        st.safesearch_rewrites,
                        if st.curfew.enabled { "on" } else { "off" },
                        st.curfew.start_hm,
                        st.curfew.end_hm,
                        st.lock.description
                    );
                }
                0
            }
            Ok(resp) => {
                eprintln!("blocker: {}", resp.message);
                1
            }
            Err(e) => {
                eprintln!("blocker: {}", e);
                1
            }
        },
        "check" => {
            if rest.len() != 1 {
                eprintln!("usage: blocker-daemon check <hostname>");
                2
            } else {
                cmd_check(&rest[0])
            }
        }
        "add" => match collect_rule_lines(rest) {
            Ok(lines) if !lines.is_empty() => call_with_prompt(|pw| IpcRequest::AddRules {
                lines: lines.clone(),
                password: pw,
            }),
            Ok(_) => {
                eprintln!("usage: blocker-daemon add <rule>... | --file <path>");
                2
            }
            Err(c) => c,
        },
        "remove" => match collect_rule_lines(rest) {
            Ok(lines) if !lines.is_empty() => {
                let canons: Vec<String> = lines
                    .iter()
                    .filter_map(|l| parse_rule_line(l).rule.map(|r| r.canon()))
                    .collect();
                call_with_prompt(|pw| IpcRequest::RemoveRules {
                    canons: canons.clone(),
                    password: pw,
                })
            }
            Ok(_) => 2,
            Err(c) => c,
        },
        "allow" => match collect_rule_lines(rest) {
            Ok(lines) if !lines.is_empty() => call_with_prompt(|pw| IpcRequest::AllowRules {
                lines: lines.clone(),
                password: pw,
            }),
            Ok(_) => 2,
            Err(c) => c,
        },
        "unallow" => match collect_rule_lines(rest) {
            Ok(lines) if !lines.is_empty() => {
                let canons: Vec<String> = lines
                    .iter()
                    .filter_map(|l| parse_rule_line(l).rule.map(|r| r.as_allow().canon()))
                    .collect();
                call_with_prompt(|_| IpcRequest::UnallowRules {
                    canons: canons.clone(),
                    password: None,
                })
            }
            Ok(_) => 2,
            Err(c) => c,
        },
        "unblock" => {
            if rest.is_empty() {
                2
            } else {
                call_with_prompt(|pw| IpcRequest::UnblockHost {
                    host: rest[0].clone(),
                    password: pw,
                })
            }
        }
        "list" => {
            match send_ipc(&IpcRequest::ListRules { password: None }) {
                Ok(resp) if resp.ok => {
                    if let Some(IpcPayload::RulesList(list)) = resp.data {
                        println!(
                            "custom block rules: {}, allow rules: {}, built-in: {}",
                            list.block_rules.len(),
                            list.allow_rules.len(),
                            list.total_builtin
                        );
                    }
                    0
                }
                Ok(resp) if resp.code == "PASSWORD_REQUIRED" => {
                    let pw = prompt_password("Password: ");
                    match send_ipc(&IpcRequest::ListRules { password: Some(pw) }) {
                        Ok(r2) if r2.ok => {
                            if let Some(IpcPayload::RulesList(list)) = r2.data {
                                for r in &list.block_rules {
                                    println!("{}", r.canon);
                                }
                                for r in &list.allow_rules {
                                    println!("{}", r.canon);
                                }
                            }
                            0
                        }
                        Ok(r2) => {
                            eprintln!("blocker: {}", r2.message);
                            1
                        }
                        Err(e) => {
                            eprintln!("blocker: {}", e);
                            1
                        }
                    }
                }
                Ok(r) => {
                    eprintln!("blocker: {}", r.message);
                    1
                }
                Err(e) => {
                    eprintln!("blocker: {}", e);
                    1
                }
            }
        }
        "unlock-request" => call_with_prompt(|pw| IpcRequest::RequestUnlock { password: pw }),
        "unlock-cancel" => call_with_prompt(|_| IpcRequest::CancelUnlock),
        "test-alert" | "test-popup" => call_with_prompt(|_| IpcRequest::TestAlert),
        "lint" => {
            if rest.is_empty() {
                eprintln!("usage: blocker-daemon lint <file> [--whitelist]");
                2
            } else {
                match fs::read_to_string(&rest[0]) {
                    Ok(txt) => {
                        let wl = rest.get(1).is_some_and(|s| s == "--whitelist");
                        let p = parse_text(&txt, wl, &rest[0]);
                        let rs = RuleSet::build(&p.rules, &[]);
                        println!(
                            "{}: {} block rule(s), {} allow rule(s), {} warning(s)",
                            rest[0],
                            rs.block_rules(),
                            rs.allow_rules(),
                            p.warnings.len()
                        );
                        for w in &p.warnings {
                            println!("  {}", w);
                        }
                        if p.warnings.is_empty() { 0 } else { 1 }
                    }
                    Err(e) => {
                        eprintln!("blocker: cannot read {}: {}", rest[0], e);
                        1
                    }
                }
            }
        }
        "diagnostics" => match send_ipc(&IpcRequest::ExportDiagnostics) {
            Ok(resp) if resp.ok => {
                if let Some(IpcPayload::Diagnostics(d)) = resp.data {
                    println!("{}", d);
                }
                0
            }
            Ok(resp) => {
                eprintln!("blocker: {}", resp.message);
                1
            }
            Err(e) => {
                eprintln!("blocker: {}", e);
                1
            }
        },
        other => {
            eprintln!("blocker: unknown command '{}'", other);
            2
        }
    };
    std::process::exit(code);
}
