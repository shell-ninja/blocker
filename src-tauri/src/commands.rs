use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

use blocker_core::curfew::CurfewPatch;
use blocker_core::ipc::{ConfigPatch, IpcRequest, IpcResponse};
use blocker_core::shield::BrowserShieldPatch;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tauri_plugin_notification::NotificationExt;

use crate::ipc_client;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallState {
    pub configured: bool,
    pub daemon_running: bool,
    pub has_auth: bool,
    pub platform: String,
    pub daemon_bin_found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallServiceArgs {
    pub upgrade: bool,
    pub mode: String,
    pub delay_hours: u64,
    pub window_minutes: u64,
    pub password: Option<String>,
    pub random_password: bool,
    pub curfew_start: String,
    pub curfew_end: String,
    pub enable_curfew: bool,
    pub enable_firewall: bool,
    #[serde(default = "default_true")]
    pub enable_policies: bool,
    #[serde(default = "default_true")]
    pub enable_resolver: bool,
    #[serde(default = "default_true")]
    pub enable_autostart: bool,
    pub upstream: Option<String>,
    pub redirect_url: Option<String>,
}

fn default_true() -> bool {
    true
}

fn locate_daemon_binary() -> PathBuf {
    #[cfg(unix)]
    let bin_name = "blocker-daemon";
    #[cfg(windows)]
    let bin_name = "blocker-daemon.exe";

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let beside = dir.join(bin_name);
            if beside.exists() {
                return beside;
            }
        }
    }

    #[cfg(unix)]
    {
        for p in [
            "/usr/local/sbin/blocker-daemon",
            "/usr/bin/blocker-daemon",
        ] {
            let pb = PathBuf::from(p);
            if pb.exists() {
                return pb;
            }
        }
    }
    #[cfg(windows)]
    {
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            let pb = PathBuf::from(pf).join("Blocker").join("blocker-daemon.exe");
            if pb.exists() {
                return pb;
            }
        }
    }
    PathBuf::from(bin_name)
}

async fn call_daemon(req: IpcRequest) -> Result<IpcResponse, String> {
    tokio::task::spawn_blocking(move || ipc_client::send_request(&req))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_install_state() -> Result<InstallState, String> {
    tokio::task::spawn_blocking(|| {
        let configured = blocker_core::paths::conf().exists();
        let has_auth = blocker_core::paths::auth().exists();
        let daemon_running = ipc_client::send_request(&IpcRequest::Ping).is_ok_and(|r| r.ok);
        let daemon_bin_found = locate_daemon_binary().exists();
        let platform = if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        }
        .to_string();
        InstallState {
            configured,
            daemon_running,
            has_auth,
            platform,
            daemon_bin_found,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_daemon_status() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::Status).await
}

#[tauri::command]
pub async fn get_analytics() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::Analytics).await
}

#[tauri::command]
pub async fn check_host(host: String) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::CheckHost { host }).await
}

#[tauri::command]
pub async fn add_rules(lines: Vec<String>, password: Option<String>) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::AddRules { lines, password }).await
}

#[tauri::command]
pub async fn remove_rules(
    canons: Vec<String>,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::RemoveRules { canons, password }).await
}

#[tauri::command]
pub async fn allow_rules(
    lines: Vec<String>,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::AllowRules { lines, password }).await
}

#[tauri::command]
pub async fn unallow_rules(
    canons: Vec<String>,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UnallowRules { canons, password }).await
}

#[tauri::command]
pub async fn list_rules(password: Option<String>) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::ListRules { password }).await
}

#[tauri::command]
pub async fn unblock_host(
    host: String,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UnblockHost { host, password }).await
}

#[tauri::command]
pub async fn request_unlock(password: Option<String>) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::RequestUnlock { password }).await
}

#[tauri::command]
pub async fn cancel_unlock() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::CancelUnlock).await
}

#[tauri::command]
pub async fn start_wait_24h() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::StartWait24h).await
}

#[tauri::command]
pub async fn unlock_with_password(password: String) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UnlockWithPassword { password }).await
}

#[tauri::command]
pub async fn relock_now() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::RelockNow).await
}

#[tauri::command]
pub async fn uninstall_blocker(
    app: AppHandle,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    let res = call_daemon(IpcRequest::Uninstall { password }).await?;
    if res.ok {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(400));
            app.exit(0);
        });
    }
    Ok(res)
}

#[tauri::command]
pub async fn update_config(
    patch: ConfigPatch,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UpdateConfig { patch, password }).await
}

#[tauri::command]
pub async fn get_shield_policy() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::GetShieldPolicy).await
}

#[tauri::command]
pub async fn update_shield_policy(
    patch: BrowserShieldPatch,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UpdateShieldPolicy { patch, password }).await
}

#[tauri::command]
pub async fn get_curfew_config() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::GetCurfewConfig).await
}

#[tauri::command]
pub async fn update_curfew(
    patch: CurfewPatch,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::UpdateCurfew { patch, password }).await
}

#[tauri::command]
pub async fn notify_curfew_warning(
    app: AppHandle,
    title: String,
    body: String,
) -> Result<(), String> {
    let _ = app.notification().builder().title(title).body(body).show();
    Ok(())
}

#[tauri::command]
pub async fn test_alert(app: AppHandle) -> Result<IpcResponse, String> {
    let _ = app
        .notification()
        .builder()
        .title("Blocker Alert Test")
        .body("Native desktop notifications and night curfew alerts are active!")
        .show();

    match call_daemon(IpcRequest::TestAlert).await {
        Ok(resp) => Ok(resp),
        Err(_) => Ok(IpcResponse::ok(
            "Desktop notification dispatched via Tauri",
            None,
        )),
    }
}

#[tauri::command]
pub async fn refresh_browser_policies() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::RefreshBrowserPolicies).await
}

#[tauri::command]
pub async fn clear_browser_cache() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::ClearBrowserExtensionCache).await
}

#[tauri::command]
pub async fn get_browsers() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::GetBrowsers).await
}

#[tauri::command]
pub async fn set_browser_protected(
    id: String,
    enabled: bool,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::SetBrowserProtected { id, enabled, password }).await
}

#[tauri::command]
pub async fn protect_all_browsers() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::ProtectAllBrowsers).await
}

#[tauri::command]
pub async fn set_auto_protect_new_browsers(
    enabled: bool,
    password: Option<String>,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::SetAutoProtectNewBrowsers { enabled, password }).await
}

#[tauri::command]
pub async fn stop_daemon(
    password: Option<String>,
    upgrade: bool,
) -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::StopDaemon { password, upgrade }).await
}

#[tauri::command]
pub async fn export_diagnostics() -> Result<IpcResponse, String> {
    call_daemon(IpcRequest::ExportDiagnostics).await
}

#[tauri::command]
pub async fn install_or_upgrade_service(args: InstallServiceArgs) -> Result<IpcResponse, String> {
    tokio::task::spawn_blocking(move || {
        let daemon_bin = locate_daemon_binary();
        let mut cli_args: Vec<String> = vec!["install".to_string(), "--yes".to_string()];
        if args.upgrade {
            cli_args.push("--upgrade".to_string());
        } else {
            cli_args.push("--mode".to_string());
            cli_args.push(args.mode.clone());
            cli_args.push("--delay-hours".to_string());
            cli_args.push(args.delay_hours.max(1).to_string());
            cli_args.push("--window-minutes".to_string());
            cli_args.push(args.window_minutes.max(1).to_string());
            if args.enable_curfew {
                cli_args.push("--curfew-start".to_string());
                cli_args.push(args.curfew_start.clone());
                cli_args.push("--curfew-end".to_string());
                cli_args.push(args.curfew_end.clone());
            } else {
                cli_args.push("--no-curfew".to_string());
            }
            if !args.enable_firewall {
                cli_args.push("--no-firewall".to_string());
            }
            if !args.enable_policies {
                cli_args.push("--no-policies".to_string());
            }
            if !args.enable_resolver {
                cli_args.push("--no-resolver".to_string());
            }
            if !args.enable_autostart {
                cli_args.push("--no-autostart".to_string());
            }
            if let Some(ref up) = args.upstream {
                if !up.trim().is_empty() {
                    cli_args.push("--upstream".to_string());
                    cli_args.push(up.trim().to_string());
                }
            }
            if let Some(ref redir) = args.redirect_url {
                if !redir.trim().is_empty() {
                    cli_args.push("--redirect-url".to_string());
                    cli_args.push(redir.trim().to_string());
                }
            }
        }

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::process::Stdio;

            let mut stdin_pw: Option<String> = None;
            if !args.upgrade {
                if args.random_password {
                    cli_args.push("--random-password".to_string());
                } else if let Some(ref pw) = args.password {
                    if !pw.is_empty() && args.mode != "delay" {
                        cli_args.push("--password-stdin".to_string());
                        stdin_pw = Some(pw.clone());
                    }
                }
            }

            let mut cmd = Command::new("pkexec");
            cmd.arg(&daemon_bin).args(&cli_args);
            if stdin_pw.is_some() {
                cmd.stdin(Stdio::piped());
            } else {
                cmd.stdin(Stdio::null());
            }
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("failed to launch pkexec: {}", e))?;
            if let Some(pw) = stdin_pw {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = writeln!(stdin, "{}", pw);
                }
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("failed awaiting pkexec: {}", e))?;

            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                Ok(IpcResponse::ok(
                    if stdout.is_empty() {
                        "System service installed and active".to_string()
                    } else {
                        stdout
                    },
                    None,
                ))
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                Ok(IpcResponse::err(
                    "ERROR",
                    if stderr.is_empty() {
                        "Elevation or installation cancelled".to_string()
                    } else {
                        stderr
                    },
                ))
            }
        }

        #[cfg(windows)]
        {
            use std::time::{SystemTime, UNIX_EPOCH};
            use windows::core::PCWSTR;
            use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
            use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
            use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
            use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

            if !daemon_bin.exists() {
                return Ok(IpcResponse::err(
                    "ERROR",
                    format!(
                        "blocker-daemon.exe not found at {} (check if antivirus quarantined it)",
                        daemon_bin.display()
                    ),
                ));
            }
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let log_path = std::env::temp_dir()
                .join(format!("blk-install-{}-{}.log", std::process::id(), stamp));
            cli_args.push("--install-log".to_string());
            cli_args.push(log_path.to_string_lossy().into_owned());

            let mut temp_pw_path: Option<PathBuf> = None;
            if !args.upgrade {
                if args.random_password {
                    cli_args.push("--random-password".to_string());
                } else if let Some(ref pw) = args.password {
                    if !pw.is_empty() && args.mode != "delay" {

                        let pw_path = std::env::temp_dir()
                            .join(format!("blk-setup-{}-{}.tmp", std::process::id(), stamp));
                        if std::fs::write(&pw_path, format!("{}\n", pw)).is_ok() {
                            cli_args.push("--password-file".to_string());
                            cli_args.push(pw_path.to_string_lossy().into_owned());
                            temp_pw_path = Some(pw_path);
                        }
                    }
                }
            }

            let params = cli_args
                .iter()
                .map(|a| {
                    if a.contains(' ') || a.is_empty() {
                        format!("\"{}\"", a)
                    } else {
                        a.clone()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            let w_verb: Vec<u16> = "runas\0".encode_utf16().collect();
            let w_file: Vec<u16> = daemon_bin
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let w_params: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();

            let mut sei = SHELLEXECUTEINFOW {
                cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
                fMask: SEE_MASK_NOCLOSEPROCESS,
                lpVerb: PCWSTR(w_verb.as_ptr()),
                lpFile: PCWSTR(w_file.as_ptr()),
                lpParameters: PCWSTR(w_params.as_ptr()),
                nShow: SW_HIDE.0,
                ..Default::default()
            };

            let launched = unsafe { ShellExecuteExW(&mut sei) }.is_ok();
            let res = if !launched {
                Ok(IpcResponse::err("ERROR", "UAC elevation cancelled or denied"))
            } else {
                let mut exit_code = 0u32;
                if !sei.hProcess.is_invalid() {
                    unsafe {
                        let wait = WaitForSingleObject(sei.hProcess, 120_000);
                        if wait == WAIT_OBJECT_0 {
                            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
                        } else {
                            exit_code = 1;
                        }
                        let _ = CloseHandle(sei.hProcess);
                    }
                }
                if exit_code == 0 {
                    let mut up = false;
                    for _ in 0..15 {
                        if ipc_client::send_request(&IpcRequest::Ping).is_ok_and(|r| r.ok) {
                            up = true;
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(300));
                    }
                    if up {
                        Ok(IpcResponse::ok(
                            "System service installed and active".to_string(),
                            None,
                        ))
                    } else {
                        Ok(IpcResponse::err(
                            "ERROR",
                            "Service installed but daemon pipe is not responding yet",
                        ))
                    }
                } else {
                    let detail = std::fs::read_to_string(&log_path)
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    Ok(IpcResponse::err(
                        "ERROR",
                        if detail.is_empty() {
                            format!("Elevated installer exited with code {}", exit_code)
                        } else {
                            detail
                        },
                    ))
                }
            };

            if let Some(p) = temp_pw_path {
                let _ = std::fs::remove_file(p);
            }
            let _ = std::fs::remove_file(&log_path);
            res
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn open_external_url(url: String) -> Result<(), String> {
    let allowed = matches!(
        url.as_str(),
        "https://github.com/shell-ninja" | "https://github.com/shell-ninja/blocker"
    );
    if !allowed {
        return Err("unsupported external URL".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        for opener in ["xdg-open", "gio"] {
            let mut cmd = Command::new(opener);
            if opener == "gio" {
                cmd.arg("open");
            }
            if cmd.arg(&url).spawn().is_ok() {
                return Ok(());
            }
        }
        return Err("failed to open URL via xdg-open or gio".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&url)
            .spawn()
            .map_err(|e| e.to_string())?;
        return Ok(());
    }

    #[cfg(windows)]
    {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let w_verb: Vec<u16> = "open\0".encode_utf16().collect();
        let w_url: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
        let hinst = unsafe {
            ShellExecuteW(
                None,
                PCWSTR(w_verb.as_ptr()),
                PCWSTR(w_url.as_ptr()),
                None,
                None,
                SW_SHOWNORMAL,
            )
        };
        if (hinst.0 as isize) > 32 {
            return Ok(());
        }
        return Err("failed to open URL in default browser".to_string());
    }

    #[allow(unreachable_code)]
    Err("unsupported platform".to_string())
}
