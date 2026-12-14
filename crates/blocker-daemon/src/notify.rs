use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use blocker_core::config::Config;

pub struct Notifier {
    cfg: Mutex<Config>,
    last_blocked: Mutex<HashMap<String, Instant>>,
}

impl Notifier {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg: Mutex::new(cfg),
            last_blocked: Mutex::new(HashMap::new()),
        }
    }

    pub fn update_config(&self, cfg: Config) {
        *self.cfg.lock().unwrap() = cfg;
    }

    pub fn notify_blocked(&self, host: &str) {
        let cfg = self.cfg.lock().unwrap().clone();
        if !cfg.popup {
            return;
        }
        let now = Instant::now();
        let cooldown = Duration::from_secs(cfg.popup_cooldown);
        {
            let mut map = self.last_blocked.lock().unwrap();
            if let Some(&prev) = map.get(host) {
                if now.duration_since(prev) < cooldown {
                    return;
                }
            }
            map.insert(host.to_string(), now);
            if map.len() > 2048 {
                map.retain(|k, t| k == host || now.duration_since(*t) < cooldown);
            }
        }
        let msg = cfg
            .popup_message
            .replace("\\n", "\n")
            .replace("{host}", host);
        let title = cfg.popup_title;
        let secs = cfg.popup_seconds;
        let _ = Self::dispatch_alert(&title, &msg, secs, false);
    }

    pub fn broadcast_alert(&self, title: &str, message: &str, expire_secs: u64, urgent: bool) -> bool {
        Self::dispatch_alert(title, message, expire_secs, urgent)
    }

    #[cfg(unix)]
    fn dispatch_alert(title: &str, message: &str, expire_secs: u64, urgent: bool) -> bool {
        linux_impl::send_alert(title, message, expire_secs, urgent)
    }

    #[cfg(windows)]
    fn dispatch_alert(title: &str, message: &str, expire_secs: u64, urgent: bool) -> bool {
        win_impl::send_alert(title, message, expire_secs, urgent)
    }
}

#[cfg(unix)]
mod linux_impl {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    #[derive(Clone)]
    struct GuiSession {
        uid: u32,
        gid: u32,
        env: Vec<(String, String)>,
    }

    const GUI_VARS: &[&str] = &[
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_TYPE",
        "LANG",
        "LC_ALL",
    ];

    fn find_exe(name: &str) -> Option<String> {
        for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
            let p = format!("{}/{}", dir, name);
            if Path::new(&p).exists() {
                return Some(p);
            }
        }
        None
    }

    fn parse_environ(raw: &[u8]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for chunk in raw.split(|&b| b == 0) {
            if chunk.is_empty() {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(chunk) {
                if let Some((k, v)) = s.split_once('=') {
                    if !k.is_empty() {
                        out.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
        out
    }

    fn discover_sessions() -> Vec<GuiSession> {
        let mut best: BTreeMap<u32, (usize, GuiSession)> = BTreeMap::new();
        if let Ok(entries) = fs::read_dir("/proc") {
            for ent in entries.flatten() {
                let name = ent.file_name();
                let s = name.to_string_lossy();
                if !s.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let proc_path = ent.path();
                let Ok(meta) = fs::metadata(&proc_path) else {
                    continue;
                };
                let uid = meta.uid();
                if !(1000..65534).contains(&uid) {
                    continue;
                }
                let Ok(raw_env) = fs::read(proc_path.join("environ")) else {
                    continue;
                };
                if raw_env.len() > (1 << 20) {
                    continue;
                }
                let env = parse_environ(&raw_env);
                let has_x11 = env.get("DISPLAY").is_some_and(|v| v.starts_with(':'));
                let has_wl = env.get("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty());
                if !has_x11 && !has_wl {
                    continue;
                }
                let score = 1
                    + usize::from(env.contains_key("DBUS_SESSION_BUS_ADDRESS"))
                    + usize::from(env.contains_key("XDG_RUNTIME_DIR"))
                    + usize::from(env.contains_key("XAUTHORITY"));
                if best.get(&uid).is_some_and(|(sc, _)| *sc >= score) {
                    continue;
                }
                let mut kept = Vec::new();
                for &k in GUI_VARS {
                    if let Some(val) = env.get(k) {
                        kept.push((k.to_string(), val.clone()));
                    }
                }
                best.insert(
                    uid,
                    (
                        score,
                        GuiSession {
                            uid,
                            gid: meta.gid(),
                            env: kept,
                        },
                    ),
                );
            }
        }

        if let Ok(run_entries) = fs::read_dir("/run/user") {
            for ent in run_entries.flatten() {
                let name = ent.file_name();
                let Ok(uid) = name.to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if !(1000..65534).contains(&uid) {
                    continue;
                }
                let udir = ent.path();
                let bus = udir.join("bus");
                if !bus.exists() {
                    continue;
                }
                best.entry(uid).or_insert_with(|| {
                    (
                        1,
                        GuiSession {
                            uid,
                            gid: uid,
                            env: vec![
                                ("XDG_RUNTIME_DIR".to_string(), udir.to_string_lossy().into_owned()),
                                (
                                    "DBUS_SESSION_BUS_ADDRESS".to_string(),
                                    format!("unix:path={}", bus.display()),
                                ),
                            ],
                        },
                    )
                });
            }
        }

        best.into_values().map(|(_, s)| s).collect()
    }

    pub fn send_alert(title: &str, message: &str, expire_secs: u64, urgent: bool) -> bool {
        if urgent {
            if let Ok(mut child) = Command::new("wall")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = writeln!(stdin, "{}\n{}", title, message);
                }
                let _ = child.wait();
            }
        }

        let sessions = discover_sessions();
        if sessions.is_empty() {
            return false;
        }
        let is_root = unsafe { libc::geteuid() == 0 };
        let mut sent = 0usize;

        for sess in sessions {
            if let Some(nsend) = find_exe("notify-send") {
                let urgency = if urgent { "critical" } else { "normal" };
                let expire_ms = (expire_secs * 1000).to_string();

                if is_root {
                    if let Some(sd_run) = find_exe("systemd-run") {
                        let status = Command::new(&sd_run)
                            .arg("--user")
                            .arg(format!("--machine={}@.host", sess.uid))
                            .arg("--quiet")
                            .arg("--")
                            .arg(&nsend)
                            .arg("--app-name=Blocker")
                            .arg(format!("--urgency={}", urgency))
                            .arg("--icon=dialog-warning")
                            .arg(format!("--expire-time={}", expire_ms))
                            .arg(title)
                            .arg(message)
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                        if status.is_ok_and(|s| s.success()) {
                            sent += 1;
                            continue;
                        }
                    }
                }

                let mut cmd = Command::new(&nsend);
                cmd.arg("--app-name=Blocker")
                    .arg(format!("--urgency={}", urgency))
                    .arg("--icon=dialog-warning")
                    .arg(format!("--expire-time={}", expire_ms))
                    .arg(title)
                    .arg(message)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());

                cmd.env_clear();
                for (k, v) in &sess.env {
                    cmd.env(k, v);
                }
                if !sess.env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR") {
                    cmd.env("XDG_RUNTIME_DIR", format!("/run/user/{}", sess.uid));
                }
                if !sess.env.iter().any(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS") {
                    cmd.env(
                        "DBUS_SESSION_BUS_ADDRESS",
                        format!("unix:path=/run/user/{}/bus", sess.uid),
                    );
                }
                cmd.env("PATH", "/usr/local/bin:/usr/bin:/bin");

                if is_root {
                    cmd.uid(sess.uid);
                    cmd.gid(sess.gid);
                }
                if cmd.spawn().is_ok() {
                    sent += 1;
                    continue;
                }
            }

            if let Some(zen) = find_exe("zenity") {
                let mut cmd = Command::new(zen);
                cmd.arg(if urgent { "--warning" } else { "--info" })
                    .arg(format!("--title={}", title))
                    .arg(format!("--text={}", message))
                    .arg(format!("--timeout={}", expire_secs))
                    .arg("--width=420")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if is_root {
                    cmd.uid(sess.uid);
                    cmd.gid(sess.gid);
                    for (k, v) in &sess.env {
                        cmd.env(k, v);
                    }
                }
                if cmd.spawn().is_ok() {
                    sent += 1;
                }
            }
        }
        sent > 0
    }
}

#[cfg(windows)]
mod win_impl {
    use std::ptr::null_mut;
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSSendMessageW, WTS_CURRENT_SERVER_HANDLE,
        WTS_SESSION_INFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK, MESSAGEBOX_RESULT, MESSAGEBOX_STYLE};

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn send_alert(title: &str, message: &str, expire_secs: u64, urgent: bool) -> bool {
        let mut sessions_ptr: *mut WTS_SESSION_INFOW = null_mut();
        let mut count: u32 = 0;
        unsafe {
            if WTSEnumerateSessionsW(
                Some(WTS_CURRENT_SERVER_HANDLE),
                0,
                1,
                &mut sessions_ptr,
                &mut count,
            )
            .is_err()
            {
                return false;
            }
            if sessions_ptr.is_null() || count == 0 {
                return false;
            }
            let sessions = std::slice::from_raw_parts(sessions_ptr, count as usize);
            let w_title = to_wide(title);
            let w_msg = to_wide(message);
            let title_bytes = ((w_title.len() - 1) * 2) as u32;
            let msg_bytes = ((w_msg.len() - 1) * 2) as u32;
            let style = if urgent {
                MB_OK.0 | MB_ICONWARNING.0
            } else {
                MB_OK.0
            };

            let mut delivered = 0usize;
            for sess in sessions {
                if sess.State == WTSActive {
                    let mut resp = MESSAGEBOX_RESULT::default();
                    if WTSSendMessageW(
                        Some(WTS_CURRENT_SERVER_HANDLE),
                        sess.SessionId,
                        windows::core::PCWSTR(w_title.as_ptr()),
                        title_bytes,
                        windows::core::PCWSTR(w_msg.as_ptr()),
                        msg_bytes,
                        MESSAGEBOX_STYLE(style),
                        expire_secs as u32,
                        &mut resp,
                        false,
                    )
                    .is_ok()
                    {
                        delivered += 1;
                    }
                }
            }
            WTSFreeMemory(sessions_ptr as *mut _);
            delivered > 0
        }
    }
}
