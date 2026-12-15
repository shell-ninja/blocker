use std::path::PathBuf;

#[cfg(any(test, feature = "dev-paths"))]
pub fn dev_root() -> Option<PathBuf> {
    std::env::var_os("BLOCKER_ROOT")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(not(any(test, feature = "dev-paths")))]
pub fn dev_root() -> Option<PathBuf> {
    None
}

pub fn is_dev() -> bool {
    dev_root().is_some()
}

pub fn prefixed(abs: &str) -> PathBuf {
    match dev_root() {
        Some(root) => {
            let trimmed = abs.trim_start_matches('/').trim_start_matches('\\');
            root.join(trimmed)
        }
        None => PathBuf::from(abs),
    }
}

#[cfg(windows)]
fn base_program_data() -> PathBuf {
    if let Some(r) = dev_root() {
        return r.join("ProgramData").join("Blocker");
    }
    let pd = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    pd.join("Blocker")
}

#[cfg(not(windows))]
pub fn etc_dir() -> PathBuf {
    prefixed("/etc/blocker")
}

#[cfg(windows)]
pub fn etc_dir() -> PathBuf {
    base_program_data().join("etc")
}

pub fn conf() -> PathBuf {
    etc_dir().join("blocker.conf")
}

pub fn auth() -> PathBuf {
    etc_dir().join("auth")
}

#[cfg(not(windows))]
pub fn vault_dir() -> PathBuf {
    prefixed("/var/lib/.fc-cache")
}

#[cfg(windows)]
pub fn vault_dir() -> PathBuf {
    base_program_data().join(".fc-cache")
}

pub fn keywords() -> PathBuf {
    vault_dir().join("r")
}

pub fn whitelist() -> PathBuf {
    vault_dir().join("w")
}

pub fn baseline() -> PathBuf {
    vault_dir().join("r.b")
}

pub fn wl_baseline() -> PathBuf {
    vault_dir().join("w.b")
}

pub fn vault_key() -> PathBuf {
    vault_dir().join("k")
}

pub fn shield_policy() -> PathBuf {
    vault_dir().join("sp")
}

pub fn curfew_config() -> PathBuf {
    vault_dir().join("cf")
}

pub fn unlock_timer_vault() -> PathBuf {
    vault_dir().join("ut")
}

pub fn time_lock_marker() -> PathBuf {
    state_dir().join("time.lock")
}

pub fn legacy_keywords() -> PathBuf {
    etc_dir().join("keywords.txt")
}

pub fn legacy_whitelist() -> PathBuf {
    etc_dir().join("whitelist.txt")
}

pub fn legacy_baseline() -> PathBuf {
    state_dir().join("keywords.authorized")
}

pub fn legacy_wl_baseline() -> PathBuf {
    state_dir().join("whitelist.authorized")
}

#[cfg(not(windows))]
pub fn state_dir() -> PathBuf {
    prefixed("/var/lib/blocker")
}

#[cfg(windows)]
pub fn state_dir() -> PathBuf {
    base_program_data().join("state")
}

pub fn state() -> PathBuf {
    state_dir().join("state")
}

pub fn disabled_flag() -> PathBuf {
    state_dir().join("disabled")
}

pub fn last_seen_time_file() -> PathBuf {
    state_dir().join("last_time")
}

pub fn analytics_file() -> PathBuf {
    state_dir().join("analytics.json")
}

pub fn resolv_orig() -> PathBuf {
    state_dir().join("resolv.conf.orig")
}

pub fn resolv_link() -> PathBuf {
    state_dir().join("resolv.conf.link")
}

pub fn dns_backup_file() -> PathBuf {
    state_dir().join("dns_backup.json")
}

#[cfg(not(windows))]
pub fn control_sock() -> PathBuf {
    prefixed("/var/lib/blocker/control.sock")
}

#[cfg(not(windows))]
pub fn legacy_run_sock() -> PathBuf {
    prefixed("/run/blocker/control.sock")
}

#[cfg(windows)]
pub fn control_pipe_name() -> String {
    if let Some(root) = dev_root() {
        let tag = root
            .to_string_lossy()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>();
        format!(r"\\.\pipe\blocker-control-{}", tag)
    } else {
        r"\\.\pipe\blocker-control".to_string()
    }
}

#[cfg(not(windows))]
pub fn daemon_bin() -> PathBuf {
    prefixed("/usr/local/sbin/blocker-daemon")
}

#[cfg(not(windows))]
pub fn legacy_cli_bin() -> PathBuf {
    prefixed("/usr/local/sbin/blocker")
}

#[cfg(windows)]
pub fn daemon_bin() -> PathBuf {
    if let Some(r) = dev_root() {
        return r.join("ProgramFiles").join("Blocker").join("blocker-daemon.exe");
    }
    let pf = std::env::var_os("ProgramFiles")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    pf.join("Blocker").join("blocker-daemon.exe")
}

#[cfg(not(windows))]
pub fn unit_dir() -> PathBuf {
    prefixed("/etc/systemd/system")
}

#[cfg(not(windows))]
pub fn resolv_conf() -> PathBuf {
    prefixed("/etc/resolv.conf")
}

#[cfg(not(windows))]
pub fn shield_dir() -> PathBuf {
    prefixed("/usr/share/blocker")
}

#[cfg(windows)]
pub fn shield_dir() -> PathBuf {
    base_program_data().join("shield")
}

pub fn shield_ext_id_file() -> PathBuf {
    shield_dir().join("shield_ext_id")
}

pub fn shield_crx_file() -> PathBuf {
    shield_dir().join("shield.crx")
}

pub fn shield_xpi_file() -> PathBuf {
    shield_dir().join("shield.xpi")
}

pub fn shield_update_xml_file() -> PathBuf {
    shield_dir().join("shield_update.xml")
}

pub fn shield_pem_file() -> PathBuf {
    shield_dir().join("shield.pem")
}

#[cfg(not(windows))]
pub fn timeprotect_dir() -> PathBuf {
    prefixed("/usr/local/lib/blocker")
}

#[cfg(not(windows))]
pub fn timeprotect_lib() -> PathBuf {
    timeprotect_dir().join("libtimeprotect.so")
}

#[cfg(not(windows))]
pub fn ld_so_preload() -> PathBuf {
    prefixed("/etc/ld.so.preload")
}

#[cfg(not(windows))]
pub fn polkit_time_rule() -> PathBuf {
    prefixed("/etc/polkit-1/rules.d/99-blocker-tamper.rules")
}

#[cfg(not(windows))]
pub fn sudoers_time_dropin() -> PathBuf {
    prefixed("/etc/sudoers.d/90-blocker-time")
}

#[cfg(not(windows))]
pub fn date_wrapper() -> PathBuf {
    prefixed("/usr/local/bin/date")
}

#[cfg(not(windows))]
pub fn timedatectl_wrapper() -> PathBuf {
    prefixed("/usr/local/bin/timedatectl")
}

#[cfg(not(windows))]
pub fn hwclock_wrapper() -> PathBuf {
    prefixed("/usr/local/bin/hwclock")
}
