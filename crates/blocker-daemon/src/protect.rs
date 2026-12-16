use blocker_core::config::Config;
use blocker_core::ipc::HealthCheckItem;

#[cfg(unix)]
use crate::protect_linux as os;
#[cfg(windows)]
use crate::protect_win as os;

pub fn active() -> bool {
    os::active()
}

pub fn arm(cfg: &Config) {
    os::arm(cfg);
}

pub fn maintain_fast(cfg: &Config, processed: u32) {
    os::maintain_fast(cfg, processed);
}

pub fn maintain_slow(cfg: &Config) {
    os::maintain_slow(cfg);
}

pub fn disarm(cfg: &Config, uninstall: bool) {
    os::disarm(cfg, uninstall);
}

pub fn policies_apply(cfg: &Config) {
    os::policies_apply(cfg);
}

pub fn policies_apply_with_disabled(cfg: &Config, disabled_ids: &[String]) {
    os::policies_apply_with_disabled(cfg, disabled_ids);
}

pub fn detect_browsers(disabled_ids: &[String]) -> Vec<blocker_core::ipc::DetectedBrowser> {
    os::detect_browsers(disabled_ids)
}

pub fn apply_browser_policy(id: &str, enabled: bool, cfg: &Config) -> Result<(), String> {
    os::apply_browser_policy(id, enabled, cfg)
}

pub fn health_matrix(cfg: &Config, crx_active: bool) -> Vec<HealthCheckItem> {
    os::health_matrix(cfg, crx_active)
}

pub fn clear_stale_browser_extension_cache(ext_id: &str, want_ver: &str) -> Result<usize, String> {
    os::clear_stale_browser_extension_cache(ext_id, want_ver)
}

pub fn trigger_poweroff() {
    os::trigger_poweroff();
}

pub fn lock_sessions() {
    os::lock_sessions();
}

#[cfg(unix)]
pub fn ensure_control_socket_permissions(path: &std::path::Path) {
    os::ensure_control_socket_permissions(path);
}

#[cfg(unix)]
pub fn sysctl(args: &[&str]) -> i32 {
    os::sysctl(args)
}

#[cfg(unix)]
pub fn ensure_units() -> bool {
    os::ensure_units()
}

#[cfg(unix)]
pub fn set_immutable(path: &std::path::Path, on: bool) -> bool {
    os::set_immutable(path, on)
}

#[cfg(windows)]
#[allow(dead_code)]
pub fn set_service_locked_dacl(locked: bool) -> bool {
    os::set_service_locked_dacl(locked)
}

pub fn spawn_uninstall_cleanup() {
    os::spawn_uninstall_cleanup();
}
