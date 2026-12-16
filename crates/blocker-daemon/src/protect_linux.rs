use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use blocker_core::config::Config;
use blocker_core::ipc::HealthCheckItem;
use blocker_core::{embedded, paths, vault};

const FS_IMMUTABLE_FL: libc::c_int = 0x0000_0010;
const FS_IOC_GETFLAGS: libc::c_ulong = 0x8008_6601;
const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;

const RESOLV_CONF: &str = "# Managed by blocker - edits are reverted automatically.\nnameserver 127.0.0.1\noptions timeout:2 attempts:2\n";
const NM_CONF: &str = "# Managed by blocker: stop NetworkManager from rewriting /etc/resolv.conf\n[main]\ndns=none\nrc-manager=unmanaged\n";
const RESOLVED_CONF: &str = "# Managed by blocker: systemd-resolved forwards everything to the local filter\n[Resolve]\nDNS=127.0.0.1\nFallbackDNS=\nDomains=~.\nDNSStubListener=no\nDNSOverTLS=no\n";

const UNITS: &[&str] = &[
    "blocker.service",
    "blocker-guard.service",
    "blocker-guard.timer",
];

static WARNED_UNSUPPORTED: AtomicBool = AtomicBool::new(false);
static UNLOCKED_SINCE: Mutex<[u64; 2]> = Mutex::new([0, 0]);

pub fn active() -> bool {
    !paths::is_dev() && unsafe { libc::geteuid() == 0 }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn set_immutable(path: &Path, on: bool) -> bool {
    let Ok(f) = OpenOptions::new().read(true).open(path) else {
        return false;
    };
    let fd = f.as_raw_fd();
    let mut flags: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, FS_IOC_GETFLAGS as _, &mut flags) };
    if rc != 0 {
        if !WARNED_UNSUPPORTED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "[WARN] filesystem of {} does not support immutable flags",
                path.display()
            );
        }
        return false;
    }
    let want = if on {
        flags | FS_IMMUTABLE_FL
    } else {
        flags & !FS_IMMUTABLE_FL
    };
    if want == flags {
        return true;
    }
    unsafe { libc::ioctl(fd, FS_IOC_SETFLAGS as _, &want) == 0 }
}

pub fn is_immutable(path: &Path) -> bool {
    let Ok(f) = OpenOptions::new().read(true).open(path) else {
        return false;
    };
    let mut flags: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_GETFLAGS as _, &mut flags) };
    rc == 0 && (flags & FS_IMMUTABLE_FL) != 0
}

pub fn write_protected(path: &Path, data: &[u8], mode: u32, lock: bool) -> bool {
    if path.exists() && active() {
        set_immutable(path, false);
    }
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if vault::write_atomic(path, data, mode).is_err() {
        return false;
    }
    if lock && active() {
        set_immutable(path, true);
    }
    true
}

fn ensure_file(path: &Path, want: &str, mode: u32) -> bool {
    let cur = fs::read_to_string(path).ok();
    if cur.as_deref() != Some(want) {
        return write_protected(path, want.as_bytes(), mode, true);
    }
    if active() && !is_immutable(path) {
        set_immutable(path, true);
    }
    false
}

fn systemd_present() -> bool {
    Path::new("/run/systemd/system").exists()
}

pub fn sysctl(args: &[&str]) -> i32 {
    if !active() || !systemd_present() {
        return -1;
    }
    Command::new("systemctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.code().unwrap_or(-1))
        .unwrap_or(-1)
}

fn run_cmd_with_input(program: &str, args: &[&str], input: Option<&str>) -> i32 {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return 127;
    };
    if let Some(data) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data.as_bytes());
        }
    }
    child
        .wait()
        .map(|s| s.code().unwrap_or(-1))
        .unwrap_or(-1)
}

fn unit_text(name: &str) -> &'static str {
    match name {
        "blocker.service" => embedded::SYSTEMD_SERVICE,
        "blocker-guard.service" => embedded::SYSTEMD_GUARD_SERVICE,
        _ => embedded::SYSTEMD_GUARD_TIMER,
    }
}

fn locked_files() -> Vec<PathBuf> {
    let mut v = vec![
        paths::daemon_bin(),
        paths::conf(),
        paths::auth(),
        paths::baseline(),
        paths::wl_baseline(),
        paths::vault_key(),
    ];
    for u in UNITS {
        v.push(paths::unit_dir().join(u));
    }
    for p in [
        paths::shield_crx_file(),
        paths::shield_xpi_file(),
        paths::shield_ext_id_file(),
        paths::shield_update_xml_file(),
        paths::shield_pem_file(),
        paths::unlock_timer_vault(),
        paths::time_lock_marker(),
        paths::timeprotect_lib(),
        paths::ld_so_preload(),
        paths::polkit_time_rule(),
        paths::sudoers_time_dropin(),
        paths::date_wrapper(),
        paths::timedatectl_wrapper(),
        paths::hwclock_wrapper(),
    ] {
        if p.exists() {
            v.push(p);
        }
    }
    for dir in [paths::shield_dir().join("extension"), paths::shield_dir().join("shield")] {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                if e.path().is_file() {
                    v.push(e.path());
                }
            }
        }
    }
    v
}

pub fn ensure_binary() -> bool {
    if !active() {
        return false;
    }
    let bin = paths::daemon_bin();
    if !bin.exists() {
        if let Ok(exe) = fs::read_link("/proc/self/exe") {
            if let Some(parent) = bin.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let tmp = bin.with_extension("restore");
            if fs::copy(&exe, &tmp).is_ok() {
                let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
                if fs::rename(&tmp, &bin).is_ok() {
                    set_immutable(&bin, true);
                    return true;
                }
            }
        }
    } else if !is_immutable(&bin) {
        set_immutable(&bin, true);
    }
    false
}

fn scrub_overrides() -> bool {
    let mut changed = false;
    let shadow_dirs = [
        "/etc/systemd/system.control",
        "/run/systemd/system.control",
        "/run/systemd/transient",
        "/run/systemd/generator.early",
    ];
    let dropin_dirs = [
        "/etc/systemd/system.control",
        "/run/systemd/system.control",
        "/run/systemd/transient",
        "/run/systemd/generator.early",
        "/run/systemd/generator",
        "/run/systemd/system",
        "/etc/systemd/system",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ];

    for u in UNITS {
        for d in shadow_dirs {
            let p = Path::new(d).join(u);
            if p.exists() && fs::remove_file(&p).is_ok() {
                changed = true;
            }
        }
        let drop_name = format!("{}.d", u);
        let own = paths::unit_dir().join(&drop_name);
        for d in dropin_dirs {
            let p = Path::new(d).join(&drop_name);
            if p == own {
                continue;
            }
            if p.exists() && fs::remove_dir_all(&p).is_ok() {
                changed = true;
            }
        }
        if !own.exists() {
            let _ = fs::create_dir_all(&own);
            changed = true;
        } else if !is_immutable(&own) {
            if let Ok(entries) = fs::read_dir(&own) {
                for e in entries.flatten() {
                    let _ = fs::remove_file(e.path());
                    changed = true;
                }
            }
        }
        set_immutable(&own, true);
    }
    changed
}

pub fn ensure_units() -> bool {
    if !active() {
        return false;
    }
    let mut changed = false;
    for u in UNITS {
        changed |= ensure_file(&paths::unit_dir().join(u), unit_text(u), 0o644);
    }
    changed |= scrub_overrides();
    if changed {
        sysctl(&["daemon-reload"]);
    }
    changed
}

fn resolv_ok() -> bool {
    let p = paths::resolv_conf();
    let Ok(meta) = fs::symlink_metadata(&p) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    fs::read_to_string(&p).ok().as_deref() == Some(RESOLV_CONF)
}

fn backup_resolver() {
    if paths::resolv_orig().exists() || paths::resolv_link().exists() {
        return;
    }
    let p = paths::resolv_conf();
    let Ok(meta) = fs::symlink_metadata(&p) else {
        return;
    };
    let _ = fs::create_dir_all(paths::state_dir());
    if meta.file_type().is_symlink() {
        if let Ok(target) = fs::read_link(&p) {
            let _ = vault::write_atomic(
                &paths::resolv_link(),
                target.to_string_lossy().as_bytes(),
                0o600,
            );
        }
    } else if let Ok(cur) = fs::read_to_string(&p) {
        if !cur.contains("Managed by blocker") {
            let _ = vault::write_atomic(&paths::resolv_orig(), cur.as_bytes(), 0o600);
        }
    }
}

fn takeover_resolver() {
    let p = paths::resolv_conf();
    if !resolv_ok() {
        backup_resolver();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if !meta.file_type().is_symlink() {
                set_immutable(&p, false);
            }
        }
        let _ = fs::remove_file(&p);
        let _ = vault::write_atomic(&p, RESOLV_CONF.as_bytes(), 0o644);
    }
    if !is_immutable(&p) {
        set_immutable(&p, true);
    }
}

fn restore_resolver() {
    let p = paths::resolv_conf();
    if let Ok(meta) = fs::symlink_metadata(&p) {
        if !meta.file_type().is_symlink() {
            set_immutable(&p, false);
        }
    }
    let _ = fs::remove_file(&p);
    let link = fs::read_to_string(paths::resolv_link()).unwrap_or_default();
    let orig = fs::read_to_string(paths::resolv_orig()).unwrap_or_default();
    if !link.is_empty() && std::os::unix::fs::symlink(&link, &p).is_ok() {
    } else if !orig.is_empty() {
        let _ = vault::write_atomic(&p, orig.as_bytes(), 0o644);
    } else {
        let _ = vault::write_atomic(
            &p,
            b"nameserver 1.1.1.1\nnameserver 9.9.9.9\n",
            0o644,
        );
    }
    let _ = fs::remove_file(paths::resolv_link());
    let _ = fs::remove_file(paths::resolv_orig());
}

fn manage_network_daemons(on: bool) {
    let nm = PathBuf::from("/etc/NetworkManager/conf.d/90-blocker-dns.conf");
    let rs = PathBuf::from("/etc/systemd/resolved.conf.d/90-blocker.conf");
    let mut nm_changed = false;
    let mut rs_changed = false;
    if on {
        if Path::new("/etc/NetworkManager").exists() {
            nm_changed = ensure_file(&nm, NM_CONF, 0o644);
        }
        if sysctl(&["is-enabled", "--quiet", "systemd-resolved.service"]) == 0
            || sysctl(&["is-active", "--quiet", "systemd-resolved.service"]) == 0
        {
            rs_changed = ensure_file(&rs, RESOLVED_CONF, 0o644);
        }
    } else {
        for (p, flag) in [(&nm, &mut nm_changed), (&rs, &mut rs_changed)] {
            if p.exists() {
                set_immutable(p, false);
                let _ = fs::remove_file(p);
                *flag = true;
            }
        }
    }
    if nm_changed {
        sysctl(&["reload", "NetworkManager.service"]);
    }
    if rs_changed {
        sysctl(&["restart", "systemd-resolved.service"]);
    }
}

fn firewall_present() -> bool {
    run_cmd_with_input("nft", &["list", "table", "inet", "blocker"], None) == 0
}

fn firewall_apply() {
    let rules = "\
table inet blocker
delete table inet blocker
table inet blocker {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid 0 accept
    oifname \"lo\" accept
    udp dport { 53, 853 } reject
    tcp dport { 53, 853 } reject with tcp reset
  }
}
";
    let rc = run_cmd_with_input("nft", &["-f", "-"], Some(rules));
    if rc != 0 {
        eprintln!("[WARN] nftables apply returned exit {}", rc);
    }
}

fn firewall_remove() {
    run_cmd_with_input("nft", &["delete", "table", "inet", "blocker"], None);
}

fn build_blocked_urls(firefox: bool, cfg: &Config) -> Vec<String> {
    let mut list = Vec::new();
    if cfg.block_instagram_explore {
        let ig: &[&str] = if firefox {
            &[
                "*://*.instagram.com/explore*",
                "*://instagram.com/explore*",
                "*://*.instagram.com/api/v1/discover/web/explore_grid/*",
                "*://instagram.com/api/v1/discover/web/explore_grid/*",
                "*://*.instagram.com/api/v1/web/search/*",
                "*://instagram.com/api/v1/web/search/*",
                "*://*.instagram.com/web/search/*",
                "*://instagram.com/web/search/*",
                "*://*.instagram.com/api/v1/fbsearch/*",
                "*://instagram.com/api/v1/fbsearch/*",
                "*://*.instagram.com/api/v1/tags/*",
                "*://instagram.com/api/v1/tags/*",
                "*://*.instagram.com/tags/*",
                "*://instagram.com/tags/*",
            ]
        } else {
            &[
                "instagram.com/explore",
                "instagram.com/api/v1/discover/web/explore_grid",
                "instagram.com/api/v1/web/search",
                "instagram.com/web/search",
                "instagram.com/api/v1/fbsearch",
                "instagram.com/api/v1/tags",
                "instagram.com/tags",
                "i.instagram.com/api/v1/discover",
                "i.instagram.com/api/v1/users/search",
                "i.instagram.com/api/v1/fbsearch",
                "i.instagram.com/api/v1/tags",
            ]
        };
        list.extend(ig.iter().map(|s| (*s).to_string()));
    }

    if cfg.block_reddit_nsfw {
        if firefox {
            for p in [
                "*://*.reddit.com/over18*",
                "*://reddit.com/over18*",
                "*://*.reddit.com/r/over18*",
                "*://reddit.com/r/over18*",
                "*://*.reddit.com/svc/shreddit/over18*",
                "*://reddit.com/svc/shreddit/over18*",
            ] {
                list.push(p.to_string());
            }
        } else {
            for p in [
                "reddit.com/over18",
                "reddit.com/r/over18",
                "reddit.com/svc/shreddit/over18",
            ] {
                list.push(p.to_string());
            }
        }
    }

    // Policy hosts loaded dynamically from AES-256-GCM encrypted embedded payload
    for h in embedded::policy_hosts() {
        if firefox {
            list.push(format!("*://*.{}/*", h));
            list.push(format!("*://{}/*", h));
        } else {
            list.push(h);
        }
    }
    list
}

pub fn policy_json(firefox: bool, cfg: &Config) -> String {
    let blocks = build_blocked_urls(firefox, cfg);
    if firefox {
        let mut policies = serde_json::Map::new();
        policies.insert(
            "DNSOverHTTPS".to_string(),
            serde_json::json!({ "Enabled": false, "Locked": true }),
        );
        policies.insert("DisablePrivateBrowsing".to_string(), serde_json::json!(true));
        policies.insert(
            "ExtensionSettings".to_string(),
            serde_json::json!({
                "blocker-shield@blocker.local": {
                    "installation_mode": "force_installed",
                    "install_url": "http://127.0.0.1:19288/shield.xpi",
                    "private_browsing": true
                }
            }),
        );
        if !blocks.is_empty() {
            policies.insert(
                "WebsiteFilter".to_string(),
                serde_json::json!({ "Block": blocks }),
            );
        }
        let root = serde_json::json!({
            "blocker-managed": true,
            "policies": policies
        });
        return serde_json::to_string_pretty(&root).unwrap() + "\n";
    }

    let mut root = serde_json::Map::new();
    root.insert("DnsOverHttpsMode".to_string(), serde_json::json!("off"));
    root.insert("BuiltInDnsClientEnabled".to_string(), serde_json::json!(false));
    if cfg.safesearch {
        root.insert("ForceGoogleSafeSearch".to_string(), serde_json::json!(true));
    }
    root.insert("IncognitoModeAvailability".to_string(), serde_json::json!(1));
    root.insert("BrowserGuestModeEnabled".to_string(), serde_json::json!(false));
    root.insert("DeveloperToolsAvailability".to_string(), serde_json::json!(1));

    if !cfg.shield_ext_id.is_empty() {
        let upd = "http://127.0.0.1:19288/shield_update.xml";
        root.insert(
            "ExtensionInstallSources".to_string(),
            serde_json::json!(["http://127.0.0.1:19288/*"]),
        );
        root.insert(
            "ExtensionInstallForcelist".to_string(),
            serde_json::json!([format!("{};{}", cfg.shield_ext_id, upd)]),
        );
        root.insert(
            "ExtensionSettings".to_string(),
            serde_json::json!({
                cfg.shield_ext_id.clone(): {
                    "installation_mode": "force_installed",
                    "update_url": upd
                }
            }),
        );
    }
    if !blocks.is_empty() {
        root.insert("URLBlocklist".to_string(), serde_json::json!(blocks));
    }
    serde_json::to_string_pretty(&serde_json::Value::Object(root)).unwrap() + "\n"
}

struct LinuxBrowserSpec {
    id: &'static str,
    name: &'static str,
    family: &'static str,
    bins: &'static [&'static str],
    opt_bins: &'static [&'static str],
    desktop_tokens: &'static [&'static str],
    flatpak_ids: &'static [&'static str],
    proc_tokens: &'static [&'static str],
    policy_paths: &'static [&'static str],
    vendor_seeds: &'static [&'static str],
}

const LINUX_BROWSERS: &[LinuxBrowserSpec] = &[
    LinuxBrowserSpec {
        id: "firefox",
        name: "Mozilla Firefox",
        family: "gecko",
        bins: &["firefox", "firefox-esr", "firefox-developer-edition"],
        opt_bins: &["/opt/firefox/firefox"],
        desktop_tokens: &["firefox"],
        flatpak_ids: &["org.mozilla.firefox"],
        proc_tokens: &["firefox"],
        policy_paths: &["/etc/firefox/policies/policies.json"],
        vendor_seeds: &["/usr/lib/firefox/distribution/policies.json"],
    },
    LinuxBrowserSpec {
        id: "zen",
        name: "Zen Browser",
        family: "gecko",
        bins: &["zen-browser", "zen"],
        opt_bins: &["/opt/zen-browser-bin/zen", "/opt/zen/zen", "/opt/zen-browser/zen"],
        desktop_tokens: &["zen-browser", "zen.desktop", "app.zen_browser.zen"],
        flatpak_ids: &["app.zen_browser.zen"],
        proc_tokens: &["zen-bin", "zen-browser"],
        policy_paths: &["/etc/zen/policies/policies.json"],
        vendor_seeds: &[
            "/opt/zen-browser-bin/distribution/policies.json",
            "/opt/zen/distribution/policies.json",
            "/opt/zen-browser/distribution/policies.json",
        ],
    },
    LinuxBrowserSpec {
        id: "librewolf",
        name: "LibreWolf",
        family: "gecko",
        bins: &["librewolf"],
        opt_bins: &["/opt/librewolf/librewolf"],
        desktop_tokens: &["librewolf"],
        flatpak_ids: &["io.gitlab.librewolf-community"],
        proc_tokens: &["librewolf"],
        policy_paths: &["/etc/librewolf/policies/policies.json"],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "floorp",
        name: "Floorp",
        family: "gecko",
        bins: &["floorp"],
        opt_bins: &["/opt/floorp/floorp"],
        desktop_tokens: &["floorp"],
        flatpak_ids: &["one.ablaze.floorp"],
        proc_tokens: &["floorp"],
        policy_paths: &["/etc/floorp/policies/policies.json"],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "waterfox",
        name: "Waterfox",
        family: "gecko",
        bins: &["waterfox", "waterfox-g"],
        opt_bins: &["/opt/waterfox/waterfox"],
        desktop_tokens: &["waterfox"],
        flatpak_ids: &["net.waterfox.waterfox"],
        proc_tokens: &["waterfox"],
        policy_paths: &["/etc/waterfox/policies/policies.json"],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "chrome",
        name: "Google Chrome",
        family: "chromium",
        bins: &["google-chrome", "google-chrome-stable"],
        opt_bins: &["/opt/google/chrome/chrome"],
        desktop_tokens: &["google-chrome"],
        flatpak_ids: &["com.google.Chrome"],
        proc_tokens: &["chrome"],
        policy_paths: &["/etc/opt/chrome/policies/managed/blocker.json"],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "chromium",
        name: "Chromium",
        family: "chromium",
        bins: &["chromium", "chromium-browser"],
        opt_bins: &[],
        desktop_tokens: &["chromium"],
        flatpak_ids: &["org.chromium.Chromium"],
        proc_tokens: &["chromium"],
        policy_paths: &[
            "/etc/chromium/policies/managed/blocker.json",
            "/etc/chromium-browser/policies/managed/blocker.json",
        ],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "brave",
        name: "Brave Browser",
        family: "chromium",
        bins: &["brave", "brave-browser"],
        opt_bins: &["/opt/brave.com/brave/brave"],
        desktop_tokens: &["brave-browser"],
        flatpak_ids: &["com.brave.Browser"],
        proc_tokens: &["brave"],
        policy_paths: &[
            "/etc/brave/policies/managed/blocker.json",
            "/etc/brave-browser/policies/managed/blocker.json",
            "/etc/brave-origin/policies/managed/blocker.json",
        ],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "vivaldi",
        name: "Vivaldi",
        family: "chromium",
        bins: &["vivaldi", "vivaldi-stable"],
        opt_bins: &["/opt/vivaldi/vivaldi"],
        desktop_tokens: &["vivaldi"],
        flatpak_ids: &["com.vivaldi.Vivaldi"],
        proc_tokens: &["vivaldi"],
        policy_paths: &[
            "/etc/vivaldi/policies/managed/blocker.json",
            "/etc/opt/vivaldi/policies/managed/blocker.json",
            "/etc/chromium/policies/managed/blocker.json",
        ],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "edge",
        name: "Microsoft Edge",
        family: "chromium",
        bins: &["microsoft-edge", "microsoft-edge-stable"],
        opt_bins: &["/opt/microsoft/msedge/msedge"],
        desktop_tokens: &["microsoft-edge"],
        flatpak_ids: &["com.microsoft.Edge"],
        proc_tokens: &["msedge"],
        policy_paths: &["/etc/opt/edge/policies/managed/blocker.json"],
        vendor_seeds: &[],
    },
    LinuxBrowserSpec {
        id: "opera",
        name: "Opera",
        family: "chromium",
        bins: &["opera"],
        opt_bins: &["/opt/opera/opera"],
        desktop_tokens: &["opera"],
        flatpak_ids: &[],
        proc_tokens: &["opera"],
        policy_paths: &["/etc/opera/policies/managed/blocker.json"],
        vendor_seeds: &[],
    },
];

/// Deep-merge Blocker's Gecko policies into an existing or vendor-seeded `policies.json`
/// without wiping vendor keys such as Zen's `DisableAppUpdate: true`.
pub fn merge_gecko_policies_json(
    existing_json: Option<&str>,
    vendor_seed_json: Option<&str>,
    cfg: &Config,
) -> String {
    let mut root_obj = existing_json
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .or_else(|| vendor_seed_json.and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok()))
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    root_obj.insert("blocker-managed".to_string(), serde_json::json!(true));

    let mut policies = root_obj
        .get("policies")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    policies.insert(
        "DNSOverHTTPS".to_string(),
        serde_json::json!({ "Enabled": false, "Locked": true }),
    );
    policies.insert("BlockAboutConfig".to_string(), serde_json::json!(true));
    policies.insert("BlockAboutAddons".to_string(), serde_json::json!(true));
    policies.insert("IPProtectionAvailable".to_string(), serde_json::json!(false));
    policies.insert("DisablePrivateBrowsing".to_string(), serde_json::json!(true));

    let mut ext_settings = policies
        .get("ExtensionSettings")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    ext_settings.insert(
        "blocker-shield@blocker.local".to_string(),
        serde_json::json!({
            "installation_mode": "force_installed",
            "install_url": "http://127.0.0.1:19288/shield.xpi",
            "private_browsing": true
        }),
    );
    policies.insert("ExtensionSettings".to_string(), serde_json::Value::Object(ext_settings));

    let blocks = build_blocked_urls(true, cfg);
    if !blocks.is_empty() {
        let mut wf = policies
            .get("WebsiteFilter")
            .and_then(|v| v.as_object())
            .cloned()
            .unwrap_or_default();
        wf.insert("Block".to_string(), serde_json::json!(blocks));
        policies.insert("WebsiteFilter".to_string(), serde_json::Value::Object(wf));
    }

    root_obj.insert("policies".to_string(), serde_json::Value::Object(policies));
    serde_json::to_string_pretty(&serde_json::Value::Object(root_obj)).unwrap() + "\n"
}

/// Remove only Blocker's keys from a Gecko `policies.json`, preserving vendor keys.
/// Returns `None` if no non-Blocker keys remain (file can be removed).
pub fn remove_gecko_blocker_keys(existing_json: &str) -> Option<String> {
    let mut root_obj = serde_json::from_str::<serde_json::Value>(existing_json)
        .ok()?
        .as_object()?
        .clone();
    root_obj.remove("blocker-managed");

    if let Some(mut policies) = root_obj
        .get("policies")
        .and_then(|v| v.as_object())
        .cloned()
    {
        policies.remove("DNSOverHTTPS");
        policies.remove("BlockAboutConfig");
        policies.remove("BlockAboutAddons");
        policies.remove("IPProtectionAvailable");
        policies.remove("DisablePrivateBrowsing");
        policies.remove("WebsiteFilter");

        if let Some(mut ext) = policies
            .get("ExtensionSettings")
            .and_then(|v| v.as_object())
            .cloned()
        {
            ext.remove("blocker-shield@blocker.local");
            if ext.is_empty() {
                policies.remove("ExtensionSettings");
            } else {
                policies.insert("ExtensionSettings".to_string(), serde_json::Value::Object(ext));
            }
        }

        if policies.is_empty() {
            root_obj.remove("policies");
        } else {
            root_obj.insert("policies".to_string(), serde_json::Value::Object(policies));
        }
    }

    if root_obj.is_empty() {
        None
    } else {
        Some(serde_json::to_string_pretty(&serde_json::Value::Object(root_obj)).unwrap() + "\n")
    }
}

fn effective_cfg_for_policies(cfg: &Config) -> Config {
    let mut effective = cfg.clone();
    if effective.shield_ext_id.is_empty() {
        if let Ok(id) = fs::read_to_string(paths::shield_ext_id_file()) {
            let trimmed = id.trim().to_string();
            if trimmed.len() == 32 {
                effective.shield_ext_id = trimmed;
            }
        }
    }
    effective
}

fn read_first_existing(paths_list: &[&str]) -> Option<String> {
    for &p in paths_list {
        if let Ok(txt) = fs::read_to_string(p) {
            return Some(txt);
        }
    }
    None
}

fn write_browser_spec(spec: &LinuxBrowserSpec, effective: &Config) {
    if spec.family == "gecko" {
        for &p_str in spec.policy_paths {
            let p = Path::new(p_str);
            let existing = fs::read_to_string(p).ok();
            let seed = if existing.is_none() {
                read_first_existing(spec.vendor_seeds)
            } else {
                None
            };
            let want = merge_gecko_policies_json(existing.as_deref(), seed.as_deref(), effective);
            ensure_file(p, &want, 0o644);
        }
    } else {
        let want = policy_json(false, effective);
        for &p_str in spec.policy_paths {
            ensure_file(Path::new(p_str), &want, 0o644);
        }
    }
}

fn remove_browser_spec(spec: &LinuxBrowserSpec) {
    for &p_str in spec.policy_paths {
        let p = Path::new(p_str);
        if !p.exists() {
            continue;
        }
        if spec.family == "gecko" {
            if let Ok(cur) = fs::read_to_string(p) {
                set_immutable(p, false);
                match remove_gecko_blocker_keys(&cur) {
                    Some(remaining) => {
                        let _ = fs::write(p, remaining);
                    }
                    None => {
                        let _ = fs::remove_file(p);
                    }
                }
            }
        } else {
            set_immutable(p, false);
            let _ = fs::remove_file(p);
        }
    }
}

fn desktop_files_lower() -> Vec<String> {
    let mut out = Vec::new();
    for dir in [
        "/usr/share/applications",
        "/usr/local/share/applications",
    ] {
        if let Ok(rd) = fs::read_dir(dir) {
            for ent in rd.flatten() {
                if let Some(name) = ent.file_name().to_str() {
                    if name.ends_with(".desktop") {
                        out.push(name.to_ascii_lowercase());
                    }
                }
            }
        }
    }
    out
}

fn flatpak_apps_lower() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(o) = Command::new("flatpak").args(["list", "--app", "--columns=application"]).output() {
        if o.status.success() {
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let t = line.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    out.push(t);
                }
            }
        }
    }
    out
}

fn running_proc_lines() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir("/proc") {
        for ent in rd.flatten() {
            let fname = ent.file_name();
            if !fname.to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(comm) = fs::read_to_string(ent.path().join("comm")) {
                out.push(comm.trim().to_ascii_lowercase());
            }
        }
    }
    out
}

fn bin_in_path(bin: &str) -> bool {
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in path_env.split(':') {
            if Path::new(dir).join(bin).exists() {
                return true;
            }
        }
    }
    for dir in ["/usr/bin", "/usr/local/bin", "/bin"] {
        if Path::new(dir).join(bin).exists() {
            return true;
        }
    }
    false
}

fn is_browser_policy_active(spec: &LinuxBrowserSpec) -> bool {
    for &p_str in spec.policy_paths {
        if let Ok(txt) = fs::read_to_string(p_str) {
            if spec.family == "gecko" {
                if txt.contains("blocker-shield@blocker.local") {
                    return true;
                }
            } else if txt.contains("ExtensionInstallForcelist") || txt.contains("URLBlocklist") {
                return true;
            }
        }
    }
    false
}

pub fn detect_browsers(disabled_ids: &[String]) -> Vec<blocker_core::ipc::DetectedBrowser> {
    let desktops = desktop_files_lower();
    let flatpaks = flatpak_apps_lower();
    let procs = running_proc_lines();

    LINUX_BROWSERS
        .iter()
        .map(|spec| {
            let native_bin = spec.bins.iter().any(|b| bin_in_path(b))
                || spec.opt_bins.iter().any(|p| Path::new(p).exists())
                || desktops
                    .iter()
                    .any(|d| spec.desktop_tokens.iter().any(|tok| d.contains(tok)));
            let flatpak_hit = flatpaks
                .iter()
                .any(|f| spec.flatpak_ids.iter().any(|id| f == &id.to_ascii_lowercase()));

            let installed = native_bin || flatpak_hit;
            let running = procs
                .iter()
                .any(|p| spec.proc_tokens.iter().any(|tok| p.contains(tok)));
            let policy_present = is_browser_policy_active(spec);
            let explicitly_disabled = disabled_ids.iter().any(|d| d == spec.id);
            let protected = policy_present && !explicitly_disabled;
            let note = if flatpak_hit && !native_bin {
                Some("Sandboxed Flatpak — system /etc policy paths may not apply inside sandbox".to_string())
            } else {
                None
            };

            blocker_core::ipc::DetectedBrowser {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                family: spec.family.to_string(),
                installed,
                protected,
                running,
                policy_path: spec.policy_paths.first().copied().unwrap_or("").to_string(),
                note,
            }
        })
        .collect()
}

pub fn apply_browser_policy(id: &str, enabled: bool, cfg: &Config) -> Result<(), String> {
    let spec = LINUX_BROWSERS
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| format!("unknown browser id: {}", id))?;
    if enabled {
        let effective = effective_cfg_for_policies(cfg);
        write_browser_spec(spec, &effective);
    } else {
        remove_browser_spec(spec);
    }
    Ok(())
}

pub fn policies_apply(cfg: &Config) {
    policies_apply_with_disabled(cfg, &[]);
}

pub fn policies_apply_with_disabled(cfg: &Config, disabled_ids: &[String]) {
    let effective = effective_cfg_for_policies(cfg);
    for spec in LINUX_BROWSERS {
        if disabled_ids.iter().any(|d| d == spec.id) {
            remove_browser_spec(spec);
        } else {
            write_browser_spec(spec, &effective);
        }
    }
}

fn policies_remove() {
    for spec in LINUX_BROWSERS {
        remove_browser_spec(spec);
    }
}

fn verify_timeprotect_elf(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        return false;
    }
    let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    #[cfg(target_arch = "x86_64")]
    let arch_ok = machine == 0x3E;
    #[cfg(target_arch = "aarch64")]
    let arch_ok = machine == 0xB7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let arch_ok = true;
    arch_ok
}

fn ensure_time_protection() {
    if !active() {
        return;
    }
    ensure_file(&paths::time_lock_marker(), "locked\n", 0o644);

    let lib_path = paths::timeprotect_lib();
    if lib_path.is_file() && verify_timeprotect_elf(&lib_path) {
        let _ = fs::set_permissions(&lib_path, fs::Permissions::from_mode(0o644));
        let lib_str = lib_path.to_string_lossy().into_owned();
        let preload = paths::ld_so_preload();
        let cur = fs::read_to_string(&preload).unwrap_or_default();
        if !cur.contains(&lib_str) {
            let mut updated = cur;
            if !updated.is_empty() && !updated.ends_with('\n') {
                updated.push('\n');
            }
            updated.push_str(&lib_str);
            updated.push('\n');
            write_protected(&preload, updated.as_bytes(), 0o644, true);
        } else if !is_immutable(&preload) {
            set_immutable(&preload, true);
        }
        if !is_immutable(&lib_path) {
            set_immutable(&lib_path, true);
        }
    }

    let date_script = "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    -s|--set|--set=*)\n      echo \"blocker: altering system time is restricted by Night Curfew anti-tamper policy.\" >&2\n      exit 1\n      ;;\n  esac\ndone\nexec /usr/bin/date \"$@\"\n";
    ensure_file(&paths::date_wrapper(), date_script, 0o755);

    let timedatectl_script = "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    set-time|set-timezone|set-ntp)\n      echo \"blocker: altering system time/timezone is restricted by Night Curfew anti-tamper policy.\" >&2\n      exit 1\n      ;;\n  esac\ndone\nexec /usr/bin/timedatectl \"$@\"\n";
    ensure_file(&paths::timedatectl_wrapper(), timedatectl_script, 0o755);

    let hwclock_script = "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    --set|--set=*|-w|--systohc|-s|--hctosys)\n      echo \"blocker: modifying hardware clock is restricted by Night Curfew anti-tamper policy.\" >&2\n      exit 1\n      ;;\n  esac\ndone\nexec /usr/bin/hwclock \"$@\"\n";
    ensure_file(&paths::hwclock_wrapper(), hwclock_script, 0o755);

    if Path::new("/etc/polkit-1/rules.d").exists() {
        let polkit_rule = "// Managed by blocker: block time changes and manual service stop\npolkit.addRule(function(action, subject) {\n    if (action.id == \"org.freedesktop.timedate1.set-time\" ||\n        action.id == \"org.freedesktop.timedate1.set-local-rtc\" ||\n        action.id == \"org.freedesktop.timedate1.set-timezone\" ||\n        action.id == \"org.freedesktop.timedate1.set-ntp\") {\n        return polkit.Result.NO;\n    }\n    if (action.id == \"org.freedesktop.systemd1.manage-units\") {\n        var unit = action.lookup(\"unit\");\n        if (unit == \"blocker.service\" ||\n            unit == \"blocker-daemon.service\" ||\n            unit == \"blocker-guard.service\" ||\n            unit == \"blocker-guard.timer\") {\n            return polkit.Result.NO;\n        }\n    }\n});\n";
        ensure_file(&paths::polkit_time_rule(), polkit_rule, 0o644);
    }

    if Path::new("/etc/sudoers.d").exists() {
        let sudo_rule = "# Managed by blocker: restrict commands that alter system time\nALL ALL = (ALL:ALL) ALL, !/usr/bin/timedatectl set-time*, !/usr/bin/timedatectl set-timezone*, !/usr/bin/date *-s*, !/usr/bin/date *--set*, !/usr/bin/hwclock *--set*, !/usr/bin/hwclock *-w*, !/usr/bin/hwclock *--systohc*, !/usr/bin/hwclock *-s*, !/usr/bin/hwclock *--hctosys*\n";
        ensure_file(&paths::sudoers_time_dropin(), sudo_rule, 0o440);
    }
}

fn remove_time_protection() {
    if !active() {
        return;
    }
    let lib_str = paths::timeprotect_lib().to_string_lossy().into_owned();
    let preload = paths::ld_so_preload();
    if preload.exists() {
        set_immutable(&preload, false);
        if let Ok(cur) = fs::read_to_string(&preload) {
            let kept: Vec<&str> = cur
                .lines()
                .filter(|l| !l.contains(&lib_str))
                .collect();
            if kept.is_empty() {
                let _ = fs::remove_file(&preload);
            } else {
                let mut out = kept.join("\n");
                out.push('\n');
                let _ = vault::write_atomic(&preload, out.as_bytes(), 0o644);
            }
        }
    }
    let tlock = paths::time_lock_marker();
    if tlock.exists() {
        set_immutable(&tlock, false);
        let _ = fs::remove_file(&tlock);
    }
    let old_polkit = Path::new("/etc/polkit-1/rules.d/90-blocker-time.rules");
    if old_polkit.exists() {
        set_immutable(old_polkit, false);
        let _ = fs::remove_file(old_polkit);
    }
    for p in [
        paths::date_wrapper(),
        paths::timedatectl_wrapper(),
        paths::hwclock_wrapper(),
        paths::polkit_time_rule(),
        paths::sudoers_time_dropin(),
    ] {
        if p.exists() {
            set_immutable(&p, false);
            let _ = fs::remove_file(&p);
        }
    }
}

fn ensure_systemd_state() {
    if !systemd_present() {
        return;
    }
    if sysctl(&["is-enabled", "--quiet", "blocker.service"]) != 0 {
        sysctl(&["enable", "blocker.service"]);
    }
    if sysctl(&["is-enabled", "--quiet", "blocker-guard.timer"]) != 0
        || sysctl(&["is-active", "--quiet", "blocker-guard.timer"]) != 0
    {
        sysctl(&["enable", "--now", "blocker-guard.timer"]);
    }
}

pub fn is_any_browser_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(ent.path().join("comm")) {
            let c = comm.trim().to_ascii_lowercase();
            if matches!(
                c.as_str(),
                "brave" | "brave-browser" | "chrome" | "chromium" | "msedge" | "vivaldi-bin"
            ) {
                return true;
            }
        }
    }
    false
}

pub fn clear_stale_browser_extension_cache(ext_id: &str, want_ver: &str) -> Result<usize, String> {
    if ext_id.len() != 32 {
        return Ok(0);
    }
    if is_any_browser_running() {
        return Err("Close Chromium/Brave/Edge browsers completely so cached extension profiles can be refreshed.".to_string());
    }

    let mut homes = vec![PathBuf::from("/root")];
    if let Ok(entries) = fs::read_dir("/home") {
        for e in entries.flatten() {
            if e.path().is_dir() {
                homes.push(e.path());
            }
        }
    }

    let mut profile_dirs = Vec::new();
    for home in homes {
        let cfg_root = home.join(".config");
        if !cfg_root.is_dir() {
            continue;
        }
        for browser_root in [
            cfg_root.join("google-chrome"),
            cfg_root.join("chromium"),
            cfg_root.join("vivaldi"),
            cfg_root.join("microsoft-edge"),
        ] {
            if let Ok(ents) = fs::read_dir(browser_root) {
                for e in ents.flatten() {
                    if e.path().is_dir() {
                        profile_dirs.push(e.path());
                    }
                }
            }
        }
        let brave_root = cfg_root.join("BraveSoftware");
        if let Ok(variants) = fs::read_dir(brave_root) {
            for v in variants.flatten() {
                if let Ok(profs) = fs::read_dir(v.path()) {
                    for p in profs.flatten() {
                        if p.path().is_dir() {
                            profile_dirs.push(p.path());
                        }
                    }
                }
            }
        }
    }

    let mut refreshed = 0usize;
    let ver_prefix = format!("{}_", want_ver);
    for prof in profile_dirs {
        let ext_dir = prof.join("Extensions").join(ext_id);
        let prefs_path = prof.join("Preferences");
        if !ext_dir.exists() && !prefs_path.exists() {
            continue;
        }
        let mut has_want_dir = false;
        if ext_dir.is_dir() {
            if let Ok(ents) = fs::read_dir(&ext_dir) {
                has_want_dir = ents
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(&ver_prefix));
            }
        }
        let mut changed = false;
        if ext_dir.is_dir() && !has_want_dir && fs::remove_dir_all(&ext_dir).is_ok() {
            changed = true;
        }
        if prefs_path.is_file() {
            if let Ok(meta) = fs::metadata(&prefs_path) {
                if let Ok(raw) = fs::read_to_string(&prefs_path) {
                    if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&raw) {
                        let cur_ver = json
                            .get("extensions")
                            .and_then(|e| e.get("settings"))
                            .and_then(|s| s.get(ext_id))
                            .and_then(|x| x.get("manifest"))
                            .and_then(|m| m.get("version"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        let has_uc = json
                            .get("updateclientdata")
                            .and_then(|u| u.get("apps"))
                            .and_then(|a| a.get(ext_id))
                            .is_some();

                        if cur_ver.as_deref().is_some_and(|v| v != want_ver)
                            || (!has_want_dir && has_uc)
                        {
                            if let Some(settings) = json
                                .get_mut("extensions")
                                .and_then(|e| e.get_mut("settings"))
                                .and_then(|s| s.as_object_mut())
                            {
                                settings.remove(ext_id);
                            }
                            if let Some(apps) = json
                                .get_mut("updateclientdata")
                                .and_then(|u| u.get_mut("apps"))
                                .and_then(|a| a.as_object_mut())
                            {
                                apps.remove(ext_id);
                            }
                            if let Ok(out) = serde_json::to_vec(&json) {
                                let tmp = prefs_path.with_extension("blocker.tmp");
                                if fs::write(&tmp, out).is_ok() {
                                    let _ = fs::set_permissions(
                                        &tmp,
                                        fs::Permissions::from_mode(meta.mode() & 0o777),
                                    );
                                    unsafe {
                                        let c_tmp = std::ffi::CString::new(
                                            tmp.to_string_lossy().as_bytes(),
                                        );
                                        if let Ok(ct) = c_tmp {
                                            libc::chown(ct.as_ptr(), meta.uid(), meta.gid());
                                        }
                                    }
                                    if fs::rename(&tmp, &prefs_path).is_ok() {
                                        changed = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if changed {
            refreshed += 1;
        }
    }
    Ok(refreshed)
}

pub fn arm(cfg: &Config) {
    if !active() {
        return;
    }
    let _ = fs::remove_file(paths::disabled_flag());
    for d in [paths::etc_dir(), paths::state_dir(), paths::vault_dir()] {
        let _ = fs::create_dir_all(&d);
    }
    let _ = fs::set_permissions(paths::etc_dir(), fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(paths::vault_dir(), fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(paths::state_dir(), fs::Permissions::from_mode(0o711));

    ensure_binary();
    ensure_units();
    ensure_systemd_state();
    ensure_time_protection();
    if cfg.takeover_resolver {
        takeover_resolver();
        manage_network_daemons(true);
    }
    if cfg.browser_policies {
        policies_apply(cfg);
    }
    if cfg.firewall {
        firewall_apply();
    }
    for f in locked_files() {
        if f.exists() {
            set_immutable(&f, true);
        }
    }
    for f in [paths::keywords(), paths::whitelist()] {
        if f.exists() {
            set_immutable(&f, true);
        }
    }
}

pub fn maintain_fast(cfg: &Config, processed: u32) {
    if !active() {
        return;
    }
    ensure_binary();
    ensure_units();
    if cfg.takeover_resolver {
        takeover_resolver();
    }
    for f in locked_files() {
        if f.exists() && !is_immutable(&f) {
            set_immutable(&f, true);
        }
    }

    let now = unix_now();
    let files = [paths::keywords(), paths::whitelist()];
    let mut unlocked = UNLOCKED_SINCE.lock().unwrap();
    for (i, f) in files.iter().enumerate() {
        if f.exists() && !is_immutable(f) {
            if unlocked[i] == 0 {
                unlocked[i] = now;
            }
            if (processed & (1u32 << i)) != 0 || now.saturating_sub(unlocked[i]) >= 60 {
                let _ = fs::set_permissions(f, fs::Permissions::from_mode(0o600));
                set_immutable(f, true);
                unlocked[i] = 0;
            }
        } else {
            unlocked[i] = 0;
        }
    }
}

pub fn maintain_slow(cfg: &Config) {
    if !active() {
        return;
    }
    ensure_systemd_state();
    ensure_time_protection();
    if cfg.takeover_resolver {
        manage_network_daemons(true);
    }
    if cfg.browser_policies {
        policies_apply(cfg);
    }
    if cfg.firewall && !firewall_present() {
        firewall_apply();
    }
}

pub fn disarm(cfg: &Config, uninstall: bool) {
    let _ = cfg;
    if active() {
        firewall_remove();
        policies_remove();
        remove_time_protection();
        restore_resolver();
        manage_network_daemons(false);
        for f in locked_files() {
            set_immutable(&f, false);
        }
        set_immutable(&paths::keywords(), false);
        set_immutable(&paths::whitelist(), false);
        for u in UNITS {
            set_immutable(&paths::unit_dir().join(format!("{}.d", u)), false);
        }
    }
    let _ = fs::remove_file(paths::baseline());
    let _ = fs::remove_file(paths::wl_baseline());
    let _ = fs::create_dir_all(paths::state_dir());
    if !uninstall {
        let _ = vault::write_atomic(&paths::disabled_flag(), b"paused\n", 0o600);
    } else {
        if active() {
            sysctl(&["disable", "--now", "blocker-guard.timer"]);
            sysctl(&["disable", "--now", "blocker-crxserve.service"]);
            sysctl(&["disable", "blocker.service"]);
        }
        for u in UNITS {
            let _ = fs::remove_file(paths::unit_dir().join(u));
            let _ = fs::remove_dir_all(paths::unit_dir().join(format!("{}.d", u)));
        }
        let _ = fs::remove_file(paths::unit_dir().join("blocker-crxserve.service"));
        let _ = fs::remove_dir_all(paths::unit_dir().join("blocker-crxserve.service.d"));
        let _ = fs::remove_dir_all(paths::etc_dir());
        let _ = fs::remove_dir_all(paths::state_dir());
        let _ = fs::remove_dir_all(paths::vault_dir());
        let _ = fs::remove_file(paths::daemon_bin());
        let _ = fs::remove_file(paths::legacy_cli_bin());
        let _ = fs::remove_file(Path::new("/usr/local/bin/blocker-gui"));
        let _ = fs::remove_dir_all(paths::timeprotect_dir());
        let _ = fs::remove_dir_all(paths::shield_dir());
        let _ = fs::remove_dir_all(Path::new("/usr/share/doc/blocker"));
        let _ = fs::remove_file(Path::new("/usr/share/applications/blocker.desktop"));
        let _ = fs::remove_file(Path::new("/usr/share/polkit-1/actions/org.blocker.policy"));
        let _ = fs::remove_file(Path::new("/usr/share/pixmaps/blocker.png"));
        for sz in ["32x32", "128x128", "256x256", "512x512"] {
            let _ = fs::remove_file(format!("/usr/share/icons/hicolor/{}/apps/blocker.png", sz));
        }
        if active() {
            let _ = Command::new("update-desktop-database")
                .args(["-q", "/usr/share/applications"])
                .status();
            let _ = Command::new("gtk-update-icon-cache")
                .args(["-q", "-f", "-t", "/usr/share/icons/hicolor"])
                .status();
            sysctl(&["daemon-reload"]);
        }
    }
}

pub fn health_matrix(cfg: &Config, crx_active: bool) -> Vec<HealthCheckItem> {
    let is_active = active();
    let resolver_ok = if is_active {
        resolv_ok() && is_immutable(&paths::resolv_conf())
    } else {
        true
    };
    let fw_ok = if cfg.firewall && is_active {
        firewall_present()
    } else {
        !cfg.firewall || !is_active
    };
    let time_ok = if is_active {
        paths::ld_so_preload().exists() && is_immutable(&paths::ld_so_preload())
    } else {
        true
    };
    let watchdog_ok = if is_active {
        sysctl(&["is-active", "--quiet", "blocker-guard.timer"]) == 0
    } else {
        true
    };
    let files_immutable = if is_active {
        [paths::daemon_bin(), paths::conf(), paths::vault_key()]
            .iter()
            .all(|p| !p.exists() || is_immutable(p))
    } else {
        true
    };

    vec![
        HealthCheckItem {
            id: "dns".to_string(),
            label: "DNS Proxy".to_string(),
            detail: cfg.listen.to_string(),
            healthy: true,
        },
        HealthCheckItem {
            id: "firewall".to_string(),
            label: "Firewall / nftables".to_string(),
            detail: if !is_active {
                "dev mode (unprivileged)".to_string()
            } else if fw_ok {
                "inet blocker active (ports 53/853)".to_string()
            } else {
                "nftables rules missing".to_string()
            },
            healthy: fw_ok,
        },
        HealthCheckItem {
            id: "resolver".to_string(),
            label: "Resolver Lock".to_string(),
            detail: if !is_active {
                "dev mode".to_string()
            } else if resolver_ok {
                "/etc/resolv.conf -> 127.0.0.1 (immutable)".to_string()
            } else {
                "resolv.conf unlocked or drifted".to_string()
            },
            healthy: resolver_ok,
        },
        HealthCheckItem {
            id: "browser".to_string(),
            label: "Browser Shield".to_string(),
            detail: if crx_active {
                "CRX/XPI server active on :19288 + policies".to_string()
            } else {
                "CRX server offline".to_string()
            },
            healthy: crx_active,
        },
        HealthCheckItem {
            id: "timeguard".to_string(),
            label: "Time Guard".to_string(),
            detail: if !is_active {
                "monotonic rollback guard active".to_string()
            } else if time_ok {
                "LD_PRELOAD + wrappers + polkit armed".to_string()
            } else {
                "time preload guard inactive".to_string()
            },
            healthy: time_ok,
        },
        HealthCheckItem {
            id: "watchdog".to_string(),
            label: "Watchdog & Locks".to_string(),
            detail: if !is_active {
                "dev mode".to_string()
            } else if watchdog_ok && files_immutable {
                "systemd guard timer + chattr +i active".to_string()
            } else {
                "watchdog or immutable flags degraded".to_string()
            },
            healthy: watchdog_ok && files_immutable,
        },
    ]
}

pub fn trigger_poweroff() {
    unsafe {
        libc::sync();
    }
    let _ = Command::new("systemctl").arg("poweroff").status();
    let _ = Command::new("shutdown").args(["-h", "now"]).status();
    let _ = Command::new("poweroff").status();
}

pub fn lock_sessions() {
    let _ = Command::new("loginctl").arg("lock-sessions").status();
}

pub fn ensure_control_socket_permissions(sock_path: &Path) {
    if let Some(parent) = sock_path.parent() {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o711));
    }
    // Attempt group `blocker` (0660); fallback to 0666 so unprivileged GUI user can reach IPC,
    // strictly enforced at connect time via SO_PEERCRED + Lock Ratchet.
    let mut gid: Option<u32> = None;
    if let Ok(group_name) = std::ffi::CString::new("blocker") {
        unsafe {
            let grp = libc::getgrnam(group_name.as_ptr());
            if !grp.is_null() {
                gid = Some((*grp).gr_gid);
            }
        }
    }
    if let Some(g) = gid {
        if let Ok(c_path) = std::ffi::CString::new(sock_path.to_string_lossy().as_bytes()) {
            unsafe {
                libc::chown(c_path.as_ptr(), 0, g);
            }
        }
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660));
    } else {
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o666));
    }
}


pub fn spawn_uninstall_cleanup() {
    let cmd = "sleep 1; \
        systemctl stop blocker.service blocker-daemon.service blocker-guard.timer blocker-guard.service 2>/dev/null || true; \
        systemctl disable blocker.service blocker-daemon.service blocker-guard.timer blocker-guard.service 2>/dev/null || true; \
        rm -rf /etc/systemd/system/blocker.service /etc/systemd/system/blocker.service.d \
               /etc/systemd/system/blocker-daemon.service /etc/systemd/system/blocker-daemon.service.d \
               /etc/systemd/system/blocker-guard.service /etc/systemd/system/blocker-guard.timer \
               /var/lib/blocker /var/lib/.fc-cache /etc/blocker \
               /usr/local/sbin/blocker /usr/local/sbin/blocker-daemon \
               /usr/local/bin/blocker-daemon /usr/local/bin/blocker-gui \
               /usr/local/lib/libtimeprotect.so /usr/local/lib/blocker \
               /usr/share/blocker /usr/share/applications/blocker*.desktop \
               /usr/share/polkit-1/actions/org.blocker.policy 2>/dev/null || true; \
        systemctl daemon-reload 2>/dev/null || true";
    let _ = Command::new("nohup")
        .args(["sh", "-c", cmd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
