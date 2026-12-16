use std::ffi::c_void;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr::null_mut;

use serde::{Deserialize, Serialize};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree, LUID};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmSubLayerDeleteByKey0,
    FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER0,
    FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK,
    FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0,
};
use windows::Win32::Networking::WinSock::AF_UNSPEC;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    DACL_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, PSECURITY_DESCRIPTOR,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES,
    TOKEN_QUERY,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, SetServiceObjectSecurity,
    SC_MANAGER_CONNECT,
};
use windows::Win32::System::Shutdown::{
    InitiateSystemShutdownExW, SHTDN_REASON_MAJOR_APPLICATION, SHTDN_REASON_MINOR_OTHER,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use blocker_core::config::Config;
use blocker_core::ipc::HealthCheckItem;
use blocker_core::{embedded, paths, vault};

pub const SERVICE_NAME: &str = "BlockerService";
const SUBLAYER_GUID: GUID = GUID::from_u128(0xB10C_4E40_A110_4891_9A1B_000000000001);

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn active() -> bool {
    if paths::is_dev() {
        return false;
    }
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elev as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

fn run_hidden(program: &str, args: &[&str]) -> i32 {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.code().unwrap_or(-1))
        .unwrap_or(-1)
}

pub fn set_service_locked_dacl(locked: bool) -> bool {
    // When locked: LocalSystem (SY) gets full control; Administrators (BA) & Authenticated Users (AU)
    // can only query/start, NOT stop, pause, delete, or overwrite DACL.
    let sddl = if locked {
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLO;;;BA)(A;;CCLCSWRP;;;AU)"
    } else {
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRP;;;AU)"
    };
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
            return false;
        };
        let w_name = to_wide(SERVICE_NAME);
        let Ok(svc) = OpenServiceW(scm, PCWSTR(w_name.as_ptr()), 0x0004_0000 | 0x0002_0000) else {
            let _ = CloseServiceHandle(scm);
            return false;
        };
        let w_sddl = to_wide(sddl);
        let mut psd = PSECURITY_DESCRIPTOR::default();
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(w_sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut psd,
            None,
        )
        .is_ok();
        let applied = if ok {
            SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, psd).is_ok()
        } else {
            false
        };
        if !psd.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(psd.0)));
        }
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        applied
    }
}

fn ensure_watchdog_task() {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| paths::daemon_bin())
        .to_string_lossy()
        .into_owned();
    let tr = format!("\"{}\" guard", exe);
    run_hidden(
        "schtasks",
        &[
            "/Create",
            "/TN",
            r"\Blocker\BlockerGuard",
            "/TR",
            &tr,
            "/SC",
            "MINUTE",
            "/MO",
            "1",
            "/RU",
            "SYSTEM",
            "/RL",
            "HIGHEST",
            "/F",
        ],
    );
    run_hidden(
        "sc",
        &[
            "failure",
            SERVICE_NAME,
            "reset=",
            "0",
            "actions=",
            "restart/1000/restart/1000/restart/1000",
        ],
    );
}

fn remove_watchdog_task() {
    run_hidden("schtasks", &["/Delete", "/TN", r"\Blocker\BlockerGuard", "/F"]);
}

fn apply_wfp_filters() -> bool {
    let exe = std::env::current_exe().unwrap_or_else(|_| paths::daemon_bin());
    let w_exe = to_wide(&exe.to_string_lossy());
    unsafe {
        let mut engine = HANDLE::default();
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        if FwpmEngineOpen0(None, 0x0A, None, Some(&session), &mut engine) != 0 {
            return false;
        }

        let _ = FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_GUID);
        let mut sublayer_name = to_wide("Blocker DNS Guard");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER_GUID,
            displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                name: PWSTR(sublayer_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            weight: 0xFFFF,
            ..Default::default()
        };
        if FwpmSubLayerAdd0(engine, &sublayer, None) != 0 {
            let _ = FwpmEngineClose0(engine);
            return false;
        }

        let mut app_id_ptr: *mut FWP_BYTE_BLOB = null_mut();
        let have_app = FwpmGetAppIdFromFileName0(PCWSTR(w_exe.as_ptr()), &mut app_id_ptr) == 0;

        let mut filter_name = to_wide("Blocker DNS Filter");

        for &layer in &[FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6] {
            let is_v4 = layer == FWPM_LAYER_ALE_AUTH_CONNECT_V4;

            // 1. Permit blocker-daemon.exe itself
            if have_app && !app_id_ptr.is_null() {
                let cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            byteBlob: app_id_ptr,
                        },
                    },
                };
                let filter = FWPM_FILTER0 {
                    displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_mut_ptr()),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: SUBLAYER_GUID,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                            uint8: 15,
                        },
                    },
                    numFilterConditions: 1,
                    filterCondition: &cond as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let _ = FwpmFilterAdd0(engine, &filter, None, None);
            }

            // 2. Permit loopback (127.0.0.1 / ::1)
            if is_v4 {
                let mut v4_mask = FWP_V4_ADDR_AND_MASK {
                    addr: 0x7F00_0001,
                    mask: 0xFFFF_FFFF,
                };
                let cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_mask,
                        },
                    },
                };
                let filter = FWPM_FILTER0 {
                    displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_mut_ptr()),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: SUBLAYER_GUID,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                            uint8: 14,
                        },
                    },
                    numFilterConditions: 1,
                    filterCondition: &cond as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let _ = FwpmFilterAdd0(engine, &filter, None, None);
            } else {
                let mut v6_mask = FWP_V6_ADDR_AND_MASK {
                    addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    prefixLength: 128,
                };
                let cond = FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_mask,
                        },
                    },
                };
                let filter = FWPM_FILTER0 {
                    displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                        name: PWSTR(filter_name.as_mut_ptr()),
                        description: PWSTR::null(),
                    },
                    layerKey: layer,
                    subLayerKey: SUBLAYER_GUID,
                    weight: FWP_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                            uint8: 14,
                        },
                    },
                    numFilterConditions: 1,
                    filterCondition: &cond as *const _ as *mut _,
                    action: FWPM_ACTION0 {
                        r#type: FWP_ACTION_PERMIT,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                let _ = FwpmFilterAdd0(engine, &filter, None, None);
            }

            // 3. Block outbound UDP & TCP ports 53 and 853 for all other processes
            for proto in [6u8, 17u8] {
                for port in [53u16, 853u16] {
                    let conds = [
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT8,
                                Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                                    uint8: proto,
                                },
                            },
                        },
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT16,
                                Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                                    uint16: port,
                                },
                            },
                        },
                    ];
                    let filter = FWPM_FILTER0 {
                        displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name.as_mut_ptr()),
                            description: PWSTR::null(),
                        },
                        layerKey: layer,
                        subLayerKey: SUBLAYER_GUID,
                        weight: FWP_VALUE0 {
                            r#type: FWP_UINT8,
                            Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_VALUE0_0 {
                                uint8: 1,
                            },
                        },
                        numFilterConditions: conds.len() as u32,
                        filterCondition: conds.as_ptr() as *mut _,
                        action: FWPM_ACTION0 {
                            r#type: FWP_ACTION_BLOCK,
                            ..Default::default()
                        },
                        ..Default::default()
                    };
                    let _ = FwpmFilterAdd0(engine, &filter, None, None);
                }
            }
        }

        if have_app && !app_id_ptr.is_null() {
            FwpmFreeMemory0(&mut app_id_ptr as *mut _ as *mut *mut c_void);
        }
        // Keep engine handle leaked only if dynamic? Better: use persistent WFP or Windows Firewall fallback too.
        let _ = FwpmEngineClose0(engine);
        true
    }
}

fn firewall_apply() {
    let _ = apply_wfp_filters();
    // Persistent Windows Firewall rules (survive even across handle close)
    firewall_remove();
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| paths::daemon_bin())
        .to_string_lossy()
        .into_owned();
    for (name, proto, port) in [
        ("Blocker-Block-DNS-UDP", "UDP", "53"),
        ("Blocker-Block-DNS-TCP", "TCP", "53"),
        ("Blocker-Block-DoT-UDP", "UDP", "853"),
        ("Blocker-Block-DoT-TCP", "TCP", "853"),
    ] {
        run_hidden(
            "netsh",
            &[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", name),
                "dir=out",
                "action=block",
                &format!("protocol={}", proto),
                &format!("remoteport={}", port),
                "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255",
            ],
        );
    }
    run_hidden(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=Blocker-Allow-Daemon",
            "dir=out",
            "action=allow",
            &format!("program={}", exe),
        ],
    );
}

fn firewall_remove() {
    for name in [
        "Blocker-Block-DNS-UDP",
        "Blocker-Block-DNS-TCP",
        "Blocker-Block-DoT-UDP",
        "Blocker-Block-DoT-TCP",
        "Blocker-Allow-Daemon",
    ] {
        run_hidden(
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", &format!("name={}", name)],
        );
    }
}

#[derive(Serialize, Deserialize, Default)]
struct DnsBackup {
    interfaces: Vec<String>,
}

fn list_active_adapter_names() -> Vec<String> {
    let mut names = Vec::new();
    unsafe {
        let mut size: u32 = 16 * 1024;
        let mut buf = vec![0u8; size as usize];
        let rc = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if rc == ERROR_SUCCESS.0 {
            let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
            while !ptr.is_null() {
                let item = &*ptr;
                if item.IfType != 24 && !item.FriendlyName.is_null() {
                    if let Ok(friendly) = item.FriendlyName.to_string() {
                        if !friendly.is_empty() && !names.contains(&friendly) {
                            names.push(friendly);
                        }
                    }
                }
                ptr = item.Next;
            }
        }
    }
    names
}

fn takeover_resolver() {
    let backup_path = paths::dns_backup_file();
    let adapters = list_active_adapter_names();
    if !backup_path.exists() && !adapters.is_empty() {
        let b = DnsBackup {
            interfaces: adapters.clone(),
        };
        if let Ok(json) = serde_json::to_vec(&b) {
            let _ = vault::write_atomic(&backup_path, &json, 0o600);
        }
    }
    for name in &adapters {
        let name_arg = format!("name=\"{}\"", name);
        run_hidden(
            "netsh",
            &["interface", "ip", "set", "dnsservers", &name_arg, "static", "127.0.0.1", "primary"],
        );
        run_hidden(
            "netsh",
            &["interface", "ipv6", "set", "dnsservers", &name_arg, "static", "::1", "primary"],
        );
    }
    // Disable Windows built-in DoH discovery
    reg_set_dword(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableAutoDoh",
        0,
    );
}

fn restore_resolver() {
    let backup_path = paths::dns_backup_file();
    let adapters = if let Ok(raw) = fs::read_to_string(&backup_path) {
        serde_json::from_str::<DnsBackup>(&raw)
            .map(|b| b.interfaces)
            .unwrap_or_else(|_| list_active_adapter_names())
    } else {
        list_active_adapter_names()
    };
    for name in adapters {
        let name_arg = format!("name=\"{}\"", name);
        run_hidden(
            "netsh",
            &["interface", "ip", "set", "dnsservers", &name_arg, "dhcp"],
        );
        run_hidden(
            "netsh",
            &["interface", "ipv6", "set", "dnsservers", &name_arg, "dhcp"],
        );
    }
    let _ = fs::remove_file(backup_path);
}

fn reg_create_key(subkey: &str) -> Option<HKEY> {
    let w_sub = to_wide(subkey);
    let mut hkey = HKEY::default();
    unsafe {
        if RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(w_sub.as_ptr()),
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        ) == ERROR_SUCCESS
        {
            Some(hkey)
        } else {
            None
        }
    }
}

fn reg_set_dword(subkey: &str, name: &str, val: u32) {
    if let Some(hk) = reg_create_key(subkey) {
        let w_name = to_wide(name);
        let bytes = val.to_le_bytes();
        unsafe {
            let _ = RegSetValueExW(hk, PCWSTR(w_name.as_ptr()), Some(0), REG_DWORD, Some(&bytes));
            let _ = RegCloseKey(hk);
        }
    }
}

fn reg_set_sz(subkey: &str, name: &str, val: &str) {
    if let Some(hk) = reg_create_key(subkey) {
        let w_name = to_wide(name);
        let w_val = to_wide(val);
        let bytes: &[u8] =
            unsafe { std::slice::from_raw_parts(w_val.as_ptr() as *const u8, w_val.len() * 2) };
        unsafe {
            let _ = RegSetValueExW(hk, PCWSTR(w_name.as_ptr()), Some(0), REG_SZ, Some(bytes));
            let _ = RegCloseKey(hk);
        }
    }
}

fn build_blocked_urls(firefox: bool, cfg: &Config) -> Vec<String> {
    let mut list = Vec::new();
    if cfg.block_instagram_explore {
        let ig: &[&str] = if firefox {
            &[
                "*://*.instagram.com/explore*",
                "*://instagram.com/explore*",
                "*://*.instagram.com/api/v1/discover/web/explore_grid/*",
                "*://*.instagram.com/api/v1/web/search/*",
                "*://*.instagram.com/web/search/*",
                "*://*.instagram.com/api/v1/fbsearch/*",
                "*://*.instagram.com/tags/*",
            ]
        } else {
            &[
                "instagram.com/explore",
                "instagram.com/api/v1/discover/web/explore_grid",
                "instagram.com/api/v1/web/search",
                "instagram.com/web/search",
                "instagram.com/api/v1/fbsearch",
                "instagram.com/tags",
            ]
        };
        list.extend(ig.iter().map(|s| (*s).to_string()));
    }
    if cfg.block_reddit_nsfw {
        if firefox {
            list.push("*://*.reddit.com/over18*".to_string());
            list.push("*://*.reddit.com/r/over18*".to_string());
        } else {
            list.push("reddit.com/over18".to_string());
            list.push("reddit.com/r/over18".to_string());
        }
    }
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

struct WinBrowserSpec {
    id: &'static str,
    name: &'static str,
    family: &'static str,
    reg_key: &'static str,
    app_paths: &'static [&'static str],
    install_dirs: &'static [&'static str],
    exe_names: &'static [&'static str],
}

const WIN_BROWSERS: &[WinBrowserSpec] = &[
    WinBrowserSpec {
        id: "firefox",
        name: "Mozilla Firefox",
        family: "gecko",
        reg_key: r"SOFTWARE\Policies\Mozilla\Firefox",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\firefox.exe"],
        install_dirs: &[r"C:\Program Files\Mozilla Firefox", r"C:\Program Files (x86)\Mozilla Firefox"],
        exe_names: &["firefox.exe"],
    },
    WinBrowserSpec {
        id: "zen",
        name: "Zen Browser",
        family: "gecko",
        reg_key: r"SOFTWARE\Policies\Mozilla\Zen",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\zen.exe"],
        install_dirs: &[r"C:\Program Files\Zen Browser", r"C:\Program Files (x86)\Zen Browser"],
        exe_names: &["zen.exe"],
    },
    WinBrowserSpec {
        id: "librewolf",
        name: "LibreWolf",
        family: "gecko",
        reg_key: r"SOFTWARE\Policies\LibreWolf",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\librewolf.exe"],
        install_dirs: &[r"C:\Program Files\LibreWolf", r"C:\Program Files (x86)\LibreWolf"],
        exe_names: &["librewolf.exe"],
    },
    WinBrowserSpec {
        id: "floorp",
        name: "Floorp",
        family: "gecko",
        reg_key: r"SOFTWARE\Policies\Floorp",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\floorp.exe"],
        install_dirs: &[r"C:\Program Files\Ablaze Floorp", r"C:\Program Files\Floorp"],
        exe_names: &["floorp.exe"],
    },
    WinBrowserSpec {
        id: "waterfox",
        name: "Waterfox",
        family: "gecko",
        reg_key: r"SOFTWARE\Policies\Waterfox",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\waterfox.exe"],
        install_dirs: &[r"C:\Program Files\Waterfox"],
        exe_names: &["waterfox.exe"],
    },
    WinBrowserSpec {
        id: "chrome",
        name: "Google Chrome",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\Google\Chrome",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe"],
        install_dirs: &[r"C:\Program Files\Google\Chrome\Application", r"C:\Program Files (x86)\Google\Chrome\Application"],
        exe_names: &["chrome.exe"],
    },
    WinBrowserSpec {
        id: "chromium",
        name: "Chromium",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\Chromium",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\chromium.exe"],
        install_dirs: &[r"C:\Program Files\Chromium\Application"],
        exe_names: &["chromium.exe"],
    },
    WinBrowserSpec {
        id: "brave",
        name: "Brave Browser",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\BraveSoftware\Brave",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\brave.exe"],
        install_dirs: &[r"C:\Program Files\BraveSoftware\Brave-Browser\Application", r"C:\Program Files (x86)\BraveSoftware\Brave-Browser\Application"],
        exe_names: &["brave.exe"],
    },
    WinBrowserSpec {
        id: "vivaldi",
        name: "Vivaldi",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\Vivaldi",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\vivaldi.exe"],
        install_dirs: &[r"C:\Program Files\Vivaldi\Application"],
        exe_names: &["vivaldi.exe"],
    },
    WinBrowserSpec {
        id: "edge",
        name: "Microsoft Edge",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\Microsoft\Edge",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe"],
        install_dirs: &[r"C:\Program Files (x86)\Microsoft\Edge\Application", r"C:\Program Files\Microsoft\Edge\Application"],
        exe_names: &["msedge.exe"],
    },
    WinBrowserSpec {
        id: "opera",
        name: "Opera",
        family: "chromium",
        reg_key: r"SOFTWARE\Policies\Opera Software",
        app_paths: &[r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\opera.exe"],
        install_dirs: &[r"C:\Program Files\Opera"],
        exe_names: &["opera.exe"],
    },
];

fn reg_key_exists(subkey: &str) -> bool {
    use windows::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, HKEY_LOCAL_MACHINE, KEY_READ};
    let wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hkey = windows::Win32::System::Registry::HKEY::default();
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, windows::core::PCWSTR(wide.as_ptr()), Some(0), KEY_READ, &mut hkey).is_ok() {
            let _ = RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

fn effective_cfg_for_policies(cfg: &Config) -> Config {
    let mut effective = cfg.clone();
    if effective.shield_ext_id.is_empty() {
        if let Ok(id) = fs::read_to_string(paths::shield_ext_id_file()) {
            let t = id.trim().to_string();
            if t.len() == 32 {
                effective.shield_ext_id = t;
            }
        }
    }
    effective
}

fn merge_gecko_policies_json(existing_json: Option<&str>, cfg: &Config) -> String {
    let mut root_obj = existing_json
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    root_obj.insert("blocker-managed".to_string(), serde_json::json!(true));
    let mut policies = root_obj
        .get("policies")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    policies.insert("DNSOverHTTPS".to_string(), serde_json::json!({ "Enabled": false, "Locked": true }));
    policies.insert("BlockAboutConfig".to_string(), serde_json::json!(true));
    policies.insert("BlockAboutAddons".to_string(), serde_json::json!(true));
    policies.insert("IPProtectionAvailable".to_string(), serde_json::json!(false));
    policies.insert("DisablePrivateBrowsing".to_string(), serde_json::json!(true));
    let mut ext = policies
        .get("ExtensionSettings")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    ext.insert(
        "blocker-shield@blocker.local".to_string(),
        serde_json::json!({
            "installation_mode": "force_installed",
            "install_url": "http://127.0.0.1:19288/shield.xpi",
            "private_browsing": true
        }),
    );
    policies.insert("ExtensionSettings".to_string(), serde_json::Value::Object(ext));
    let ff_blocks = build_blocked_urls(true, cfg);
    if !ff_blocks.is_empty() {
        let mut wf = policies.get("WebsiteFilter").and_then(|v| v.as_object()).cloned().unwrap_or_default();
        wf.insert("Block".to_string(), serde_json::json!(ff_blocks));
        policies.insert("WebsiteFilter".to_string(), serde_json::Value::Object(wf));
    }
    root_obj.insert("policies".to_string(), serde_json::Value::Object(policies));
    serde_json::to_string_pretty(&serde_json::Value::Object(root_obj)).unwrap()
}

fn remove_gecko_blocker_keys(existing_json: &str) -> Option<String> {
    let mut root_obj = serde_json::from_str::<serde_json::Value>(existing_json).ok()?.as_object()?.clone();
    root_obj.remove("blocker-managed");
    if let Some(mut policies) = root_obj.get("policies").and_then(|v| v.as_object()).cloned() {
        for k in ["DNSOverHTTPS", "BlockAboutConfig", "BlockAboutAddons", "IPProtectionAvailable", "DisablePrivateBrowsing", "WebsiteFilter"] {
            policies.remove(k);
        }
        if let Some(mut ext) = policies.get("ExtensionSettings").and_then(|v| v.as_object()).cloned() {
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
        Some(serde_json::to_string_pretty(&serde_json::Value::Object(root_obj)).unwrap())
    }
}

fn write_win_browser_spec(spec: &WinBrowserSpec, effective: &Config) {
    if spec.family == "chromium" {
        let blocks = build_blocked_urls(false, effective);
        let base = spec.reg_key;
        reg_set_sz(base, "DnsOverHttpsMode", "off");
        reg_set_dword(base, "BuiltInDnsClientEnabled", 0);
        if effective.safesearch {
            reg_set_dword(base, "ForceGoogleSafeSearch", 1);
        }
        reg_set_dword(base, "IncognitoModeAvailability", 1);
        reg_set_dword(base, "BrowserGuestModeEnabled", 0);
        reg_set_dword(base, "DeveloperToolsAvailability", 1);
        if !effective.shield_ext_id.is_empty() {
            let upd = "http://127.0.0.1:19288/shield_update.xml";
            reg_set_sz(&format!(r"{}\ExtensionInstallSources", base), "1", "http://127.0.0.1:19288/*");
            reg_set_sz(
                &format!(r"{}\ExtensionInstallForcelist", base),
                "1",
                &format!("{};{}", effective.shield_ext_id, upd),
            );
            let ext_settings = serde_json::json!({
                effective.shield_ext_id.clone(): {
                    "installation_mode": "force_installed",
                    "update_url": upd
                }
            });
            reg_set_sz(base, "ExtensionSettings", &ext_settings.to_string());
        }
        let url_key = format!(r"{}\URLBlocklist", base);
        reg_delete_tree(&url_key);
        for (i, u) in blocks.iter().enumerate() {
            reg_set_sz(&url_key, &(i + 1).to_string(), u);
        }
    } else {
        reg_set_dword(spec.reg_key, "DisablePrivateBrowsing", 1);
        reg_set_dword(spec.reg_key, "BlockAboutConfig", 1);
        reg_set_dword(spec.reg_key, "BlockAboutAddons", 1);
        reg_set_dword(spec.reg_key, "IPProtectionAvailable", 0);
        reg_set_dword(&format!(r"{}\DNSOverHTTPS", spec.reg_key), "Enabled", 0);
        reg_set_dword(&format!(r"{}\DNSOverHTTPS", spec.reg_key), "Locked", 1);
        for &dir in spec.install_dirs {
            let p = Path::new(dir);
            if p.exists() {
                let dist = p.join("distribution");
                let _ = fs::create_dir_all(&dist);
                let pj = dist.join("policies.json");
                let existing = fs::read_to_string(&pj).ok();
                let merged = merge_gecko_policies_json(existing.as_deref(), effective);
                let _ = fs::write(&pj, merged);
            }
        }
    }
}

fn remove_win_browser_spec(spec: &WinBrowserSpec) {
    reg_delete_tree(spec.reg_key);
    if spec.family == "gecko" {
        for &dir in spec.install_dirs {
            let pj = Path::new(dir).join("distribution").join("policies.json");
            if let Ok(cur) = fs::read_to_string(&pj) {
                match remove_gecko_blocker_keys(&cur) {
                    Some(rem) => {
                        let _ = fs::write(&pj, rem);
                    }
                    None => {
                        let _ = fs::remove_file(&pj);
                    }
                }
            }
        }
    }
}

pub fn detect_browsers(disabled_ids: &[String]) -> Vec<blocker_core::ipc::DetectedBrowser> {
    let task_txt = Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_ascii_lowercase())
        .unwrap_or_default();

    WIN_BROWSERS
        .iter()
        .map(|spec| {
            let installed = spec.install_dirs.iter().any(|d| Path::new(d).exists())
                || spec.app_paths.iter().any(|k| reg_key_exists(k));
            let running = spec.exe_names.iter().any(|e| task_txt.contains(e));
            let policy_present = reg_key_exists(spec.reg_key)
                || spec.install_dirs.iter().any(|d| {
                    fs::read_to_string(Path::new(d).join("distribution").join("policies.json"))
                        .map(|s| s.contains("blocker-shield@blocker.local"))
                        .unwrap_or(false)
                });
            let protected = policy_present && !disabled_ids.iter().any(|d| d == spec.id);
            blocker_core::ipc::DetectedBrowser {
                id: spec.id.to_string(),
                name: spec.name.to_string(),
                family: spec.family.to_string(),
                installed,
                protected,
                running,
                policy_path: format!(r"HKLM\{}", spec.reg_key),
                note: None,
            }
        })
        .collect()
}

pub fn apply_browser_policy(id: &str, enabled: bool, cfg: &Config) -> Result<(), String> {
    let spec = WIN_BROWSERS
        .iter()
        .find(|b| b.id == id)
        .ok_or_else(|| format!("unknown browser id: {}", id))?;
    if enabled {
        let effective = effective_cfg_for_policies(cfg);
        write_win_browser_spec(spec, &effective);
    } else {
        remove_win_browser_spec(spec);
    }
    Ok(())
}

pub fn policies_apply(cfg: &Config) {
    policies_apply_with_disabled(cfg, &[]);
}

pub fn policies_apply_with_disabled(cfg: &Config, disabled_ids: &[String]) {
    let effective = effective_cfg_for_policies(cfg);
    for spec in WIN_BROWSERS {
        if disabled_ids.iter().any(|d| d == spec.id) {
            remove_win_browser_spec(spec);
        } else {
            write_win_browser_spec(spec, &effective);
        }
    }
}

fn policies_remove() {
    for spec in WIN_BROWSERS {
        remove_win_browser_spec(spec);
    }
}

pub fn clear_stale_browser_extension_cache(ext_id: &str, want_ver: &str) -> Result<usize, String> {
    if ext_id.len() != 32 {
        return Ok(0);
    }
    if let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
        let txt = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        for proc_name in ["brave.exe", "chrome.exe", "msedge.exe", "vivaldi.exe"] {
            if txt.contains(proc_name) {
                return Err("Close Chromium/Brave/Edge browsers completely to refresh extension caches.".to_string());
            }
        }
    }

    let mut refreshed = 0usize;
    let ver_prefix = format!("{}_", want_ver);
    let Ok(users_dir) = fs::read_dir(r"C:\Users") else {
        return Ok(0);
    };
    for u in users_dir.flatten() {
        let local_app = u.path().join("AppData").join("Local");
        if !local_app.is_dir() {
            continue;
        }
        let user_data_roots = [
            local_app.join(r"BraveSoftware\Brave-Browser\User Data"),
            local_app.join(r"Google\Chrome\User Data"),
            local_app.join(r"Microsoft\Edge\User Data"),
            local_app.join(r"Chromium\User Data"),
            local_app.join(r"Vivaldi\User Data"),
        ];
        for ud in user_data_roots {
            let Ok(profs) = fs::read_dir(&ud) else {
                continue;
            };
            for prof in profs.flatten() {
                if !prof.path().is_dir() {
                    continue;
                }
                let ext_dir = prof.path().join("Extensions").join(ext_id);
                let prefs = prof.path().join("Preferences");
                let mut has_want = false;
                if ext_dir.is_dir() {
                    if let Ok(ents) = fs::read_dir(&ext_dir) {
                        has_want = ents
                            .flatten()
                            .any(|e| e.file_name().to_string_lossy().starts_with(&ver_prefix));
                    }
                }
                let mut changed = false;
                if ext_dir.is_dir() && !has_want && fs::remove_dir_all(&ext_dir).is_ok() {
                    changed = true;
                }
                if prefs.is_file() {
                    if let Ok(raw) = fs::read_to_string(&prefs) {
                        if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(&raw) {
                            let cur_ver = json
                                .get("extensions")
                                .and_then(|e| e.get("settings"))
                                .and_then(|s| s.get(ext_id))
                                .and_then(|x| x.get("manifest"))
                                .and_then(|m| m.get("version"))
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            if cur_ver.as_deref().is_some_and(|v| v != want_ver) {
                                if let Some(s) = json
                                    .get_mut("extensions")
                                    .and_then(|e| e.get_mut("settings"))
                                    .and_then(|x| x.as_object_mut())
                                {
                                    s.remove(ext_id);
                                }
                                if let Ok(out) = serde_json::to_vec(&json) {
                                    if fs::write(&prefs, out).is_ok() {
                                        changed = true;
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
    let _ = set_service_locked_dacl(true);
    ensure_watchdog_task();
    if cfg.takeover_resolver {
        takeover_resolver();
    }
    if cfg.browser_policies {
        policies_apply(cfg);
    }
    if cfg.firewall {
        firewall_apply();
    }
}

pub fn maintain_fast(cfg: &Config, _processed: u32) {
    if !active() {
        return;
    }
    if cfg.takeover_resolver {
        // Keep adapter DNS pinned
        takeover_resolver();
    }
}

pub fn maintain_slow(cfg: &Config) {
    if !active() {
        return;
    }
    let _ = set_service_locked_dacl(true);
    ensure_watchdog_task();
    if cfg.browser_policies {
        policies_apply(cfg);
    }
    if cfg.firewall {
        firewall_apply();
    }
}

pub fn disarm(_cfg: &Config, uninstall: bool) {
    if active() {
        firewall_remove();
        policies_remove();
        restore_resolver();
        let _ = set_service_locked_dacl(false);
        if uninstall {
            remove_watchdog_task();
        }
    }
    let _ = fs::remove_file(paths::baseline());
    let _ = fs::remove_file(paths::wl_baseline());
    let _ = fs::create_dir_all(paths::state_dir());
    if !uninstall {
        let _ = vault::write_atomic(&paths::disabled_flag(), b"paused\n", 0o600);
    } else {
        delete_windows_service();
        remove_windows_integration();
        let _ = fs::remove_dir_all(paths::etc_dir());
        let _ = fs::remove_dir_all(paths::state_dir());
        let _ = fs::remove_dir_all(paths::vault_dir());
        let _ = fs::remove_dir_all(paths::shield_dir());
    }
}

pub fn health_matrix(cfg: &Config, crx_active: bool) -> Vec<HealthCheckItem> {
    let is_active = active();
    vec![
        HealthCheckItem {
            id: "dns".to_string(),
            label: "DNS Proxy".to_string(),
            detail: cfg.listen.to_string(),
            healthy: true,
        },
        HealthCheckItem {
            id: "firewall".to_string(),
            label: "WFP / Firewall".to_string(),
            detail: if !is_active {
                "dev mode".to_string()
            } else if cfg.firewall {
                "WFP + Windows Firewall ports 53/853 guarded".to_string()
            } else {
                "disabled in config".to_string()
            },
            healthy: !cfg.firewall || is_active,
        },
        HealthCheckItem {
            id: "resolver".to_string(),
            label: "Adapter DNS Pin".to_string(),
            detail: if cfg.takeover_resolver {
                "Adapters pinned to 127.0.0.1 / ::1".to_string()
            } else {
                "disabled".to_string()
            },
            healthy: true,
        },
        HealthCheckItem {
            id: "browser".to_string(),
            label: "Browser Shield".to_string(),
            detail: if crx_active {
                "CRX/XPI server active on :19288 + HKLM GPO".to_string()
            } else {
                "CRX server offline".to_string()
            },
            healthy: crx_active,
        },
        HealthCheckItem {
            id: "timeguard".to_string(),
            label: "Time Guard".to_string(),
            detail: "Monotonic tick + rollback audit active".to_string(),
            healthy: true,
        },
        HealthCheckItem {
            id: "watchdog".to_string(),
            label: "Service DACL & Task".to_string(),
            detail: if is_active {
                "Restricted DACL + BlockerGuard task".to_string()
            } else {
                "dev mode".to_string()
            },
            healthy: true,
        },
    ]
}

pub fn trigger_poweroff() {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .is_ok()
        {
            let w_priv = to_wide("SeShutdownPrivilege");
            let mut luid = LUID::default();
            if LookupPrivilegeValueW(None, PCWSTR(w_priv.as_ptr()), &mut luid).is_ok() {
                let tkp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                let _ = AdjustTokenPrivileges(token, false, Some(&tkp), 0, None, None);
            }
            let _ = CloseHandle(token);
        }
        let w_msg = to_wide("Blocker Night Curfew is active. Shutting down.");
        if InitiateSystemShutdownExW(
            None,
            PCWSTR(w_msg.as_ptr()),
            0,
            true,
            false,
            SHTDN_REASON_MAJOR_APPLICATION | SHTDN_REASON_MINOR_OTHER,
        )
        .is_err()
        {
            run_hidden("shutdown", &["/s", "/f", "/t", "0"]);
        }
    }
}

pub fn lock_sessions() {
    use windows::Win32::System::RemoteDesktop::{
        WTSDisconnectSession, WTSGetActiveConsoleSessionId, WTS_CURRENT_SERVER_HANDLE,
    };
    unsafe {
        let sid = WTSGetActiveConsoleSessionId();
        if sid != u32::MAX {
            let _ = WTSDisconnectSession(Some(WTS_CURRENT_SERVER_HANDLE), sid, false);
        }
    }
    run_hidden("rundll32.exe", &["user32.dll,LockWorkStation"]);
}

fn reg_delete_val(subkey: &str, name: &str) {
    use windows::Win32::System::Registry::{RegDeleteValueW, RegOpenKeyExW, KEY_SET_VALUE};
    let w_sub = to_wide(subkey);
    let w_name = to_wide(name);
    let mut hk = windows::Win32::System::Registry::HKEY::default();
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(w_sub.as_ptr()), Some(0), KEY_SET_VALUE, &mut hk)
            == ERROR_SUCCESS
        {
            let _ = RegDeleteValueW(hk, PCWSTR(w_name.as_ptr()));
            let _ = RegCloseKey(hk);
        }
    }
}

fn reg_delete_tree(subkey: &str) {
    let w_sub = to_wide(subkey);
    unsafe {
        let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(w_sub.as_ptr()));
    }
}

fn special_folder(csidl: u32) -> Option<std::path::PathBuf> {
    use windows::Win32::UI::Shell::SHGetSpecialFolderPathW;
    let mut buf = [0u16; 260];
    let ok = unsafe { SHGetSpecialFolderPathW(None, &mut buf, csidl as i32, true) };
    if ok.as_bool() {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..len])))
    } else {
        None
    }
}

fn create_shortcut_com(
    lnk_path: &Path,
    target: &Path,
    args: &str,
    work_dir: &Path,
    desc: &str,
    icon_path: &Path,
) {
    use windows::core::Interface;
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

    if let Some(parent) = lnk_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        if let Ok(link) = CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER) {
            let w_target = to_wide(&target.to_string_lossy());
            let _ = link.SetPath(PCWSTR(w_target.as_ptr()));
            if !args.is_empty() {
                let w_args = to_wide(args);
                let _ = link.SetArguments(PCWSTR(w_args.as_ptr()));
            }
            let w_dir = to_wide(&work_dir.to_string_lossy());
            let _ = link.SetWorkingDirectory(PCWSTR(w_dir.as_ptr()));
            let w_desc = to_wide(desc);
            let _ = link.SetDescription(PCWSTR(w_desc.as_ptr()));
            if icon_path.exists() {
                let w_ico = to_wide(&icon_path.to_string_lossy());
                let _ = link.SetIconLocation(PCWSTR(w_ico.as_ptr()), 0);
            }
            if let Ok(pf) = link.cast::<IPersistFile>() {
                let w_lnk = to_wide(&lnk_path.to_string_lossy());
                let _ = pf.Save(PCWSTR(w_lnk.as_ptr()), true);
            }
        }
        CoUninitialize();
    }
}

pub fn register_windows_integration(dir: &Path, autostart: bool) {
    use windows::Win32::UI::Shell::{CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS};
    let gui_exe = dir.join("blocker-gui.exe");
    let ico = dir.join("blocker.ico");
    let ico_or_exe = if ico.exists() { ico.clone() } else { gui_exe.clone() };
    let gui_str = gui_exe.to_string_lossy().into_owned();
    let dir_str = dir.to_string_lossy().into_owned();

    if gui_exe.exists() {
        if let Some(cp) = special_folder(CSIDL_COMMON_PROGRAMS) {
            let sm = cp.join("Blocker");
            create_shortcut_com(
                &sm.join("Blocker.lnk"),
                &gui_exe,
                "",
                dir,
                "Blocker - System DNS & Browser Shield Control Center",
                &ico_or_exe,
            );
            let uninst = dir.join("Uninstall.exe");
            if uninst.exists() {
                create_shortcut_com(
                    &sm.join("Uninstall Blocker.lnk"),
                    &uninst,
                    "--uninstall",
                    dir,
                    "Uninstall Blocker",
                    &ico_or_exe,
                );
            }
        }
        if let Some(dt) = special_folder(CSIDL_COMMON_DESKTOPDIRECTORY) {
            create_shortcut_com(
                &dt.join("Blocker.lnk"),
                &gui_exe,
                "",
                dir,
                "Blocker - System DNS & Browser Shield Control Center",
                &ico_or_exe,
            );
        }
        reg_set_sz(r"SOFTWARE\Blocker", "InstallDir", &dir_str);
        reg_set_sz(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe",
            "",
            &gui_str,
        );
        reg_set_sz(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe",
            "Path",
            &dir_str,
        );
        reg_set_sz(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe",
            "",
            &gui_str,
        );
        reg_set_sz(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe",
            "Path",
            &dir_str,
        );
        if autostart {
            reg_set_sz(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
                "BlockerGUI",
                &format!("\"{}\"", gui_str),
            );
        }
    }
}

pub fn remove_windows_integration() {
    use windows::Win32::UI::Shell::{CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS};
    reg_delete_val(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "BlockerGUI");
    reg_delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe");
    reg_delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe");
    reg_delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker");
    reg_delete_tree(r"SOFTWARE\Blocker");
    if let Some(cp) = special_folder(CSIDL_COMMON_PROGRAMS) {
        let _ = fs::remove_dir_all(cp.join("Blocker"));
    }
    if let Some(dt) = special_folder(CSIDL_COMMON_DESKTOPDIRECTORY) {
        let _ = fs::remove_file(dt.join("Blocker.lnk"));
    }
}

pub fn install_or_update_service(daemon_bin: &Path) -> Result<(), String> {
    use windows::Win32::Foundation::{ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_EXISTS};
    use windows::Win32::System::Services::{
        ChangeServiceConfigW, CreateServiceW, OpenServiceW, StartServiceW,
        SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        SERVICE_WIN32_OWN_PROCESS,
    };

    let bin_cmd = format!("\"{}\" service", daemon_bin.display());
    let w_name = to_wide(SERVICE_NAME);
    let w_disp = to_wide("Blocker DNS & Browser Shield");
    let w_bin = to_wide(&bin_cmd);

    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS)
            .map_err(|e| format!("OpenSCManagerW failed: {}", e))?;

        let svc = match CreateServiceW(
            scm,
            PCWSTR(w_name.as_ptr()),
            PCWSTR(w_disp.as_ptr()),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(w_bin.as_ptr()),
            None,
            None,
            None,
            None,
            None,
        ) {
            Ok(h) => h,
            Err(e) if e.code() == ERROR_SERVICE_EXISTS.into() => {
                let h = OpenServiceW(scm, PCWSTR(w_name.as_ptr()), SERVICE_ALL_ACCESS)
                    .map_err(|e2| format!("OpenServiceW failed: {}", e2))?;
                ChangeServiceConfigW(
                    h,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(w_bin.as_ptr()),
                    None,
                    None,
                    None,
                    None,
                    None,
                    PCWSTR(w_disp.as_ptr()),
                )
                .map_err(|e3| format!("ChangeServiceConfigW failed: {}", e3))?;
                h
            }
            Err(e) => {
                let _ = CloseServiceHandle(scm);
                return Err(format!("CreateServiceW failed: {}", e));
            }
        };

        let start_res = StartServiceW(svc, None);
        let err = match start_res {
            Ok(()) => Ok(()),
            Err(e) if e.code() == ERROR_SERVICE_ALREADY_RUNNING.into() => Ok(()),
            Err(e) => Err(format!("StartServiceW failed: {}", e)),
        };

        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
        err
    }
}

pub fn delete_windows_service() {
    use windows::Win32::System::Services::{
        ControlService, DeleteService, OpenServiceW, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
        SERVICE_CONTROL_STOP, SERVICE_STATUS,
    };
    let w_name = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS) else {
            return;
        };
        if let Ok(svc) = OpenServiceW(scm, PCWSTR(w_name.as_ptr()), SERVICE_ALL_ACCESS) {
            let mut st = SERVICE_STATUS::default();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let _ = DeleteService(svc);
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
}

pub fn stop_windows_service() {
    use windows::Win32::System::Services::{
        ControlService, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS, SERVICE_STOP,
        SERVICE_STOPPED,
    };
    let w_name = to_wide(SERVICE_NAME);
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) else {
            return;
        };
        if let Ok(svc) = OpenServiceW(scm, PCWSTR(w_name.as_ptr()), SERVICE_STOP | SERVICE_QUERY_STATUS) {
            let mut st = SERVICE_STATUS::default();
            let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            for _ in 0..15 {
                if QueryServiceStatus(svc, &mut st).is_ok() && st.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            let _ = CloseServiceHandle(svc);
        }
        let _ = CloseServiceHandle(scm);
    }
}

pub fn spawn_uninstall_cleanup() {
    let ps = "Start-Sleep -Seconds 2; sc.exe stop BlockerService | Out-Null; sc.exe stop blocker-daemon | Out-Null; sc.exe delete BlockerService | Out-Null; sc.exe delete blocker-daemon | Out-Null; Remove-Item -LiteralPath 'C:\\Program Files\\Blocker' -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item -LiteralPath 'C:\\ProgramData\\Blocker' -Recurse -Force -ErrorAction SilentlyContinue";
    let _ = Command::new("cmd")
        .args(["/C", "start", "", "/B", "powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
