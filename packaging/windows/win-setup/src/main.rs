#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const DAEMON_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/daemon.bin"));
const GUI_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/gui.bin"));
const WEBVIEW2_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/webview2loader.bin"));
const ICON_BIN: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/icon.bin"));

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn msg_box(title: &str, text: &str, error: bool) {
    use windows::core::PCWSTR;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK,
    };
    let wt = wide(title);
    let wx = wide(text);
    let flags = if error {
        MB_OK | MB_ICONERROR
    } else {
        MB_OK | MB_ICONINFORMATION
    };
    unsafe {
        let _ = MessageBoxW(None, PCWSTR(wx.as_ptr()), PCWSTR(wt.as_ptr()), flags);
    }
}

#[cfg(not(windows))]
fn msg_box(title: &str, text: &str, _error: bool) {
    eprintln!("[{}] {}", title, text);
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::{Interface, PCWSTR};
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegOpenKeyExW,
        RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
    };
    use windows::Win32::UI::Shell::{
        IShellLinkW, SHGetSpecialFolderPathW, ShellLink,
        CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_COMMON_PROGRAMS,
    };

    pub fn set_sz(subkey: &str, name: &str, val: &str) {
        let w_sub = wide(subkey);
        let w_name = wide(name);
        let w_val = wide(val);
        let mut hk = HKEY::default();
        unsafe {
            if RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(w_sub.as_ptr()),
                Some(0),
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut hk,
                None,
            ) == ERROR_SUCCESS
            {
                let bytes = std::slice::from_raw_parts(w_val.as_ptr() as *const u8, w_val.len() * 2);
                let _ = RegSetValueExW(hk, PCWSTR(w_name.as_ptr()), Some(0), REG_SZ, Some(bytes));
                let _ = RegCloseKey(hk);
            }
        }
    }

    pub fn delete_val(subkey: &str, name: &str) {
        let w_sub = wide(subkey);
        let w_name = wide(name);
        let mut hk = HKEY::default();
        unsafe {
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(w_sub.as_ptr()),
                Some(0),
                KEY_SET_VALUE,
                &mut hk,
            ) == ERROR_SUCCESS
            {
                let _ = RegDeleteValueW(hk, PCWSTR(w_name.as_ptr()));
                let _ = RegCloseKey(hk);
            }
        }
    }

    pub fn delete_tree(subkey: &str) {
        let w_sub = wide(subkey);
        unsafe {
            let _ = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(w_sub.as_ptr()));
        }
    }

    fn special_folder(csidl: u32) -> Option<PathBuf> {
        let mut buf = [0u16; 260];
        let ok = unsafe { SHGetSpecialFolderPathW(None, &mut buf, csidl as i32, true) };
        if ok.as_bool() {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
        } else {
            None
        }
    }

    fn save_shortcut(
        lnk: &Path,
        target: &Path,
        args: &str,
        work_dir: &Path,
        desc: &str,
        icon: &Path,
    ) {
        if let Some(p) = lnk.parent() {
            let _ = fs::create_dir_all(p);
        }
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            if let Ok(sl) = CoCreateInstance::<_, IShellLinkW>(&ShellLink, None, CLSCTX_INPROC_SERVER)
            {
                let wt = wide(&target.to_string_lossy());
                let _ = sl.SetPath(PCWSTR(wt.as_ptr()));
                if !args.is_empty() {
                    let wa = wide(args);
                    let _ = sl.SetArguments(PCWSTR(wa.as_ptr()));
                }
                let wd = wide(&work_dir.to_string_lossy());
                let _ = sl.SetWorkingDirectory(PCWSTR(wd.as_ptr()));
                let wdesc = wide(desc);
                let _ = sl.SetDescription(PCWSTR(wdesc.as_ptr()));
                let wico = wide(&icon.to_string_lossy());
                let _ = sl.SetIconLocation(PCWSTR(wico.as_ptr()), 0);
                if let Ok(pf) = sl.cast::<IPersistFile>() {
                    let wl = wide(&lnk.to_string_lossy());
                    let _ = pf.Save(PCWSTR(wl.as_ptr()), true);
                }
            }
            CoUninitialize();
        }
    }

    pub fn create_shortcuts(dir: &Path) {
        let gui_exe = dir.join("blocker-gui.exe");
        let uninst = dir.join("Uninstall.exe");
        let ico = dir.join("blocker.ico");
        if let Some(cp) = special_folder(CSIDL_COMMON_PROGRAMS) {
            let sm = cp.join("Blocker");
            save_shortcut(
                &sm.join("Blocker.lnk"),
                &gui_exe,
                "",
                dir,
                "Blocker - System DNS & Browser Shield Control Center",
                &ico,
            );
            save_shortcut(
                &sm.join("Uninstall Blocker.lnk"),
                &uninst,
                "--uninstall",
                dir,
                "Uninstall Blocker",
                &ico,
            );
        }
        if let Some(dt) = special_folder(CSIDL_COMMON_DESKTOPDIRECTORY) {
            save_shortcut(
                &dt.join("Blocker.lnk"),
                &gui_exe,
                "",
                dir,
                "Blocker - System DNS & Browser Shield Control Center",
                &ico,
            );
        }
    }

    pub fn remove_shortcuts() {
        if let Some(cp) = special_folder(CSIDL_COMMON_PROGRAMS) {
            let _ = fs::remove_dir_all(cp.join("Blocker"));
        }
        if let Some(dt) = special_folder(CSIDL_COMMON_DESKTOPDIRECTORY) {
            let _ = fs::remove_file(dt.join("Blocker.lnk"));
        }
    }

    pub fn schedule_delete_on_reboot(path: &Path) {
        let w = wide(&path.to_string_lossy());
        unsafe {
            let _ = MoveFileExW(PCWSTR(w.as_ptr()), None, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
    }

    pub fn is_webview2_installed() -> bool {
        let subkeys = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
            ),
        ];
        let w_val = wide("pv");
        for (root, subkey) in subkeys {
            let w_sub = wide(subkey);
            let mut hk = HKEY::default();
            unsafe {
                if RegOpenKeyExW(root, PCWSTR(w_sub.as_ptr()), Some(0), KEY_READ, &mut hk)
                    == ERROR_SUCCESS
                {
                    let mut typ = REG_VALUE_TYPE::default();
                    let mut buf = [0u16; 128];
                    let mut sz = (buf.len() * 2) as u32;
                    let ok = RegQueryValueExW(
                        hk,
                        PCWSTR(w_val.as_ptr()),
                        None,
                        Some(&mut typ),
                        Some(buf.as_mut_ptr() as *mut u8),
                        Some(&mut sz),
                    ) == ERROR_SUCCESS;
                    let _ = RegCloseKey(hk);
                    if ok && sz >= 4 {
                        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                        let v = String::from_utf16_lossy(&buf[..len]);
                        if !v.trim().is_empty() && v.trim() != "0.0.0.0" {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    pub fn ensure_webview2() -> bool {
        use std::os::windows::process::CommandExt;
        if is_webview2_installed() {
            return true;
        }
        let _ = Command::new("winget")
            .args([
                "install",
                "--exact",
                "--id",
                "Microsoft.EdgeWebView2Runtime",
                "--silent",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .creation_flags(0x0800_0000)
            .status();
        is_webview2_installed()
    }
}

#[cfg(not(windows))]
mod win {
    use std::path::Path;
    pub fn set_sz(_subkey: &str, _name: &str, _val: &str) {}
    pub fn delete_val(_subkey: &str, _name: &str) {}
    pub fn delete_tree(_subkey: &str) {}
    pub fn create_shortcuts(_dir: &Path) {}
    pub fn remove_shortcuts() {}
    pub fn schedule_delete_on_reboot(_path: &Path) {}
    pub fn ensure_webview2() -> bool {
        true
    }
}

fn install_dir() -> PathBuf {
    let pf = std::env::var_os("ProgramFiles")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    pf.join("Blocker")
}

fn program_data_conf() -> PathBuf {
    let pd = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    pd.join("Blocker").join("etc").join("blocker.conf")
}

fn run_install(quiet: bool) {
    let dir = install_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        if !quiet {
            msg_box("Blocker Setup Error", &format!("Cannot create {}: {}", dir.display(), e), true);
        }
        std::process::exit(1);
    }

    let upgrading = dir.join("blocker-daemon.exe").exists() && program_data_conf().exists();
    if upgrading {
        let _ = Command::new(dir.join("blocker-daemon.exe"))
            .args(["stop", "--upgrade"])
            .status();
    }

    for (name, bytes) in [
        ("blocker-daemon.exe", DAEMON_BIN),
        ("blocker-gui.exe", GUI_BIN),
        ("WebView2Loader.dll", WEBVIEW2_BIN),
        ("blocker.ico", ICON_BIN),
    ] {
        if bytes.is_empty() {
            continue;
        }
        if let Err(e) = fs::write(dir.join(name), bytes) {
            if !quiet {
                msg_box("Blocker Setup Error", &format!("Cannot write {}: {}", name, e), true);
            }
            std::process::exit(1);
        }
    }

    if let Ok(self_exe) = std::env::current_exe() {
        let _ = fs::copy(self_exe, dir.join("Uninstall.exe"));
    }

    if !win::ensure_webview2() && !quiet {
        msg_box(
            "WebView2 Runtime Needed",
            "Microsoft Edge WebView2 Runtime could not be installed automatically.\nBlocker GUI will prompt to install it when launched.",
            false,
        );
    }

    let gui_str = dir.join("blocker-gui.exe").to_string_lossy().into_owned();
    let ico_str = dir.join("blocker.ico").to_string_lossy().into_owned();
    let uninst_str = format!("\"{}\" --uninstall", dir.join("Uninstall.exe").display());

    win::set_sz(r"SOFTWARE\Blocker", "InstallDir", &dir.to_string_lossy());
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe",
        "",
        &gui_str,
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe",
        "Path",
        &dir.to_string_lossy(),
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe",
        "",
        &gui_str,
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe",
        "Path",
        &dir.to_string_lossy(),
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker",
        "DisplayName",
        "Blocker - System DNS & Browser Shield",
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker",
        "UninstallString",
        &uninst_str,
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker",
        "DisplayIcon",
        &ico_str,
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker",
        "DisplayVersion",
        "2.0.0",
    );
    win::set_sz(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker",
        "Publisher",
        "Shell Ninja",
    );

    win::create_shortcuts(&dir);

    if upgrading {
        let _ = Command::new(dir.join("blocker-daemon.exe"))
            .args(["install", "--yes", "--upgrade"])
            .output();
    }

    let _ = Command::new(&gui_str).spawn();
}

fn run_uninstall(quiet: bool) {
    let dir = install_dir();
    let daemon = dir.join("blocker-daemon.exe");
    if daemon.exists() {
        let res = Command::new(&daemon).arg("uninstall").output();
        if let Ok(o) = res {
            if !o.status.success() {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if !quiet {
                    msg_box(
                        "Blocker Uninstall Blocked",
                        &format!(
                            "Uninstall refused by Blocker Lock Ratchet:\n{}\n\nRequest unlock in Blocker GUI first.",
                            err
                        ),
                        true,
                    );
                }
                std::process::exit(1);
            }
        }
    }

    win::remove_shortcuts();
    win::delete_val(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "BlockerGUI");
    win::delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker-gui.exe");
    win::delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\blocker.exe");
    win::delete_tree(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Blocker");
    win::delete_tree(r"SOFTWARE\Blocker");

    for f in [
        "blocker-daemon.exe",
        "blocker-gui.exe",
        "WebView2Loader.dll",
        "blocker.ico",
    ] {
        let p = dir.join(f);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }
    win::schedule_delete_on_reboot(&dir.join("Uninstall.exe"));
    win::schedule_delete_on_reboot(&dir);

    if !quiet {
        msg_box(
            "Blocker Uninstalled",
            "Blocker has been uninstalled and DNS settings restored.",
            false,
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let quiet = args.iter().any(|a| a == "--quiet" || a == "-q");
    if args.iter().any(|a| a == "--uninstall") {
        run_uninstall(quiet);
    } else {
        run_install(quiet);
    }
}
