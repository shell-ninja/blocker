#[cfg(windows)]
pub fn is_webview2_installed() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_VALUE_TYPE,
    };

    if std::env::var_os("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER")
        .is_some_and(|v| !v.is_empty() && std::path::Path::new(&v).exists())
    {
        return true;
    }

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

    let w_val_name: Vec<u16> = "pv\0".encode_utf16().collect();
    for (root, subkey) in subkeys {
        let w_sub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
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
                    PCWSTR(w_val_name.as_ptr()),
                    None,
                    Some(&mut typ),
                    Some(buf.as_mut_ptr() as *mut u8),
                    Some(&mut sz),
                ) == ERROR_SUCCESS;
                let _ = RegCloseKey(hk);
                if ok && sz >= 4 {
                    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    let ver = String::from_utf16_lossy(&buf[..len]);
                    if !ver.trim().is_empty() && ver.trim() != "0.0.0.0" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

#[cfg(windows)]
pub fn ensure_runtime() {
    use std::os::windows::process::CommandExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_YESNO, SW_SHOWNORMAL,
    };

    if is_webview2_installed() {
        return;
    }

    let w_title: Vec<u16> = "Blocker — WebView2 Runtime Required\0".encode_utf16().collect();
    let w_body: Vec<u16> = "Blocker requires Microsoft Edge WebView2 Runtime on Windows 10.\n\nInstall via winget / open Microsoft's WebView2 Runtime installer page now?\0"
        .encode_utf16()
        .collect();
    let choice = unsafe {
        MessageBoxW(
            None,
            PCWSTR(w_body.as_ptr()),
            PCWSTR(w_title.as_ptr()),
            MB_YESNO | MB_ICONINFORMATION,
        )
    };
    if choice != IDYES {
        std::process::exit(1);
    }

    let _ = std::process::Command::new("winget")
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

    if is_webview2_installed() {
        return;
    }

    let w_verb: Vec<u16> = "open\0".encode_utf16().collect();
    let w_url: Vec<u16> = "https://go.microsoft.com/fwlink/p/?LinkId=2124703\0".encode_utf16().collect();
    unsafe {
        let _ = ShellExecuteW(
            None,
            PCWSTR(w_verb.as_ptr()),
            PCWSTR(w_url.as_ptr()),
            None,
            None,
            SW_SHOWNORMAL,
        );
        let err_title: Vec<u16> = "Finish WebView2 Install\0".encode_utf16().collect();
        let err_body: Vec<u16> = "Microsoft Edge WebView2 Runtime download has been opened in your browser.\nRun MicrosoftEdgeWebview2Setup.exe, then launch Blocker again.\0"
            .encode_utf16()
            .collect();
        let _ = MessageBoxW(
            None,
            PCWSTR(err_body.as_ptr()),
            PCWSTR(err_title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
    std::process::exit(1);
}
