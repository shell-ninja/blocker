#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod ipc_client;
#[cfg(windows)]
mod webview2;

use std::sync::atomic::{AtomicBool, Ordering};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

static TRAY_ACTIVE: AtomicBool = AtomicBool::new(false);

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
    }
}

fn should_enable_tray() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest",
                "org.freedesktop.DBus",
                "--object-path",
                "/org/freedesktop/DBus",
                "--method",
                "org.freedesktop.DBus.NameHasOwner",
                "org.kde.StatusNotifierWatcher",
            ])
            .output()
        {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout).contains("true");
            }
        }
        if let Ok(out) = std::process::Command::new("busctl")
            .args(["--user", "get-name-owner", "org.kde.StatusNotifierWatcher"])
            .output()
        {
            return out.status.success();
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

fn main() {
    #[cfg(windows)]
    webview2::ensure_runtime();
    #[cfg(target_os = "linux")]
    {
        // Prevent blank WebKitGTK surfaces on Wayland + proprietary NVIDIA drivers.
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none()
            && std::env::var_os("WAYLAND_DISPLAY").is_some()
            && std::path::Path::new("/dev/nvidia0").exists()
        {
            unsafe {
                std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
            }
        }
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            if should_enable_tray() {
                let show_item = MenuItemBuilder::with_id("show", "Open Blocker").build(app)?;
                let status_item = MenuItemBuilder::with_id("status", "Protection Status: Active")
                    .enabled(false)
                    .build(app)?;
                let menu = MenuBuilder::new(app)
                    .item(&status_item)
                    .separator()
                    .item(&show_item)
                    .build()?;

                let icon = app.default_window_icon().cloned();
                let mut tray_builder = TrayIconBuilder::with_id("blocker-tray")
                    .menu(&menu)
                    .tooltip("Blocker — System DNS & Browser Shield")
                    .on_menu_event(|app, event| match event.id().as_ref() {
                        "show" => show_main_window(app),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    });
                if let Some(ic) = icon {
                    tray_builder = tray_builder.icon(ic);
                }
                if tray_builder.build(app).is_ok() {
                    TRAY_ACTIVE.store(true, Ordering::Relaxed);
                }
            }
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_focus();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if TRAY_ACTIVE.load(Ordering::Relaxed) {
                    // Minimize to tray only when a working system tray exists
                    let _ = window.hide();
                    api.prevent_close();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_install_state,
            commands::get_daemon_status,
            commands::get_analytics,
            commands::check_host,
            commands::add_rules,
            commands::remove_rules,
            commands::allow_rules,
            commands::unallow_rules,
            commands::list_rules,
            commands::unblock_host,
            commands::request_unlock,
            commands::cancel_unlock,
            commands::start_wait_24h,
            commands::unlock_with_password,
            commands::relock_now,
            commands::uninstall_blocker,
            commands::update_config,
            commands::get_shield_policy,
            commands::update_shield_policy,
            commands::get_curfew_config,
            commands::update_curfew,
            commands::notify_curfew_warning,
            commands::test_alert,
            commands::refresh_browser_policies,
            commands::clear_browser_cache,
            commands::get_browsers,
            commands::set_browser_protected,
            commands::protect_all_browsers,
            commands::set_auto_protect_new_browsers,
            commands::stop_daemon,
            commands::export_diagnostics,
            commands::install_or_upgrade_service,
            commands::open_external_url,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Blocker GUI");
}
