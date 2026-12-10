#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod dns;
mod fsutil;
mod network;
mod platform;
mod route_ctl;

use network::{
    build_status_json, create_profile, delete_profile, disable_split, enable_split, install_daemon,
    json_escape, json_string_array, run_autoswitch_daemon, save_corp_routes, save_custom_routes,
    save_test_targets, switch_profile, test_route_json, uninstall_daemon, update_chnroute_list,
    update_profile, AppPaths,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, State, WindowEvent, Wry};
use tauri_plugin_updater::UpdaterExt;

const RELEASES_URL: &str = "https://github.com/destinym/vpn-split-helper/releases/latest";

struct AppState {
    paths: Arc<AppPaths>,
    op_lock: Arc<Mutex<()>>,
    update_menu_items: Mutex<Vec<MenuItem<Wry>>>,
}

#[derive(Serialize)]
struct UpdateInfo {
    available: bool,
    current_version: String,
    version: Option<String>,
    notes: Option<String>,
}

#[derive(Clone, Serialize)]
struct UpdateProgress {
    downloaded: u64,
    total: Option<u64>,
}

#[derive(Deserialize)]
struct IpcRequest {
    action: String,
    #[serde(default)]
    gateway: Option<String>,
    #[serde(default)]
    custom_routes: Option<Vec<String>>,
    #[serde(default)]
    corp_routes: Option<Vec<String>>,
    #[serde(default)]
    corp_interface: Option<String>,
    #[serde(default)]
    targets: Option<Vec<String>>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    profile_id: Option<String>,
    #[serde(default)]
    profile_name: Option<String>,
    #[serde(default)]
    copy_from_id: Option<String>,
}

fn dispatch_ipc(paths: &AppPaths, op_lock: &Mutex<()>, body: &str) -> String {
    let req: IpcRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return "{\"ok\":false,\"message\":\"请求格式无效\"}".to_string(),
    };
    match req.action.as_str() {
        "status" => build_status_json(paths),
        "enable" => {
            let gw = req.gateway.unwrap_or_default();
            let custom = req.custom_routes;
            let corp = req.corp_routes;
            let corp_iface = req.corp_interface;
            let res = {
                let _g = op_lock.lock().unwrap();
                enable_split(paths, &gw, custom, corp, corp_iface)
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "disable" => {
            let res = {
                let _g = op_lock.lock().unwrap();
                disable_split(paths)
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "update_list" => {
            let res = {
                let _g = op_lock.lock().unwrap();
                update_chnroute_list(paths)
            };
            let status = build_status_json(paths);
            let (ok, msg, count) = match res {
                Ok((m, c)) => (true, m, c),
                Err(e) => (false, e, 0),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"count\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                count,
                status
            )
        }
        "save_custom" => {
            let list = req.custom_routes.unwrap_or_default();
            let saved = save_custom_routes(paths, &list);
            format!(
                "{{\"ok\":true,\"custom_routes\":{}}}",
                json_string_array(&saved)
            )
        }
        "save_corp" => {
            let list = req.corp_routes.unwrap_or_default();
            let saved = save_corp_routes(paths, &list);
            format!(
                "{{\"ok\":true,\"corp_routes\":{}}}",
                json_string_array(&saved)
            )
        }
        "save_targets" => {
            let list = req.targets.unwrap_or_default();
            let saved = save_test_targets(paths, &list);
            format!(
                "{{\"ok\":true,\"test_targets\":{}}}",
                json_string_array(&saved)
            )
        }
        "test_route" => {
            let target = req.target.unwrap_or_default();
            test_route_json(&target)
        }
        "install_daemon" => {
            let res = {
                let _g = op_lock.lock().unwrap();
                install_daemon(paths)
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "switch_profile" => {
            let pid = req.profile_id.unwrap_or_default();
            let gw = req.gateway;
            let res = {
                let _g = op_lock.lock().unwrap();
                switch_profile(paths, &pid, gw.as_deref())
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "create_profile" => {
            let name = req.profile_name.unwrap_or_default();
            let copy_from = req.copy_from_id;
            let res = {
                let _g = op_lock.lock().unwrap();
                create_profile(
                    paths,
                    &name,
                    copy_from.as_deref(),
                    req.custom_routes,
                    req.corp_routes,
                    req.corp_interface,
                )
            };
            let status = build_status_json(paths);
            let (ok, msg, new_id) = match res {
                Ok((id, m)) => (true, m, id),
                Err(e) => (false, e, String::new()),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"profile_id\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                json_escape(&new_id),
                status
            )
        }
        "update_profile" => {
            let pid = req.profile_id.unwrap_or_default();
            let res = {
                let _g = op_lock.lock().unwrap();
                update_profile(
                    paths,
                    &pid,
                    req.profile_name.as_deref(),
                    req.custom_routes,
                    req.corp_routes,
                    req.corp_interface,
                )
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "delete_profile" => {
            let pid = req.profile_id.unwrap_or_default();
            let res = {
                let _g = op_lock.lock().unwrap();
                delete_profile(paths, &pid)
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        "uninstall_daemon" => {
            let res = {
                let _g = op_lock.lock().unwrap();
                uninstall_daemon()
            };
            let status = build_status_json(paths);
            let (ok, msg) = match res {
                Ok(m) => (true, m),
                Err(e) => (false, e),
            };
            format!(
                "{{\"ok\":{},\"message\":{},\"status\":{}}}",
                ok,
                json_escape(&msg),
                status
            )
        }
        _ => "{\"ok\":false,\"message\":\"未知指令\"}".to_string(),
    }
}

#[tauri::command]
async fn ipc_dispatch(state: State<'_, AppState>, body: String) -> Result<String, String> {
    let paths = Arc::clone(&state.paths);
    let op_lock = Arc::clone(&state.op_lock);
    tauri::async_runtime::spawn_blocking(move || dispatch_ipc(&paths, &op_lock, &body))
        .await
        .map_err(|e| format!("后台任务执行失败：{}", e))
}

#[tauri::command]
fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[tauri::command]
async fn check_update(app: tauri::AppHandle) -> Result<UpdateInfo, String> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let updater = app
        .updater()
        .map_err(|e| format!("初始化更新器失败：{}", e))?;
    match updater.check().await {
        Ok(Some(update)) => Ok(UpdateInfo {
            available: true,
            current_version,
            version: Some(update.version.clone()),
            notes: update.body.clone(),
        }),
        Ok(None) => Ok(UpdateInfo {
            available: false,
            current_version,
            version: None,
            notes: None,
        }),
        Err(e) => Err(format!("检查更新失败：{}", e)),
    }
}

#[tauri::command]
fn open_releases_page() -> Result<(), String> {
    platform::open_url(RELEASES_URL)
}

#[tauri::command]
fn set_update_menu_badge(state: State<'_, AppState>, version: Option<String>) {
    let label = match version {
        Some(v) if !v.is_empty() => format!("● 发现新版本 v{} / Update to v{}…", v, v),
        _ => "检查更新 / Check for Updates…".to_string(),
    };
    if let Ok(items) = state.update_menu_items.lock() {
        for item in items.iter() {
            let _ = item.set_text(&label);
        }
    }
}

#[tauri::command]
async fn install_update(app: tauri::AppHandle) -> Result<(), String> {
    let updater = app
        .updater()
        .map_err(|e| format!("初始化更新器失败：{}", e))?;
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("检查更新失败：{}", e))?
    else {
        return Err("当前已是最新版本".to_string());
    };

    let mut downloaded: u64 = 0;
    let app_handle = app.clone();
    update
        .download_and_install(
            move |chunk_len, content_len| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                let _ = app_handle.emit(
                    "update-progress",
                    UpdateProgress {
                        downloaded,
                        total: content_len,
                    },
                );
            },
            || {},
        )
        .await
        .map_err(|e| format!("下载或安装更新失败：{}", e))?;

    app.restart();
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn write_cli_result(out_file: Option<&str>, result: Result<String, String>) -> ! {
    use std::io::Write;
    let write_safe = |p: &str, text: &str| {
        if let Ok(mut f) = fsutil::create_new_file(Path::new(p), 0o600) {
            let _ = f.write_all(text.as_bytes());
            let _ = f.sync_all();
        }
    };
    match result {
        Ok(summary) => {
            if let Some(p) = out_file {
                write_safe(p, &summary);
            } else {
                println!("{}", summary);
            }
            std::process::exit(0);
        }
        Err(err) => {
            if let Some(p) = out_file {
                write_safe(p, &err);
            } else {
                eprintln!("{}", err);
            }
            std::process::exit(1);
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    if let Some(arg) = args.next() {
        if arg == "--apply-route-batch" {
            let Some(batch_file) = args.next() else {
                eprintln!("缺少路由批次文件路径");
                std::process::exit(2);
            };
            let mut expected_sha256: Option<String> = None;
            let mut out_file: Option<String> = None;
            while let Some(flag) = args.next() {
                if flag == "--sha256" {
                    expected_sha256 = args.next();
                } else if flag == "--out" {
                    out_file = args.next();
                }
            }
            let res = match expected_sha256.as_deref() {
                Some(sha) if !sha.trim().is_empty() => {
                    route_ctl::apply_route_batch_file(Path::new(&batch_file), sha)
                }
                _ => Err("缺少 --sha256 完整性校验参数，已拒绝执行".to_string()),
            };
            write_cli_result(out_file.as_deref(), res);
        } else if arg == "--daemon" {
            let mut data_dir: Option<PathBuf> = None;
            while let Some(flag) = args.next() {
                if flag == "--data-dir" {
                    if let Some(dir) = args.next() {
                        data_dir = Some(PathBuf::from(dir));
                    }
                }
            }
            let paths = match data_dir {
                Some(dir) => AppPaths::from_data_dir_for_daemon(dir),
                None => AppPaths::from_data_dir_for_daemon(platform::default_data_dir()),
            };
            run_autoswitch_daemon(&paths);
        } else {
            #[cfg(windows)]
            if arg == "--install-daemon" {
                let mut data_dir: Option<PathBuf> = None;
                let mut expected_sha256: Option<String> = None;
                let mut out_file: Option<String> = None;
                while let Some(flag) = args.next() {
                    if flag == "--data-dir" {
                        data_dir = args.next().map(PathBuf::from);
                    } else if flag == "--sha256" {
                        expected_sha256 = args.next();
                    } else if flag == "--out" {
                        out_file = args.next();
                    }
                }
                let res = match (data_dir, expected_sha256.as_deref()) {
                    (Some(d), Some(sha)) if !sha.trim().is_empty() => {
                        platform::handle_install_daemon_elevated(&d, sha)
                    }
                    _ => Err("缺少 --data-dir 或 --sha256 参数".to_string()),
                };
                write_cli_result(out_file.as_deref(), res);
            } else if arg == "--uninstall-daemon" {
                let mut out_file: Option<String> = None;
                while let Some(flag) = args.next() {
                    if flag == "--out" {
                        out_file = args.next();
                    }
                }
                let res = platform::handle_uninstall_daemon_elevated();
                write_cli_result(out_file.as_deref(), res);
            }
        }
    }

    let state = AppState {
        paths: Arc::new(AppPaths::init()),
        op_lock: Arc::new(Mutex::new(())),
        update_menu_items: Mutex::new(Vec::new()),
    };

    tauri::Builder::default()
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(state)
        .setup(|app| {
            let check_app = MenuItem::with_id(app, "check-update", "检查更新 / Check for Updates…", true, None::<&str>)?;
            let check_help = MenuItem::with_id(app, "check-update-help", "检查更新 / Check for Updates…", true, None::<&str>)?;
            let open_gh = MenuItem::with_id(app, "open-github", "GitHub Releases…", true, None::<&str>)?;

            if let Ok(mut items) = app.state::<AppState>().update_menu_items.lock() {
                items.push(check_app.clone());
                items.push(check_help.clone());
            }

            #[cfg(target_os = "macos")]
            let app_submenu = Submenu::with_items(
                app,
                "VPN 分流助手",
                true,
                &[
                    &PredefinedMenuItem::about(app, None, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &check_app,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::hide(app, None)?,
                    &PredefinedMenuItem::hide_others(app, None)?,
                    &PredefinedMenuItem::show_all(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::quit(app, None)?,
                ],
            )?;
            #[cfg(not(target_os = "macos"))]
            let app_submenu = Submenu::with_items(
                app,
                "文件",
                true,
                &[
                    &check_app,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::quit(app, None)?,
                ],
            )?;
            let edit_submenu = Submenu::with_items(
                app,
                "Edit",
                true,
                &[
                    &PredefinedMenuItem::undo(app, None)?,
                    &PredefinedMenuItem::redo(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::cut(app, None)?,
                    &PredefinedMenuItem::copy(app, None)?,
                    &PredefinedMenuItem::paste(app, None)?,
                    &PredefinedMenuItem::select_all(app, None)?,
                ],
            )?;
            let window_submenu = Submenu::with_items(
                app,
                "Window",
                true,
                &[
                    &PredefinedMenuItem::minimize(app, None)?,
                    &PredefinedMenuItem::close_window(app, None)?,
                ],
            )?;
            let help_submenu = Submenu::with_items(
                app,
                "Help",
                true,
                &[
                    &check_help,
                    &PredefinedMenuItem::separator(app)?,
                    &open_gh,
                ],
            )?;

            let menu = Menu::with_items(app, &[&app_submenu, &edit_submenu, &window_submenu, &help_submenu])?;
            app.set_menu(menu)?;

            let tray_show = MenuItem::with_id(app, "tray-show", "显示主窗口 / Show Window", true, None::<&str>)?;
            let tray_quit = MenuItem::with_id(app, "tray-quit", "退出 / Quit", true, None::<&str>)?;
            let tray_menu = Menu::with_items(
                app,
                &[
                    &tray_show,
                    &PredefinedMenuItem::separator(app)?,
                    &tray_quit,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                .tooltip("VPN 分流助手")
                .menu(&tray_menu)
                .show_menu_on_left_click(cfg!(target_os = "macos"))
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "tray-show" => show_main_window(app),
                    "tray-quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if !cfg!(target_os = "macos") {
                            show_main_window(tray.app_handle());
                        }
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _tray = tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "check-update" | "check-update-help" => {
                let _ = app.emit("menu-check-update", ());
            }
            "open-github" => {
                let _ = platform::open_url(RELEASES_URL);
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            ipc_dispatch,
            get_app_version,
            check_update,
            install_update,
            open_releases_page,
            set_update_menu_badge
        ])
        .build(tauri::generate_context!())
        .expect("启动 VPN 分流助手失败")
        .run(|app_handle, event| {
            #[cfg(target_os = "macos")]
            if let RunEvent::Reopen { .. } = event {
                show_main_window(app_handle);
            }
            #[cfg(not(target_os = "macos"))]
            let _ = (app_handle, event);
        });
}
