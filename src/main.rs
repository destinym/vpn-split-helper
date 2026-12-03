mod network;

use network::{
    build_status_json, disable_split, enable_split, extract_json_string,
    extract_json_string_array, json_escape, json_string_array, save_custom_routes,
    save_test_targets, test_route_json, update_chnroute_list, AppPaths,
};
use std::sync::{Arc, Mutex};
use std::thread;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use wry::WebViewBuilder;

const INDEX_HTML: &str = include_str!("index.html");

enum UserEvent {
    IpcReply { id: String, payload_json: String },
}

fn dispatch_ipc(paths: &AppPaths, op_lock: &Mutex<()>, body: &str) -> String {
    let action = extract_json_string(body, "action").unwrap_or_default();
    match action.as_str() {
        "status" => build_status_json(paths),
        "enable" => {
            let gw = extract_json_string(body, "gateway").unwrap_or_default();
            let custom = extract_json_string_array(body, "custom_routes");
            let res = {
                let _g = op_lock.lock().unwrap();
                enable_split(paths, &gw, custom)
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
            let list = extract_json_string_array(body, "custom_routes").unwrap_or_default();
            let saved = save_custom_routes(paths, &list);
            format!(
                "{{\"ok\":true,\"custom_routes\":{}}}",
                json_string_array(&saved)
            )
        }
        "save_targets" => {
            let list = extract_json_string_array(body, "targets").unwrap_or_default();
            let saved = save_test_targets(paths, &list);
            format!(
                "{{\"ok\":true,\"test_targets\":{}}}",
                json_string_array(&saved)
            )
        }
        "test_route" => {
            let target = extract_json_string(body, "target").unwrap_or_default();
            test_route_json(&target)
        }
        _ => "{\"ok\":false,\"message\":\"未知指令\"}".to_string(),
    }
}

fn main() -> wry::Result<()> {
    let paths = Arc::new(AppPaths::init());
    let op_lock = Arc::new(Mutex::new(()));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title("macOS chnroute 分流助手")
        .with_inner_size(LogicalSize::new(800.0, 720.0))
        .with_min_inner_size(LogicalSize::new(640.0, 560.0))
        .build(&event_loop)
        .expect("创建原生窗口失败");

    let paths_ipc = Arc::clone(&paths);
    let lock_ipc = Arc::clone(&op_lock);
    let proxy_ipc = proxy.clone();

    let webview = WebViewBuilder::new()
        .with_html(INDEX_HTML)
        .with_ipc_handler(move |req| {
            let body = req.body().to_string();
            let id = extract_json_string(&body, "id").unwrap_or_default();
            let p = Arc::clone(&paths_ipc);
            let l = Arc::clone(&lock_ipc);
            let pr = proxy_ipc.clone();
            thread::spawn(move || {
                let payload_json = dispatch_ipc(&p, &l, &body);
                let _ = pr.send_event(UserEvent::IpcReply { id, payload_json });
            });
        })
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(UserEvent::IpcReply { id, payload_json }) => {
                let js = format!(
                    "window.__onRustReply && window.__onRustReply({}, {});",
                    json_escape(&id),
                    payload_json
                );
                let _ = webview.evaluate_script(&js);
            }
            _ => {}
        }
    });
}
