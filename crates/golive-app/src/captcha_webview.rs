use serde_json::Value;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaWindowOutcome {
    Solved {
        override_token: Option<(String, String)>,
    },
    ClosedByUser,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaWebMessage {
    Solved {
        override_token: Option<(String, String)>,
    },
    Closed,
}

fn is_safe_hv_header_val(s: &str) -> bool {
    !s.is_empty() && s.is_ascii() && !s.chars().any(char::is_control)
}

/// Parses JSON messages posted by Proton's official verification page (`verify.proton.me` / `/core/v4/captcha`).
pub fn parse_webview_captcha_message(raw_json: &str) -> Option<CaptchaWebMessage> {
    let val: Value = serde_json::from_str(raw_json).ok()?;
    let msg_type = val
        .get("type")
        .or_else(|| val.get("Type"))
        .and_then(Value::as_str)?
        .trim();
    if msg_type.eq_ignore_ascii_case("HUMAN_VERIFICATION_SUCCESS") {
        let payload = val.get("payload")?;
        let tok = payload
            .get("token")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let kind = payload
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "captcha" | "ownership-email" | "ownership-sms"
        ) {
            // Non-embedded verify.proton.me authorizes search.token directly via submitExternalCaptcha.
            return Some(CaptchaWebMessage::Solved {
                override_token: None,
            });
        }
        if is_safe_hv_header_val(tok) && is_safe_hv_header_val(&kind) {
            return Some(CaptchaWebMessage::Solved {
                override_token: Some((tok.to_owned(), kind)),
            });
        }
        return None;
    }

    if msg_type.eq_ignore_ascii_case("pm_captcha") {
        let raw_tok = val
            .get("token")
            .or_else(|| val.get("Token"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        if is_safe_hv_header_val(raw_tok) {
            return Some(CaptchaWebMessage::Solved {
                override_token: Some((raw_tok.to_owned(), "captcha".to_owned())),
            });
        }
        return None;
    }

    if msg_type.eq_ignore_ascii_case("CLOSE") {
        return Some(CaptchaWebMessage::Closed);
    }

    None
}

#[cfg(windows)]
pub fn run_captcha_webview(url: &str, data_dir: &Path) -> CaptchaWindowOutcome {
    if !url.starts_with("https://") || url.chars().any(char::is_control) {
        return CaptchaWindowOutcome::Unavailable;
    }
    win_impl::run_modal(url, data_dir)
}

#[cfg(not(windows))]
pub fn run_captcha_webview(_url: &str, _data_dir: &Path) -> CaptchaWindowOutcome {
    CaptchaWindowOutcome::Unavailable
}

#[cfg(windows)]
mod win_impl {
    use super::{CaptchaWebMessage, CaptchaWindowOutcome, parse_webview_captcha_message};
    use std::cell::{Cell, RefCell};
    use std::ffi::c_void;
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex, Once};
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_COLOR, ICoreWebView2, ICoreWebView2Controller, ICoreWebView2Controller2,
    };
    use webview2_com::{
        CreateCoreWebView2ControllerCompletedHandler,
        CreateCoreWebView2EnvironmentCompletedHandler, WebMessageReceivedEventHandler,
        pwstr_from_str, take_pwstr,
    };
    use windows::Win32::Foundation::{COLORREF, E_POINTER, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
    use windows::Win32::Graphics::Gdi::CreateSolidBrush;
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{
        CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GWLP_USERDATA, GetClientRect, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, IDC_ARROW,
        LoadCursorW, MSG, PostMessageW, PostQuitMessage, RegisterClassW, SM_CXSCREEN, SM_CYSCREEN,
        SW_SHOW, SetWindowLongPtrW, ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WM_CLOSE,
        WM_DESTROY, WM_SIZE, WNDCLASSW, WS_CAPTION, WS_CLIPCHILDREN, WS_OVERLAPPED, WS_SYSMENU,
    };
    use windows::core::{BOOL, Interface, PCWSTR, PWSTR, w};

    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    struct WindowState {
        controller: Rc<RefCell<Option<ICoreWebView2Controller>>>,
        webview_token: Rc<RefCell<Option<(ICoreWebView2, i64)>>>,
        destroyed: Cell<bool>,
    }

    fn close_controller_and_listener(
        controller_slot: &RefCell<Option<ICoreWebView2Controller>>,
        webview_slot: &RefCell<Option<(ICoreWebView2, i64)>>,
    ) {
        let listener = webview_slot.borrow_mut().take();
        if let Some((webview, token)) = listener {
            unsafe {
                let _ = webview.remove_WebMessageReceived(token);
            }
        }
        let ctrl = controller_slot.borrow_mut().take();
        if let Some(ctrl) = ctrl {
            unsafe {
                let _ = ctrl.Close();
            }
        }
    }

    static CLASS_ONCE: Once = Once::new();
    const CLASS_NAME: PCWSTR = w!("ShareCordBRProtonCaptcha");

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[cfg(not(target_env = "msvc"))]
    fn path_to_wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[cfg(not(target_env = "msvc"))]
    fn create_env_with_options(
        user_data_folder: PCWSTR,
        data_dir: &Path,
        handler_raw: *mut c_void,
    ) -> windows::core::Result<()> {
        use std::path::PathBuf;
        use std::sync::OnceLock;
        use windows::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, LoadLibraryW,
        };
        use windows::core::{HRESULT, s};

        type CreateEnvFn =
            unsafe extern "system" fn(PCWSTR, PCWSTR, *mut c_void, *mut c_void) -> HRESULT;

        static LOADER_FN: OnceLock<CreateEnvFn> = OnceLock::new();
        let create_fn = if let Some(&cached) = LOADER_FN.get() {
            cached
        } else {
            let mut candidates: Vec<PathBuf> = Vec::new();
            if let Ok(exe) = std::env::current_exe()
                && let Some(dir) = exe.parent()
            {
                candidates.push(dir.join("WebView2Loader.dll"));
                candidates.push(dir.join("runtime").join("WebView2Loader.dll"));
            }
            candidates.push(data_dir.join("bin").join("WebView2Loader.dll"));
            candidates.push(data_dir.join("runtime").join("WebView2Loader.dll"));

            let mut module = None;
            for path in candidates {
                if path.is_file() {
                    let wide = path_to_wide(&path);
                    if let Ok(h) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
                        module = Some(h);
                        break;
                    }
                }
            }
            let hmod = module
                .or_else(|| {
                    unsafe {
                        LoadLibraryExW(w!("WebView2Loader.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                    }
                    .ok()
                })
                .ok_or_else(|| windows::core::Error::from(E_POINTER))?;
            let proc =
                unsafe { GetProcAddress(hmod, s!("CreateCoreWebView2EnvironmentWithOptions")) }
                    .ok_or_else(|| windows::core::Error::from(E_POINTER))?;
            // Keep HMODULE intentionally loaded so WebView2 COM objects remain valid.
            let resolved = unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CreateEnvFn>(proc)
            };
            let _ = LOADER_FN.set(resolved);
            resolved
        };
        unsafe {
            create_fn(
                PCWSTR::null(),
                user_data_folder,
                std::ptr::null_mut(),
                handler_raw,
            )
        }
        .ok()
    }

    #[cfg(target_env = "msvc")]
    fn create_env_with_options(
        user_data_folder: PCWSTR,
        _data_dir: &Path,
        handler: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
    ) -> windows::core::Result<()> {
        use webview2_com::Microsoft::Web::WebView2::Win32::CreateCoreWebView2EnvironmentWithOptions;
        unsafe {
            CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                user_data_folder,
                None,
                handler,
            )
        }
    }

    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const WindowState;
        match msg {
            WM_SIZE => {
                if !ptr.is_null() {
                    let state = unsafe { &*ptr };
                    let ctrl = state.controller.borrow().clone();
                    if let Some(ctrl) = ctrl {
                        let mut rect = RECT::default();
                        unsafe {
                            let _ = GetClientRect(hwnd, &mut rect);
                            let _ = ctrl.SetBounds(rect);
                        }
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    let state = unsafe { &*ptr };
                    close_controller_and_listener(&state.controller, &state.webview_token);
                }
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                if !ptr.is_null() {
                    let state = unsafe { &*ptr };
                    state.destroyed.set(true);
                }
                unsafe { PostQuitMessage(0) };
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn run_modal(url: &str, data_dir: &Path) -> CaptchaWindowOutcome {
        let com_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if com_hr.is_err() {
            return CaptchaWindowOutcome::Unavailable;
        }
        let _com_guard = ComGuard;

        let profile_dir = data_dir.join("captcha-webview");
        if fs::create_dir_all(&profile_dir).is_err() {
            return CaptchaWindowOutcome::Unavailable;
        }

        CLASS_ONCE.call_once(|| {
            let hinst = unsafe {
                windows::Win32::System::LibraryLoader::GetModuleHandleW(None).unwrap_or_default()
            };
            let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
            let brush = unsafe { CreateSolidBrush(COLORREF(0x001D_1614)) };
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                hCursor: cursor,
                hbrBackground: brush,
                lpszClassName: CLASS_NAME,
                ..Default::default()
            };
            unsafe {
                RegisterClassW(&wc);
            }
        });

        let dpi = unsafe { GetDpiForSystem() }.max(96) as i32;
        let width = (460 * dpi) / 96;
        let height = (650 * dpi) / 96;
        let screen_w = unsafe { GetSystemMetrics(SM_CXSCREEN) };
        let screen_h = unsafe { GetSystemMetrics(SM_CYSCREEN) };
        let x = if screen_w > width {
            (screen_w - width) / 2
        } else {
            CW_USEDEFAULT
        };
        let y = if screen_h > height {
            (screen_h - height) / 2
        } else {
            CW_USEDEFAULT
        };

        let hinst = unsafe {
            windows::Win32::System::LibraryLoader::GetModuleHandleW(None).unwrap_or_default()
        };
        let title_w = to_wide("Verificação humana — Proton");
        let Ok(hwnd) = (unsafe {
            CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                CLASS_NAME,
                PCWSTR(title_w.as_ptr()),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN,
                x,
                y,
                width,
                height,
                None,
                None,
                Some(hinst.into()),
                None,
            )
        }) else {
            return CaptchaWindowOutcome::Unavailable;
        };

        let dark_mode = BOOL(1);
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark_mode).cast(),
                std::mem::size_of::<BOOL>() as u32,
            );
        }

        let controller_slot: Rc<RefCell<Option<ICoreWebView2Controller>>> =
            Rc::new(RefCell::new(None));
        let webview_slot: Rc<RefCell<Option<(ICoreWebView2, i64)>>> = Rc::new(RefCell::new(None));
        let state_box = Box::new(WindowState {
            controller: Rc::clone(&controller_slot),
            webview_token: Rc::clone(&webview_slot),
            destroyed: Cell::new(false),
        });
        let state_ptr = Box::into_raw(state_box);
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        }

        let outcome = Arc::new(Mutex::new(CaptchaWindowOutcome::ClosedByUser));

        let init_ok = init_webview_controller(
            hwnd,
            url,
            data_dir,
            &profile_dir,
            &controller_slot,
            &webview_slot,
            &outcome,
        );
        if !init_ok {
            close_controller_and_listener(&controller_slot, &webview_slot);
            if !unsafe { &*state_ptr }.destroyed.get() {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            let mut msg = MSG::default();
            while !unsafe { &*state_ptr }.destroyed.get()
                && unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0
            {
                unsafe {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            drop(unsafe { Box::from_raw(state_ptr) });
            return CaptchaWindowOutcome::Unavailable;
        }

        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = windows::Win32::Graphics::Gdi::UpdateWindow(hwnd);
        }

        let mut msg = MSG::default();
        while !unsafe { &*state_ptr }.destroyed.get()
            && unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0
        {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }

        close_controller_and_listener(&controller_slot, &webview_slot);
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        drop(unsafe { Box::from_raw(state_ptr) });

        outcome.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn init_webview_controller(
        hwnd: HWND,
        url: &str,
        data_dir: &Path,
        profile_dir: &Path,
        controller_slot: &Rc<RefCell<Option<ICoreWebView2Controller>>>,
        webview_slot: &Rc<RefCell<Option<(ICoreWebView2, i64)>>>,
        outcome: &Arc<Mutex<CaptchaWindowOutcome>>,
    ) -> bool {
        use std::sync::mpsc;

        let profile_str = profile_dir.to_string_lossy().into_owned();
        let profile_w = to_wide(&profile_str);
        let data_dir_owned = data_dir.to_path_buf();

        let (env_tx, env_rx) = mpsc::channel();
        let env_ok = CreateCoreWebView2EnvironmentCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| {
                #[cfg(not(target_env = "msvc"))]
                let res = create_env_with_options(
                    PCWSTR(profile_w.as_ptr()),
                    &data_dir_owned,
                    handler.as_raw(),
                );
                #[cfg(target_env = "msvc")]
                let res =
                    create_env_with_options(PCWSTR(profile_w.as_ptr()), &data_dir_owned, &handler);
                res.map_err(webview2_com::Error::WindowsError)
            }),
            Box::new(move |error_code, environment| {
                error_code?;
                let env = environment.ok_or_else(|| windows::core::Error::from(E_POINTER))?;
                let _ = env_tx.send(env);
                Ok(())
            }),
        );
        if env_ok.is_err() {
            return false;
        }
        let Ok(environment) = env_rx.recv() else {
            return false;
        };

        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let ctrl_ok = CreateCoreWebView2ControllerCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| unsafe {
                environment
                    .CreateCoreWebView2Controller(hwnd, &handler)
                    .map_err(webview2_com::Error::WindowsError)
            }),
            Box::new(move |error_code, controller| {
                error_code?;
                let ctrl = controller.ok_or_else(|| windows::core::Error::from(E_POINTER))?;
                let _ = ctrl_tx.send(ctrl);
                Ok(())
            }),
        );
        if ctrl_ok.is_err() {
            return false;
        }
        let Ok(controller) = ctrl_rx.recv() else {
            return false;
        };

        if let Ok(ctrl2) = controller.cast::<ICoreWebView2Controller2>() {
            unsafe {
                let _ = ctrl2.SetDefaultBackgroundColor(COREWEBVIEW2_COLOR {
                    A: 255,
                    R: 20,
                    G: 22,
                    B: 29,
                });
            }
        }

        let mut rect = RECT::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut rect);
            let _ = controller.SetBounds(rect);
            let _ = controller.SetIsVisible(true);
        }

        let Ok(webview) = (unsafe { controller.CoreWebView2() }) else {
            unsafe {
                let _ = controller.Close();
            }
            return false;
        };
        if let Ok(settings) = unsafe { webview.Settings() } {
            unsafe {
                let _ = settings.SetAreDevToolsEnabled(false);
                let _ = settings.SetIsStatusBarEnabled(false);
            }
        }

        let outcome_cb = Arc::clone(outcome);
        let hwnd_raw = hwnd.0 as usize;
        let msg_handler = WebMessageReceivedEventHandler::create(Box::new(move |_sender, args| {
            let Some(args) = args else {
                return Ok(());
            };
            let mut raw_pwstr = PWSTR::null();
            if unsafe { args.WebMessageAsJson(&mut raw_pwstr) }.is_ok() {
                let raw_json = take_pwstr(raw_pwstr);
                match parse_webview_captcha_message(&raw_json) {
                    Some(CaptchaWebMessage::Solved { override_token }) => {
                        *outcome_cb.lock().unwrap_or_else(|e| e.into_inner()) =
                            CaptchaWindowOutcome::Solved { override_token };
                        let target_hwnd = HWND(hwnd_raw as *mut c_void);
                        unsafe {
                            let _ = PostMessageW(Some(target_hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                        }
                    }
                    Some(CaptchaWebMessage::Closed) => {
                        let target_hwnd = HWND(hwnd_raw as *mut c_void);
                        unsafe {
                            let _ = PostMessageW(Some(target_hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
                        }
                    }
                    None => {}
                }
            }
            Ok(())
        }));

        let mut token = 0i64;
        if unsafe { webview.add_WebMessageReceived(&msg_handler, &mut token) }.is_err() {
            unsafe {
                let _ = controller.Close();
            }
            return false;
        }

        let url_pwstr = pwstr_from_str(url);
        let nav_res = unsafe { webview.Navigate(PCWSTR(url_pwstr.0)) };
        let _ = take_pwstr(url_pwstr);
        if nav_res.is_err() {
            unsafe {
                let _ = webview.remove_WebMessageReceived(token);
                let _ = controller.Close();
            }
            return false;
        }

        *webview_slot.borrow_mut() = Some((webview, token));
        *controller_slot.borrow_mut() = Some(controller);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_webview_captcha_message_handles_proton_success_and_close() {
        let hv_success = r#"{"type":"HUMAN_VERIFICATION_SUCCESS","payload":{"token":"sol-tok","type":"captcha"}}"#;
        assert_eq!(
            parse_webview_captcha_message(hv_success),
            Some(CaptchaWebMessage::Solved {
                override_token: None
            })
        );

        let pm_captcha = r#"{"type":"pm_captcha","token":"pm-tok-123","height":420}"#;
        assert_eq!(
            parse_webview_captcha_message(pm_captcha),
            Some(CaptchaWebMessage::Solved {
                override_token: Some(("pm-tok-123".into(), "captcha".into()))
            })
        );

        let close_msg = r#"{"type":"CLOSE"}"#;
        assert_eq!(
            parse_webview_captcha_message(close_msg),
            Some(CaptchaWebMessage::Closed)
        );

        let resize_msg = r#"{"type":"RESIZE","payload":{"height":500}}"#;
        assert_eq!(parse_webview_captcha_message(resize_msg), None);
    }
}
