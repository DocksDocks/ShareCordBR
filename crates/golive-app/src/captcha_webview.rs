use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};
use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaWindowOutcome {
    Solved {
        override_token: Option<(String, String)>,
    },
    ClosedByUser,
    Cancelled,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CaptchaWebMessage {
    Solved {
        override_token: Option<(String, String)>,
    },
    Closed,
}

#[derive(Clone, Default)]
pub struct CaptchaWindowHandle {
    hwnd: Arc<AtomicUsize>,
    cancelled: Arc<AtomicBool>,
}

impl CaptchaWindowHandle {
    pub fn reset(&self) {
        self.cancelled.store(false, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    #[cfg(windows)]
    pub fn focus(&self) {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindow,
        };
        let raw = self.hwnd.load(Ordering::Acquire);
        if raw != 0 {
            let hwnd = HWND(raw as *mut std::ffi::c_void);
            unsafe {
                if IsIconic(hwnd).as_bool() {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                }
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }

    #[cfg(not(windows))]
    pub fn focus(&self) {}

    #[cfg(windows)]
    pub fn request_close(&self) {
        use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
        use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
        self.cancelled.store(true, Ordering::Release);
        let raw = self.hwnd.load(Ordering::Acquire);
        if raw != 0 {
            let hwnd = HWND(raw as *mut std::ffi::c_void);
            unsafe {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
    }

    #[cfg(not(windows))]
    pub fn request_close(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

fn is_safe_hv_header_val(s: &str) -> bool {
    !s.is_empty() && s.is_ascii() && !s.chars().any(char::is_control)
}

fn is_allowed_proton_url(url: &str) -> bool {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_control() || c == '\\') {
        return false;
    }
    let rest = &url["https://".len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    for allowed in ["proton.me", "protonvpn.com", "proton.ch", "protonmail.com"] {
        if host == allowed
            || (host.len() > allowed.len()
                && host.ends_with(allowed)
                && host.as_bytes()[host.len() - allowed.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

struct CaptchaPayloadFields {
    token: Option<String>,
    kind: Option<String>,
}

impl<'de> Deserialize<'de> for CaptchaPayloadFields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PayloadVisitor;
        impl<'de> Visitor<'de> for PayloadVisitor {
            type Value = CaptchaPayloadFields;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("captcha payload object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut token = None;
                let mut kind = None;
                while let Some(key) = map.next_key::<&str>()? {
                    match key {
                        "token" => token = map.next_value::<Option<String>>()?,
                        "type" => kind = map.next_value::<Option<String>>()?,
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(CaptchaPayloadFields { token, kind })
            }
        }
        deserializer.deserialize_map(PayloadVisitor)
    }
}

struct RawCaptchaMessage {
    msg_type: Option<String>,
    token: Option<String>,
    payload: Option<CaptchaPayloadFields>,
}

impl<'de> Deserialize<'de> for RawCaptchaMessage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MsgVisitor;
        impl<'de> Visitor<'de> for MsgVisitor {
            type Value = RawCaptchaMessage;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("captcha web message object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut msg_type = None;
                let mut token = None;
                let mut payload = None;
                while let Some(key) = map.next_key::<&str>()? {
                    match key {
                        "type" => msg_type = map.next_value::<Option<String>>()?,
                        "Type" if msg_type.is_none() => {
                            msg_type = map.next_value::<Option<String>>()?;
                        }
                        "token" => token = map.next_value::<Option<String>>()?,
                        "Token" if token.is_none() => {
                            token = map.next_value::<Option<String>>()?;
                        }
                        "payload" => payload = map.next_value::<Option<CaptchaPayloadFields>>()?,
                        _ => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(RawCaptchaMessage {
                    msg_type,
                    token,
                    payload,
                })
            }
        }
        deserializer.deserialize_map(MsgVisitor)
    }
}

/// Zero-DOM parser for JSON messages posted by Proton's verification page (`verify.proton.me` / `/core/v4/captcha`).
pub fn parse_webview_captcha_message(raw_json: &str) -> Option<CaptchaWebMessage> {
    let parsed: RawCaptchaMessage = serde_json::from_str(raw_json).ok()?;
    let msg_type = parsed.msg_type.as_deref()?.trim();

    if msg_type.eq_ignore_ascii_case("HUMAN_VERIFICATION_SUCCESS") {
        let payload = parsed.payload?;
        let tok = payload.token.as_deref().unwrap_or_default().trim();
        let kind = payload
            .kind
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if matches!(
            kind.as_str(),
            "captcha" | "ownership-email" | "ownership-sms"
        ) {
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
        let raw_tok = parsed.token.as_deref().unwrap_or_default().trim();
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
pub fn run_captcha_webview(
    url: &str,
    data_dir: &Path,
    handle: &CaptchaWindowHandle,
) -> CaptchaWindowOutcome {
    if !is_allowed_proton_url(url) {
        return CaptchaWindowOutcome::Unavailable;
    }
    if handle.is_cancelled() {
        return CaptchaWindowOutcome::Cancelled;
    }
    win_impl::run_modal(url, data_dir, handle)
}

#[cfg(not(windows))]
pub fn run_captcha_webview(
    _url: &str,
    _data_dir: &Path,
    _handle: &CaptchaWindowHandle,
) -> CaptchaWindowOutcome {
    CaptchaWindowOutcome::Unavailable
}

#[cfg(windows)]
mod win_impl {
    use super::{
        CaptchaWebMessage, CaptchaWindowHandle, CaptchaWindowOutcome, is_allowed_proton_url,
        parse_webview_captcha_message,
    };
    use std::cell::{Cell, RefCell};
    use std::ffi::c_void;
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex, Once};
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        COREWEBVIEW2_COLOR, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW, ICoreWebView2,
        ICoreWebView2_19, ICoreWebView2Controller, ICoreWebView2Controller2,
        ICoreWebView2Environment, ICoreWebView2Environment10, ICoreWebView2EnvironmentOptions,
        ICoreWebView2Settings3, ICoreWebView2Settings4, ICoreWebView2Settings5,
        ICoreWebView2Settings6, ICoreWebView2Settings7, ICoreWebView2Settings8,
    };
    use webview2_com::{
        CoreWebView2EnvironmentOptions, CreateCoreWebView2ControllerCompletedHandler,
        CreateCoreWebView2EnvironmentCompletedHandler, NewWindowRequestedEventHandler,
        ProcessFailedEventHandler, WebMessageReceivedEventHandler, pwstr_from_str, take_pwstr,
    };
    use windows::Win32::Foundation::{COLORREF, E_POINTER, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{
        DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute,
    };
    use windows::Win32::Graphics::Gdi::{
        CreateSolidBrush, DeleteObject, HGDIOBJ, MONITOR_DEFAULTTONEAREST, MonitorFromWindow,
    };
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
    use windows::Win32::UI::HiDpi::{
        AdjustWindowRectExForDpi, GetDpiForMonitor, GetDpiForSystem, MDT_EFFECTIVE_DPI,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GWLP_USERDATA, GetClientRect, GetSystemMetrics, GetWindowLongPtrW, ICON_BIG, ICON_SMALL,
        IDC_ARROW, IMAGE_ICON, LR_SHARED, LoadCursorW, LoadImageW, MSG, MsgWaitForMultipleObjects,
        PM_REMOVE, PeekMessageW, PostMessageW, PostQuitMessage, QS_ALLINPUT, RegisterClassW,
        SM_CXICON, SM_CXSCREEN, SM_CXSMICON, SM_CYICON, SM_CYSCREEN, SM_CYSMICON, SW_SHOW,
        SWP_NOACTIVATE, SWP_NOZORDER, SendMessageW, SetWindowLongPtrW, SetWindowPos, ShowWindow,
        TranslateMessage, WINDOW_EX_STYLE, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_MOVE,
        WM_NCDESTROY, WM_SETICON, WM_SIZE, WNDCLASSW, WS_CAPTION, WS_CLIPCHILDREN, WS_OVERLAPPED,
        WS_SYSMENU,
    };
    use windows::core::{BOOL, Interface, PCWSTR, PWSTR, w};

    const TARGET_WV2_VERSION: &str = "109.0.1518.78";
    const BROWSER_ARGS: &str = "--disable-background-networking --disable-component-update --disable-default-apps --disable-domain-reliability --disable-extensions --disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,Translate --disable-sync --no-first-run --renderer-process-limit=1 --js-flags=--max-old-space-size=96";
    const MODAL_STYLE: windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE =
        windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
            WS_OVERLAPPED.0 | WS_CAPTION.0 | WS_SYSMENU.0 | WS_CLIPCHILDREN.0,
        );
    const BASE_CLIENT_W: i32 = 446;
    const BASE_CLIENT_H: i32 = 612;
    const WAIT_POLL_MS: u32 = 10_000;

    struct ComGuard;
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    struct ModalWindowGuard {
        hwnd: HWND,
        state_ptr: *mut WindowState,
        handle: CaptchaWindowHandle,
    }

    impl Drop for ModalWindowGuard {
        fn drop(&mut self) {
            self.handle.hwnd.store(0, Ordering::Release);
            unsafe {
                if !self.state_ptr.is_null() {
                    let st = &*self.state_ptr;
                    close_controller_and_listener(&st.controller, &st.tokens);
                    if !st.destroyed.get() {
                        let _ = DestroyWindow(self.hwnd);
                    }
                    let mut msg = MSG::default();
                    while !st.destroyed.get()
                        && PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool()
                    {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                    if !st.destroyed.get() {
                        SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                    }
                    drop(Box::from_raw(self.state_ptr));
                    self.state_ptr = std::ptr::null_mut();
                } else {
                    SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                }
            }
        }
    }

    #[derive(Default)]
    struct EventTokens {
        webview: Option<ICoreWebView2>,
        web_message: Option<i64>,
        new_window: Option<i64>,
        process_failed: Option<i64>,
    }

    struct WindowState {
        controller: Rc<RefCell<Option<ICoreWebView2Controller>>>,
        tokens: Rc<RefCell<EventTokens>>,
        destroyed: Cell<bool>,
    }

    fn close_controller_and_listener(
        controller_slot: &RefCell<Option<ICoreWebView2Controller>>,
        tokens_slot: &RefCell<EventTokens>,
    ) {
        let mut t = tokens_slot.borrow_mut();
        if let Some(webview) = t.webview.take() {
            unsafe {
                if let Some(tok) = t.web_message.take() {
                    let _ = webview.remove_WebMessageReceived(tok);
                }
                if let Some(tok) = t.new_window.take() {
                    let _ = webview.remove_NewWindowRequested(tok);
                }
                if let Some(tok) = t.process_failed.take() {
                    let _ = webview.remove_ProcessFailed(tok);
                }
            }
        }
        drop(t);
        if let Some(ctrl) = controller_slot.borrow_mut().take() {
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

    fn prune_stale_browser_metrics(profile_dir: &Path) {
        let metrics_dir = profile_dir.join("EBWebView").join("BrowserMetrics");
        let Ok(entries) = fs::read_dir(metrics_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("pma"))
            {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn sized_window_rect(dpi: u32) -> (i32, i32) {
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: (BASE_CLIENT_W * dpi as i32) / 96,
            bottom: (BASE_CLIENT_H * dpi as i32) / 96,
        };
        let ok = unsafe {
            AdjustWindowRectExForDpi(
                &mut rect,
                MODAL_STYLE,
                false,
                WINDOW_EX_STYLE::default(),
                dpi,
            )
        };
        if ok.is_ok() {
            (rect.right - rect.left, rect.bottom - rect.top)
        } else {
            ((460 * dpi as i32) / 96, (650 * dpi as i32) / 96)
        }
    }

    fn build_env_options() -> ICoreWebView2EnvironmentOptions {
        let opts = CoreWebView2EnvironmentOptions::default();
        unsafe {
            opts.set_target_compatible_browser_version(TARGET_WV2_VERSION.to_owned());
            opts.set_additional_browser_arguments(BROWSER_ARGS.to_owned());
            opts.set_allow_single_sign_on_using_os_primary_account(false);
        }
        opts.into()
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
        options: &ICoreWebView2EnvironmentOptions,
        handler_raw: *mut c_void,
    ) -> windows::core::Result<()> {
        use std::path::PathBuf;
        use std::sync::OnceLock;
        use windows::Win32::Foundation::FreeLibrary;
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
            let mut candidates: Vec<PathBuf> = Vec::with_capacity(4);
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
            let Some(proc) =
                (unsafe { GetProcAddress(hmod, s!("CreateCoreWebView2EnvironmentWithOptions")) })
            else {
                unsafe {
                    let _ = FreeLibrary(hmod);
                }
                return Err(windows::core::Error::from(E_POINTER));
            };
            // Keep HMODULE intentionally loaded once resolved so WebView2 COM objects remain valid.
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
                options.as_raw(),
                handler_raw,
            )
        }
        .ok()
    }

    #[cfg(target_env = "msvc")]
    fn create_env_with_options(
        user_data_folder: PCWSTR,
        _data_dir: &Path,
        options: &ICoreWebView2EnvironmentOptions,
        handler: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
    ) -> windows::core::Result<()> {
        use webview2_com::Microsoft::Web::WebView2::Win32::CreateCoreWebView2EnvironmentWithOptions;
        unsafe {
            CreateCoreWebView2EnvironmentWithOptions(
                PCWSTR::null(),
                user_data_folder,
                options,
                handler,
            )
        }
    }

    fn apply_window_icon(hwnd: HWND) {
        let hinst = unsafe {
            windows::Win32::System::LibraryLoader::GetModuleHandleW(None).unwrap_or_default()
        };
        unsafe {
            let big_w = GetSystemMetrics(SM_CXICON);
            let big_h = GetSystemMetrics(SM_CYICON);
            if let Ok(big) = LoadImageW(
                Some(hinst.into()),
                PCWSTR(std::ptr::without_provenance::<u16>(1)),
                IMAGE_ICON,
                big_w,
                big_h,
                LR_SHARED,
            ) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG as usize)),
                    Some(LPARAM(big.0 as isize)),
                );
            }
            let sm_w = GetSystemMetrics(SM_CXSMICON);
            let sm_h = GetSystemMetrics(SM_CYSMICON);
            if let Ok(sm) = LoadImageW(
                Some(hinst.into()),
                PCWSTR(std::ptr::without_provenance::<u16>(1)),
                IMAGE_ICON,
                sm_w,
                sm_h,
                LR_SHARED,
            ) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL as usize)),
                    Some(LPARAM(sm.0 as isize)),
                );
            }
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
            WM_MOVE => {
                if !ptr.is_null() {
                    let state = unsafe { &*ptr };
                    let ctrl = state.controller.borrow().clone();
                    if let Some(ctrl) = ctrl {
                        unsafe {
                            let _ = ctrl.NotifyParentWindowPositionChanged();
                        }
                    }
                }
                LRESULT(0)
            }
            WM_DPICHANGED => {
                let suggested = lparam.0 as *const RECT;
                if !suggested.is_null() {
                    let r = unsafe { &*suggested };
                    unsafe {
                        let _ = SetWindowPos(
                            hwnd,
                            None,
                            r.left,
                            r.top,
                            r.right - r.left,
                            r.bottom - r.top,
                            SWP_NOZORDER | SWP_NOACTIVATE,
                        );
                    }
                }
                LRESULT(0)
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    let state = unsafe { &*ptr };
                    close_controller_and_listener(&state.controller, &state.tokens);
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
            WM_NCDESTROY => {
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn run_modal(
        url: &str,
        data_dir: &Path,
        handle: &CaptchaWindowHandle,
    ) -> CaptchaWindowOutcome {
        let profile_dir = data_dir.join("captcha-webview");
        let browser_pid = Cell::new(0u32);
        let modal_outcome = {
            let com_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if com_hr.is_err() {
                return CaptchaWindowOutcome::Unavailable;
            }
            let _com_guard = ComGuard;

            if fs::create_dir_all(&profile_dir).is_err() {
                return CaptchaWindowOutcome::Unavailable;
            }
            prune_stale_browser_metrics(&profile_dir);

            CLASS_ONCE.call_once(|| {
                let hinst = unsafe {
                    windows::Win32::System::LibraryLoader::GetModuleHandleW(None)
                        .unwrap_or_default()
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
                let atom = unsafe { RegisterClassW(&wc) };
                if atom == 0 && !brush.is_invalid() {
                    unsafe {
                        let _ = DeleteObject(HGDIOBJ(brush.0));
                    }
                }
            });

            let init_dpi = unsafe { GetDpiForSystem() }.max(96);
            let (width, height) = sized_window_rect(init_dpi);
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
                    MODAL_STYLE,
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

            let mon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
            let (mut mon_dpi_x, mut mon_dpi_y) = (init_dpi, init_dpi);
            if unsafe { GetDpiForMonitor(mon, MDT_EFFECTIVE_DPI, &mut mon_dpi_x, &mut mon_dpi_y) }
                .is_ok()
                && mon_dpi_x >= 96
                && mon_dpi_x != init_dpi
            {
                let (mw, mh) = sized_window_rect(mon_dpi_x);
                let mx = if screen_w > mw {
                    (screen_w - mw) / 2
                } else {
                    x
                };
                let my = if screen_h > mh {
                    (screen_h - mh) / 2
                } else {
                    y
                };
                unsafe {
                    let _ = SetWindowPos(hwnd, None, mx, my, mw, mh, SWP_NOZORDER | SWP_NOACTIVATE);
                }
            }

            apply_window_icon(hwnd);
            let dark_mode = BOOL(1);
            let caption_color = COLORREF(0x001D_1614); // #14161D (BGR)
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    (&raw const dark_mode).cast(),
                    std::mem::size_of::<BOOL>() as u32,
                );
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_CAPTION_COLOR,
                    (&raw const caption_color).cast(),
                    std::mem::size_of::<COLORREF>() as u32,
                );
            }

            let controller_slot: Rc<RefCell<Option<ICoreWebView2Controller>>> =
                Rc::new(RefCell::new(None));
            let tokens_slot: Rc<RefCell<EventTokens>> =
                Rc::new(RefCell::new(EventTokens::default()));
            let state_box = Box::new(WindowState {
                controller: Rc::clone(&controller_slot),
                tokens: Rc::clone(&tokens_slot),
                destroyed: Cell::new(false),
            });
            let state_ptr = Box::into_raw(state_box);
            unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
            }
            handle.hwnd.store(hwnd.0 as usize, Ordering::Release);
            let _guard = ModalWindowGuard {
                hwnd,
                state_ptr,
                handle: handle.clone(),
            };

            let outcome = Arc::new(Mutex::new(CaptchaWindowOutcome::ClosedByUser));

            let init_ok = init_webview_controller(
                hwnd,
                url,
                data_dir,
                &profile_dir,
                &controller_slot,
                &tokens_slot,
                &outcome,
                &browser_pid,
            );
            if !init_ok {
                CaptchaWindowOutcome::Unavailable
            } else if handle.is_cancelled() {
                CaptchaWindowOutcome::Cancelled
            } else {
                unsafe {
                    let _ = ShowWindow(hwnd, SW_SHOW);
                    let _ = windows::Win32::Graphics::Gdi::UpdateWindow(hwnd);
                }

                let mut msg = MSG::default();
                while !unsafe { &*state_ptr }.destroyed.get() {
                    if handle.is_cancelled() {
                        break;
                    }
                    while unsafe { PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE) }.as_bool() {
                        if msg.message == windows::Win32::UI::WindowsAndMessaging::WM_QUIT {
                            unsafe { &*state_ptr }.destroyed.set(true);
                            break;
                        }
                        unsafe {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                    if unsafe { &*state_ptr }.destroyed.get() || handle.is_cancelled() {
                        break;
                    }
                    let _ = unsafe {
                        MsgWaitForMultipleObjects(None, false, WAIT_POLL_MS, QS_ALLINPUT)
                    };
                }

                if handle.is_cancelled() {
                    CaptchaWindowOutcome::Cancelled
                } else {
                    outcome.lock().unwrap_or_else(|e| e.into_inner()).clone()
                }
            }
        };

        // Wait for msedgewebview2.exe to release profile locks after COM/HWND teardown.
        let pid = browser_pid.get();
        if pid != 0 {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::Threading::{
                OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
            };
            if let Ok(proc_h) = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
                unsafe {
                    let _ = WaitForSingleObject(proc_h, 2_000);
                    let _ = CloseHandle(proc_h);
                }
            }
        }
        let _ = fs::remove_dir_all(&profile_dir);
        golive_core::settings::trim_process_memory();
        modal_outcome
    }

    fn create_controller(
        environment: &ICoreWebView2Environment,
        hwnd: HWND,
    ) -> Option<ICoreWebView2Controller> {
        use std::sync::mpsc;
        let env_clone = environment.clone();
        let (ctrl_tx, ctrl_rx) = mpsc::channel();
        let ctrl_ok = CreateCoreWebView2ControllerCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| unsafe {
                if let Ok(env10) = env_clone.cast::<ICoreWebView2Environment10>()
                    && let Ok(opts) = env10.CreateCoreWebView2ControllerOptions()
                {
                    let _ = opts.SetIsInPrivateModeEnabled(true);
                    return env10
                        .CreateCoreWebView2ControllerWithOptions(hwnd, &opts, &handler)
                        .map_err(webview2_com::Error::WindowsError);
                }
                env_clone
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
            return None;
        }
        ctrl_rx.recv().ok()
    }

    fn harden_settings(webview: &ICoreWebView2) {
        if let Ok(settings) = unsafe { webview.Settings() } {
            unsafe {
                let _ = settings.SetAreDevToolsEnabled(false);
                let _ = settings.SetIsStatusBarEnabled(false);
                let _ = settings.SetIsZoomControlEnabled(false);
                let _ = settings.SetAreDefaultContextMenusEnabled(false);
                if let Ok(s3) = settings.cast::<ICoreWebView2Settings3>() {
                    let _ = s3.SetAreBrowserAcceleratorKeysEnabled(false);
                }
                if let Ok(s4) = settings.cast::<ICoreWebView2Settings4>() {
                    let _ = s4.SetIsPasswordAutosaveEnabled(false);
                    let _ = s4.SetIsGeneralAutofillEnabled(false);
                }
                if let Ok(s5) = settings.cast::<ICoreWebView2Settings5>() {
                    let _ = s5.SetIsPinchZoomEnabled(false);
                }
                if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
                    let _ = s6.SetIsSwipeNavigationEnabled(false);
                }
                if let Ok(s7) = settings.cast::<ICoreWebView2Settings7>() {
                    let _ = s7.SetHiddenPdfToolbarItems(
                        webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_PDF_TOOLBAR_ITEMS_NONE,
                    );
                }
                if let Ok(s8) = settings.cast::<ICoreWebView2Settings8>() {
                    let _ = s8.SetIsReputationCheckingRequired(false);
                }
            }
        }
        if let Ok(w19) = webview.cast::<ICoreWebView2_19>() {
            unsafe {
                let _ = w19.SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn init_webview_controller(
        hwnd: HWND,
        url: &str,
        data_dir: &Path,
        profile_dir: &Path,
        controller_slot: &Rc<RefCell<Option<ICoreWebView2Controller>>>,
        tokens_slot: &Rc<RefCell<EventTokens>>,
        outcome: &Arc<Mutex<CaptchaWindowOutcome>>,
        browser_pid: &Cell<u32>,
    ) -> bool {
        use std::sync::mpsc;

        let profile_str = profile_dir.to_string_lossy().into_owned();
        let profile_w = to_wide(&profile_str);
        let data_dir_owned = data_dir.to_path_buf();
        let options = build_env_options();

        let (env_tx, env_rx) = mpsc::channel();
        let env_ok = CreateCoreWebView2EnvironmentCompletedHandler::wait_for_async_operation(
            Box::new(move |handler| {
                #[cfg(not(target_env = "msvc"))]
                let res = create_env_with_options(
                    PCWSTR(profile_w.as_ptr()),
                    &data_dir_owned,
                    &options,
                    handler.as_raw(),
                );
                #[cfg(target_env = "msvc")]
                let res = create_env_with_options(
                    PCWSTR(profile_w.as_ptr()),
                    &data_dir_owned,
                    &options,
                    &handler,
                );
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

        let Some(controller) = create_controller(&environment, hwnd) else {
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
        let mut pid = 0u32;
        if unsafe { webview.BrowserProcessId(&mut pid) }.is_ok() {
            browser_pid.set(pid);
        }
        harden_settings(&webview);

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

        let mut msg_token = 0i64;
        if unsafe { webview.add_WebMessageReceived(&msg_handler, &mut msg_token) }.is_err() {
            unsafe {
                let _ = controller.Close();
            }
            return false;
        }

        let nw_handler = NewWindowRequestedEventHandler::create(Box::new(move |sender, args| {
            let Some(args) = args else {
                return Ok(());
            };
            unsafe {
                let _ = args.SetHandled(true);
            }
            let mut uri_pwstr = PWSTR::null();
            if unsafe { args.Uri(&mut uri_pwstr) }.is_ok() {
                let uri = take_pwstr(uri_pwstr);
                if is_allowed_proton_url(&uri)
                    && let Some(wv) = sender
                {
                    let wide = pwstr_from_str(&uri);
                    let _ = unsafe { wv.Navigate(PCWSTR(wide.0)) };
                    let _ = take_pwstr(wide);
                }
            }
            Ok(())
        }));
        let mut nw_token = 0i64;
        let nw_ok = unsafe { webview.add_NewWindowRequested(&nw_handler, &mut nw_token) }.is_ok();

        let pf_outcome = Arc::clone(outcome);
        let pf_handler = ProcessFailedEventHandler::create(Box::new(move |_sender, _args| {
            *pf_outcome.lock().unwrap_or_else(|e| e.into_inner()) =
                CaptchaWindowOutcome::Unavailable;
            let target_hwnd = HWND(hwnd_raw as *mut c_void);
            unsafe {
                let _ = PostMessageW(Some(target_hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
            Ok(())
        }));
        let mut pf_token = 0i64;
        let pf_ok = unsafe { webview.add_ProcessFailed(&pf_handler, &mut pf_token) }.is_ok();

        let url_pwstr = pwstr_from_str(url);
        let nav_res = unsafe { webview.Navigate(PCWSTR(url_pwstr.0)) };
        let _ = take_pwstr(url_pwstr);
        if nav_res.is_err() {
            unsafe {
                let _ = webview.remove_WebMessageReceived(msg_token);
                if nw_ok {
                    let _ = webview.remove_NewWindowRequested(nw_token);
                }
                if pf_ok {
                    let _ = webview.remove_ProcessFailed(pf_token);
                }
                let _ = controller.Close();
            }
            return false;
        }

        *tokens_slot.borrow_mut() = EventTokens {
            webview: Some(webview),
            web_message: Some(msg_token),
            new_window: nw_ok.then_some(nw_token),
            process_failed: pf_ok.then_some(pf_token),
        };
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

        let hv_other = r#"{"Type":"HUMAN_VERIFICATION_SUCCESS","payload":{"token":"alt-1","type":"custom","extra":123}}"#;
        assert_eq!(
            parse_webview_captcha_message(hv_other),
            Some(CaptchaWebMessage::Solved {
                override_token: Some(("alt-1".into(), "custom".into()))
            })
        );

        let pm_captcha = r#"{"type":"pm_captcha","token":"pm-tok-123","height":420}"#;
        assert_eq!(
            parse_webview_captcha_message(pm_captcha),
            Some(CaptchaWebMessage::Solved {
                override_token: Some(("pm-tok-123".into(), "captcha".into()))
            })
        );

        let pm_upper = r#"{"Type":"PM_CAPTCHA","Token":"pm-tok-upper"}"#;
        assert_eq!(
            parse_webview_captcha_message(pm_upper),
            Some(CaptchaWebMessage::Solved {
                override_token: Some(("pm-tok-upper".into(), "captcha".into()))
            })
        );

        let close_msg = r#"{"type":"CLOSE"}"#;
        assert_eq!(
            parse_webview_captcha_message(close_msg),
            Some(CaptchaWebMessage::Closed)
        );

        let resize_msg = r#"{"type":"RESIZE","payload":{"height":500}}"#;
        assert_eq!(parse_webview_captcha_message(resize_msg), None);
        assert_eq!(parse_webview_captcha_message("{bad"), None);
    }

    #[test]
    fn proton_origin_allowlist_accepts_subdomains_and_rejects_spoofs() {
        assert!(is_allowed_proton_url(
            "https://verify.proton.me/?methods=captcha"
        ));
        assert!(is_allowed_proton_url("https://account.protonvpn.com/login"));
        assert!(is_allowed_proton_url("https://proton.me/"));
        assert!(!is_allowed_proton_url("http://verify.proton.me/"));
        assert!(!is_allowed_proton_url("https://evilproton.me/"));
        assert!(!is_allowed_proton_url("https://proton.me@evil.example/"));
        assert!(!is_allowed_proton_url("https://proton.me\\@evil.example/"));
    }
}
