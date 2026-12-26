//! The tray remembers one foreground window, never its title or its contents.
//! Only a right click starts a disposable MTA client. A provider hanging in
//! COM cannot strand a thread or a COM apartment in the desktop client.
use super::*;
use std::cell::Cell;
use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Target(usize, u32);
impl Target {
    unsafe fn of(hwnd: HWND) -> Option<Self> {
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        (pid != 0 && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0)
            .then_some(Self(hwnd as usize, pid))
    }
    unsafe fn supported(self) -> bool {
        let hwnd = self.0 as HWND;
        if Self::of(hwnd) != Some(self) {
            return false;
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, self.1);
        if process.is_null() {
            return false;
        }
        let mut buf = [0u16; 2048];
        let mut n = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buf.as_mut_ptr(), &mut n);
        CloseHandle(process);
        if ok == 0 {
            return false;
        }
        let path = String::from_utf16_lossy(&buf[..n as usize]).to_ascii_lowercase();
        let kind = class(hwnd);
        match path.rsplit('\\').next().unwrap_or("") {
            "firefox.exe" => kind == "MozillaWindowClass",
            "chrome.exe" | "msedge.exe" | "brave.exe" | "opera.exe" => {
                kind.starts_with("Chrome_WidgetWin_")
            }
            "browser.exe" | "yandex.exe" => {
                (kind.starts_with("Chrome_WidgetWin_")
                    || kind.starts_with("Chrome_Yandex_WidgetWin_"))
                    && (!path.ends_with("\\browser.exe") || path.contains("\\yandex"))
            }
            _ => false,
        }
    }
}
unsafe fn class(h: HWND) -> String {
    let mut buf = [0u16; 96];
    let len = GetClassNameW(h, buf.as_mut_ptr(), buf.len() as i32);
    String::from_utf16_lossy(&buf[..len as usize])
}
unsafe fn shell(h: HWND) -> bool {
    matches!(
        class(h).as_str(),
        "Shell_TrayWnd"
            | "Shell_SecondaryTrayWnd"
            | "NotifyIconOverflowWindow"
            | "TopLevelWindowForOverflowXamlIsland"
    )
}
thread_local! {
    static PREVIOUS: Cell<Option<Target>> = const { Cell::new(None) };
    static DOWN: Cell<Option<Target>> = const { Cell::new(None) };
}
unsafe extern "system" fn foreground(
    _: HWINEVENTHOOK,
    _: u32,
    h: HWND,
    _: i32,
    _: i32,
    _: u32,
    _: u32,
) {
    if !shell(h) {
        PREVIOUS.set(Target::of(h));
    }
}
pub(super) struct Foreground(HWINEVENTHOOK);
impl Foreground {
    pub(super) unsafe fn start() -> Self {
        let hook = SetWinEventHook(
            EVENT_SYSTEM_FOREGROUND,
            EVENT_SYSTEM_FOREGROUND,
            null_mut(),
            Some(foreground),
            0,
            0,
            WINEVENT_OUTOFCONTEXT,
        );
        PREVIOUS.set(None);
        if !hook.is_null() {
            foreground(hook, 0, GetForegroundWindow(), 0, 0, 0, 0);
        }
        Self(hook)
    }
}
impl Drop for Foreground {
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                UnhookWinEvent(self.0);
            }
        }
        PREVIOUS.set(None);
        DOWN.set(None);
    }
}
unsafe fn current() -> Option<Target> {
    let h = GetForegroundWindow();
    if shell(h) {
        PREVIOUS.get()
    } else {
        Target::of(h)
    }
}
pub(super) unsafe fn down() {
    DOWN.set(current());
}

pub(super) struct Query {
    target: Target,
    pub point: POINT,
    result: Receiver<Option<String>>,
}
impl Query {
    pub(super) fn begin(ui: Ui, point: POINT, widget: bool) -> Option<Self> {
        let now = unsafe { current() }?;
        let target = if widget { DOWN.take()? } else { now };
        if target != now || !unsafe { target.supported() } {
            return None;
        }
        let result = job(ui, SITE_READY, move || request(target));
        Some(Self {
            target,
            point,
            result,
        })
    }
    pub(super) fn take(&self) -> Option<Option<String>> {
        let host = match self.result.try_recv() {
            Err(TryRecvError::Empty) => return None,
            result => result.ok().flatten(),
        };
        Some(host.filter(|_| unsafe { current() == Some(self.target) && self.target.supported() }))
    }
}

const HELPER: &str = "--read-address-bar";
fn request(target: Target) -> Option<String> {
    use std::io::Read;
    let job = engine::Job::new().ok()?;
    let mut child = Command::new(std::env::current_exe().ok()?)
        .arg(HELPER)
        .arg(target.0.to_string())
        .arg(target.1.to_string())
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if unsafe { AssignProcessToJobObject(job.0, child.as_raw_handle()) } == 0
        || unsafe { WaitForSingleObject(child.as_raw_handle(), 1400) } != WAIT_OBJECT_0
    {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }
    if !child.wait().ok()?.success() {
        return None;
    }
    let mut host = String::new();
    child
        .stdout
        .take()?
        .take(254)
        .read_to_string(&mut host)
        .ok()?;
    crate::policy::browser_host(&host).filter(|v| v == &host)
}
pub(super) fn helper() -> bool {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(HELPER)) {
        return false;
    }
    let mut read = || -> Option<String> {
        let t = Target(
            args.next()?.to_str()?.parse().ok()?,
            args.next()?.to_str()?.parse().ok()?,
        );
        unsafe {
            use windows::Win32::System::Com::*;
            if !t.supported() {
                return None;
            }
            CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
            let host = address(t);
            CoUninitialize();
            host
        }
    };
    if let Some(host) = read() {
        let _ = std::io::stdout().write_all(host.as_bytes());
    }
    true
}

fn address_control(id: &str, cls: &str, label: &str, toolbar: bool) -> bool {
    matches!(
        id,
        "urlbar-input" | "addressEditBox" | "view_omnibox" | "address-field" | "urlbar"
    ) || matches!(
        cls,
        "Chrome_OmniboxView" | "OmniboxViewViews" | "AddressEdit"
    ) || (toolbar
        && matches!(
            label,
            "Address and search bar"
                | "Address bar"
                | "Search or enter address"
                | "Address and search field"
                | "Адресная строка"
                | "Адресная строка и строка поиска"
                | "Адресная строка и\u{00a0}строка поиска"
                | "Адресная строка и поиск"
                | "Строка адреса и поиска"
                | "Search or enter web address"
                | "Умная строка"
                | "Строка поиска и адреса"
        ))
}
unsafe fn address(target: Target) -> Option<String> {
    use windows::Win32::{System::Com::*, UI::Accessibility::*};
    let uia: IUIAutomation2 = CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).ok()?;
    // Some UIA implementations omit the per-call timeout setters. The
    // supervising process enforces the hard deadline independently.
    let _ = uia.SetConnectionTimeout(500);
    let _ = uia.SetTransactionTimeout(500);
    let root = uia
        .ElementFromHandle(windows::Win32::Foundation::HWND(target.0 as _))
        .ok()?;
    let condition = uia.CreateTrueCondition().ok()?;
    let cache = uia.CreateCacheRequest().ok()?;
    cache.AddProperty(UIA_ControlTypePropertyId).ok()?;
    cache.AddProperty(UIA_IsOffscreenPropertyId).ok()?;
    let mut queue = std::collections::VecDeque::from([(root, false, 0)]);
    let mut budget = 220;
    while let Some((parent, toolbar, level)) = queue.pop_front() {
        let children = parent
            .FindAllBuildCache(TreeScope_Children, &condition, &cache)
            .ok()?;
        let count = children.Length().ok()?;
        for i in 0..count {
            budget -= 1;
            if budget < 0 {
                return None;
            }
            let el = children.GetElement(i).ok()?;
            let kind = el.CachedControlType().ok()?;
            if el.CachedIsOffscreen().ok()?.as_bool() {
                continue;
            }
            if kind == UIA_EditControlTypeId {
                let id = el.CurrentAutomationId().ok()?.to_string();
                let cls = el.CurrentClassName().ok()?.to_string();
                if !address_control(&id, &cls, &el.CurrentName().ok()?.to_string(), toolbar) {
                    continue;
                }
                // Text being edited is not proof of a committed navigation.
                if el.CurrentHasKeyboardFocus().ok()?.as_bool()
                    || el.CurrentIsPassword().ok()?.as_bool()
                {
                    return None;
                }
                let value = match el
                    .GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                {
                    Ok(pattern) => pattern.CurrentValue().ok()?,
                    Err(_) => {
                        let property = el.GetCurrentPropertyValue(UIA_ValueValuePropertyId).ok()?;
                        windows::core::BSTR::try_from(&property).ok()?
                    }
                };
                if value.len() > 32768 || !target.supported() {
                    return None;
                }
                return crate::policy::browser_host(&String::from_utf16(&value).ok()?);
            }
            // Never descend into page content, tab lists, popup menus or history.
            if level < 14
                && ([
                    UIA_ToolBarControlTypeId,
                    UIA_PaneControlTypeId,
                    UIA_GroupControlTypeId,
                    UIA_CustomControlTypeId,
                    UIA_ComboBoxControlTypeId,
                    UIA_WindowControlTypeId,
                ]
                .contains(&kind)
                    || (kind == UIA_TextControlTypeId
                        && el
                            .CurrentClassName()
                            .is_ok_and(|cls| cls == "SmartboxButtonView")))
            {
                let bar = toolbar || kind == UIA_ToolBarControlTypeId;
                if bar {
                    queue.push_front((el, bar, level + 1));
                } else {
                    queue.push_back((el, bar, level + 1));
                }
            }
        }
    }
    None
}
