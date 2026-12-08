// SPDX-License-Identifier: GPL-3.0-or-later

//! The work area of the active monitor and the window with the keyboard, from Win32.

#![allow(unsafe_code)]

use std::mem;

use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint,
    MonitorFromWindow,
};
use windows_sys::Win32::System::Console::{AttachConsole, FreeConsole, GetConsoleWindow};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBD_EVENT_FLAGS, KEYBDINPUT, KEYEVENTF_KEYUP,
    SendInput, VK_MENU,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GA_ROOTOWNER, GetAncestor, GetClassNameW, GetCursorPos, GetForegroundWindow,
    GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow,
};
use windows_sys::core::BOOL;

use super::WorkArea;

/// Dots per inch at a scale of 100 %.
const BASE_DPI: f32 = 96.0;

/// Window class of a console. A program that sits in one is reported as its owner, but it
/// is not a window the program drew.
const CONSOLE_WINDOW_CLASS: &str = "ConsoleWindowClass";

pub(super) fn foreground_process_id() -> Option<u32> {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if foreground.is_null() {
        return None;
    }
    process_of(foreground)
}

pub(super) fn console_is_in_front(process: u32) -> bool {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if foreground.is_null() {
        return false;
    }
    console_window_of(process).is_some_and(|console| root_owner(console) == root_owner(foreground))
}

/// Undoes [`AttachConsole`] when it goes out of scope, on every path.
struct AttachedConsole;

impl Drop for AttachedConsole {
    fn drop(&mut self) {
        // SAFETY: the value exists only after a successful `AttachConsole`, so this process
        // has a console to leave.
        unsafe { FreeConsole() };
    }
}

/// The window of the console `process` is attached to, read by attaching to that console
/// for the moment it takes to ask.
///
/// For a console that Windows Terminal hosts this is the hidden pseudo-console window, which
/// the terminal owns by its own window: that is the link from a shell to the terminal that
/// `ssh` → `cmd.exe` → `explorer.exe` lacks in the chain of parents. `None` when the process
/// has no console, is gone, or when this process already has a console (a process attaches
/// to one at a time; the dialog is built without a console in release).
fn console_window_of(process: u32) -> Option<HWND> {
    // SAFETY: the call takes a process id and fails cleanly for one that has no console.
    if unsafe { AttachConsole(process) } == 0 {
        return None;
    }
    let _attached = AttachedConsole;
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let console = unsafe { GetConsoleWindow() };
    (!console.is_null()).then_some(console)
}

/// The window that owns `window` through any number of owner links, or `window` itself.
fn root_owner(window: HWND) -> HWND {
    // SAFETY: `window` came from the system; one that closed meanwhile makes the call return
    // null, which compares unequal to every live window.
    unsafe { GetAncestor(window, GA_ROOTOWNER) }
}

pub(super) fn take_keyboard() -> bool {
    let Some(window) = own_visible_window() else {
        return false;
    };
    if is_in_front(window) {
        return true;
    }
    // The system lets a process set the foreground window when it received the last input
    // event. An input event that moves nothing and presses nothing satisfies that without
    // the user or any program noticing it.
    // SAFETY: an all-zero INPUT is a valid value of this plain C struct.
    let mut nothing: INPUT = unsafe { mem::zeroed() };
    nothing.r#type = INPUT_MOUSE;
    send(&[nothing]);
    if set_in_front(window) {
        return true;
    }
    // When that is not enough, a tap of the Alt key is what the system documents as lifting
    // its lock on the foreground window. The program in front sees the tap, which at worst
    // highlights its menu bar for the moment before the dialog covers it.
    send(&[alt_key(0), alt_key(KEYEVENTF_KEYUP)]);
    set_in_front(window)
}

/// Asks for `window` to be the foreground window and reports whether it now is. The
/// system's own answer is not used: it says "done" when it only flashed the taskbar.
fn set_in_front(window: HWND) -> bool {
    // SAFETY: `window` is a handle `EnumWindows` reported; one that closed meanwhile makes
    // the call fail.
    unsafe { SetForegroundWindow(window) };
    is_in_front(window)
}

fn is_in_front(window: HWND) -> bool {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    unsafe { GetForegroundWindow() == window }
}

fn send(inputs: &[INPUT]) {
    let (Ok(count), Ok(size)) = (u32::try_from(inputs.len()), i32::try_from(size_of::<INPUT>()))
    else {
        return;
    };
    // SAFETY: `inputs` is `count` readable INPUT values of the size given.
    unsafe { SendInput(count, inputs.as_ptr(), size) };
}

/// The Alt key going down, or up with `KEYEVENTF_KEYUP`.
fn alt_key(flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT { wVk: VK_MENU, wScan: 0, dwFlags: flags, time: 0, dwExtraInfo: 0 },
        },
    }
}

fn process_of(window: HWND) -> Option<u32> {
    let mut process = 0_u32;
    // SAFETY: `window` came from the system and `process` is a writable u32.
    unsafe { GetWindowThreadProcessId(window, &raw mut process) };
    (process != 0).then_some(process)
}

/// What [`visit_window`] looks for and where it leaves what it found.
struct WindowSearch {
    process: u32,
    found: HWND,
}

/// The first visible top-level window this process drew.
fn own_visible_window() -> Option<HWND> {
    // SAFETY: the call takes no arguments.
    let process = unsafe { GetCurrentProcessId() };
    let mut search = WindowSearch { process, found: std::ptr::null_mut() };
    // SAFETY: `visit_window` matches the callback signature, and `search` outlives the
    // call, which is the only time the callback runs.
    unsafe { EnumWindows(Some(visit_window), &raw mut search as LPARAM) };
    (!search.found.is_null()).then_some(search.found)
}

/// `EnumWindows` callback: stops at the first visible window of the searched process that
/// is not a console.
unsafe extern "system" fn visit_window(window: HWND, parameter: LPARAM) -> BOOL {
    // SAFETY: `parameter` is the `WindowSearch` that `own_visible_window` passed, alive and
    // not otherwise accessed for the duration of `EnumWindows`.
    let search = unsafe { &mut *(parameter as *mut WindowSearch) };
    // SAFETY: `window` is a live handle for the duration of the callback.
    let visible = unsafe { IsWindowVisible(window) } != 0;
    if !visible || process_of(window) != Some(search.process) || is_console(window) {
        return 1;
    }
    search.found = window;
    0
}

fn is_console(window: HWND) -> bool {
    let mut class = [0_u16; 64];
    let Ok(capacity) = i32::try_from(class.len()) else {
        return false;
    };
    // SAFETY: `class` is writable for `capacity` code units.
    let length = unsafe { GetClassNameW(window, class.as_mut_ptr(), capacity) };
    let name = usize::try_from(length).ok().and_then(|length| class.get(..length));
    name.is_some_and(|name| String::from_utf16_lossy(name) == CONSOLE_WINDOW_CLASS)
}

pub(super) fn active_work_area() -> Option<WorkArea> {
    let monitor = active_monitor();
    if monitor.is_null() {
        return None;
    }
    // SAFETY: an all-zero MONITORINFO is a valid value of this plain C struct.
    let mut info: MONITORINFO = unsafe { mem::zeroed() };
    info.cbSize = u32::try_from(size_of::<MONITORINFO>()).ok()?;
    // SAFETY: `monitor` is a handle the system just returned, and `info` is a writable
    // MONITORINFO whose `cbSize` says so.
    if unsafe { GetMonitorInfoW(monitor, &raw mut info) } == 0 {
        return None;
    }
    let work = info.rcWork;
    Some(WorkArea {
        x: work.left,
        y: work.top,
        width: u32::try_from(work.right.checked_sub(work.left)?).ok()?,
        height: u32::try_from(work.bottom.checked_sub(work.top)?).ok()?,
        scale: scale_of(monitor),
    })
}

/// The monitor of the window with the keyboard, or of the pointer when no window has it.
/// Either lookup falls back to the primary monitor.
fn active_monitor() -> HMONITOR {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if !foreground.is_null() {
        // SAFETY: the handle came from the system; a window that closed meanwhile only
        // makes the call fall back to the primary monitor.
        return unsafe { MonitorFromWindow(foreground, MONITOR_DEFAULTTOPRIMARY) };
    }
    let mut pointer = POINT { x: 0, y: 0 };
    // SAFETY: `pointer` is a writable POINT. On failure it stays at the origin, which is on
    // the primary monitor.
    unsafe { GetCursorPos(&raw mut pointer) };
    // SAFETY: the call takes the point by value.
    unsafe { MonitorFromPoint(pointer, MONITOR_DEFAULTTOPRIMARY) }
}

fn scale_of(monitor: HMONITOR) -> f32 {
    let mut horizontal = 0_u32;
    let mut vertical = 0_u32;
    // SAFETY: `monitor` is a live monitor handle and both out-pointers are writable.
    let result = unsafe {
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &raw mut horizontal, &raw mut vertical)
    };
    if result < 0 || horizontal == 0 {
        return 1.0;
    }
    #[expect(clippy::cast_precision_loss, reason = "a DPI value is a small integer")]
    let scale = horizontal as f32 / BASE_DPI;
    scale
}
