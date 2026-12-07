// SPDX-License-Identifier: GPL-3.0-or-later

//! The work area of the active monitor, from the Win32 monitor functions.

#![allow(unsafe_code)]

use std::mem;

use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, HMONITOR, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint,
    MonitorFromWindow,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::WindowsAndMessaging::{GetCursorPos, GetForegroundWindow};

use super::WorkArea;

/// Dots per inch at a scale of 100 %.
const BASE_DPI: f32 = 96.0;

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
