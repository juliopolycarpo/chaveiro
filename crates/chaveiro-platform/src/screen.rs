// SPDX-License-Identifier: GPL-3.0-or-later

//! Where on the screen a dialog belongs.
//!
//! A dialog that asks about something the user just did should open where the user is
//! looking: on the monitor that shows the window with the keyboard, in the middle. Windows
//! leaves that to the program; Wayland and most X11 window managers place new windows
//! themselves, so there [`active_work_area`] has nothing to say.

#[cfg(windows)]
mod windows;

/// The part of one monitor that windows may cover, in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WorkArea {
    /// Left edge, in desktop coordinates.
    pub x: i32,
    /// Top edge, in desktop coordinates.
    pub y: i32,
    /// Width in physical pixels.
    pub width: u32,
    /// Height in physical pixels.
    pub height: u32,
    /// Physical pixels per logical pixel on this monitor, such as `1.5` at 150 %.
    pub scale: f32,
}

impl WorkArea {
    /// The top-left corner, in desktop coordinates, that centers a dialog of the given
    /// logical size horizontally and puts it a little above the middle vertically, where
    /// the eye rests. A dialog larger than the area is aligned with its top-left corner.
    #[must_use]
    pub fn dialog_position(&self, logical_width: f32, logical_height: f32) -> (i32, i32) {
        let free_width = self.width as f32 - logical_width * self.scale;
        let free_height = self.height as f32 - logical_height * self.scale;
        // Two fifths of the free height above the dialog, three fifths below.
        let left = (free_width / 2.0).max(0.0);
        let top = (free_height * 0.4).max(0.0);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "offsets inside one monitor are far below i32::MAX"
        )]
        (self.x.saturating_add(left.round() as i32), self.y.saturating_add(top.round() as i32))
    }

    /// The height of the area in logical pixels, the unit a dialog is laid out in.
    #[must_use]
    pub fn logical_height(&self) -> f32 {
        self.height as f32 / self.scale
    }
}

/// The work area of the monitor the user is working on: the one showing the window that
/// has the keyboard, or else the one under the pointer.
///
/// `None` on systems where the window system places new windows itself, and when the
/// monitor cannot be queried.
#[must_use]
pub fn active_work_area() -> Option<WorkArea> {
    #[cfg(windows)]
    {
        windows::active_work_area()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// The process that owns the window with the keyboard.
///
/// A dialog uses it to tell a request the user is waiting for, made by the program in front
/// or one it started, from a request out of the background. `None` when no window has the
/// keyboard, and on systems that do not tell.
#[must_use]
pub fn foreground_process_id() -> Option<u32> {
    #[cfg(windows)]
    {
        windows::foreground_process_id()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// True when the console `process` is attached to is shown in the window in front: a classic
/// console window, or the window of the terminal that hosts it.
///
/// A console program started from Explorer, Run or a shortcut while Windows Terminal is the
/// default terminal has no terminal among its parents (`ssh` → `cmd.exe` → `explorer.exe`),
/// yet the user is typing in that terminal's window. `false` when `process` has no console,
/// is gone, or on systems without consoles in windows.
#[must_use]
pub fn console_is_in_front(process: u32) -> bool {
    #[cfg(windows)]
    {
        windows::console_is_in_front(process)
    }
    #[cfg(not(windows))]
    {
        let _ = process;
        false
    }
}

/// Gives the keyboard to the window this process has on screen, and reports whether it now
/// has it.
///
/// Windows hands the keyboard to a new window only when the process in front started the
/// program that opens it. A dialog opened by a daemon never qualifies, so it would show on
/// top and leave the keys going to the window underneath. This asks for the keyboard the
/// way the system accepts from any process: one empty mouse event, which moves nothing and
/// presses nothing, makes this process the one that received the last input, and
/// `SetForegroundWindow` then succeeds ([Microsoft lists that condition][rules]). No key is
/// pressed. Call it only for a request the user is waiting for, because it takes the
/// keyboard from whatever they are typing in.
///
/// [rules]: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setforegroundwindow#remarks
///
/// Elsewhere it does nothing and returns `false`: the window system decides.
#[must_use]
pub fn take_keyboard() -> bool {
    #[cfg(windows)]
    {
        windows::take_keyboard()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreground_process_is_a_real_process_when_there_is_one() {
        // Whether a window has the keyboard depends on the desktop; a process id never is 0.
        assert_ne!(foreground_process_id(), Some(0));
    }

    #[test]
    fn process_that_does_not_exist_has_no_console_in_front() {
        // u32::MAX is no process id: there is no console to attach to, desktop or not.
        assert!(!console_is_in_front(u32::MAX));
    }

    #[test]
    fn process_without_a_window_cannot_take_the_keyboard() {
        // The test runner has no window of its own; a console it may sit in is not one.
        assert!(!take_keyboard());
    }

    const FULL_HD: WorkArea = WorkArea { x: 0, y: 0, width: 1920, height: 1032, scale: 1.0 };

    #[test]
    fn dialog_is_centered_across_and_sits_above_the_middle() {
        // 1460 px free across, 632 px free down: half of one, two fifths of the other.
        assert_eq!(FULL_HD.dialog_position(460.0, 400.0), (730, 253));
    }

    #[test]
    fn position_accounts_for_the_scale_and_the_origin_of_the_monitor() {
        // A second monitor to the left of the primary one, at 150 %.
        let scaled = WorkArea { x: -2560, y: 120, width: 2560, height: 1400, scale: 1.5 };

        // The dialog covers 690 x 600 physical pixels there.
        assert_eq!(scaled.dialog_position(460.0, 400.0), (-2560 + 935, 120 + 320));
    }

    #[test]
    fn logical_height_divides_out_the_scale() {
        let scaled = WorkArea { x: 0, y: 0, width: 2560, height: 1400, scale: 1.75 };
        assert!(
            (scaled.logical_height() - 800.0).abs() < 0.001,
            "(1400 px at 175 %): expected 800 logical px | received: {}",
            scaled.logical_height()
        );
    }

    #[test]
    fn dialog_larger_than_the_area_starts_at_its_corner() {
        let small = WorkArea { x: 10, y: 20, width: 320, height: 240, scale: 2.0 };

        assert_eq!(small.dialog_position(460.0, 400.0), (10, 20));
    }

    #[cfg(windows)]
    #[test]
    fn windows_reports_a_work_area_with_a_plausible_size_and_scale() {
        let area = active_work_area();

        let plausible = area.is_some_and(|area| {
            area.width >= 320 && area.height >= 200 && (1.0..=8.0).contains(&area.scale)
        });
        assert!(
            plausible,
            "(work area): expected at least 320x200 at a scale of 1 to 8 | received: {area:?}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_leave_placement_to_the_window_system() {
        assert_eq!(active_work_area(), None);
    }
}
