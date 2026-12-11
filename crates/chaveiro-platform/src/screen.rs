// SPDX-License-Identifier: GPL-3.0-or-later

//! Where on the screen a dialog belongs.
//!
//! A dialog that asks about something the user just did should open where the user is
//! looking: on the monitor that shows the window with the keyboard, in the middle. Windows
//! leaves that to the program; Wayland and most X11 window managers place new windows
//! themselves, so there [`active_work_area`] has nothing to say.

#[cfg(windows)]
mod windows;
// Converts a Win32 `RECT` into a `ScreenRect` (or none for an empty or inverted one). Shared
// with `hello::windows`, which reads the Windows Hello prompt's window rectangle; nothing
// else outside this module needs it, hence the crate-only visibility.
#[cfg(windows)]
pub(crate) use windows::rect_of;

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

    /// The top-left corner, in desktop coordinates, of a banner of the given logical width:
    /// centered across the area, [`BANNER_TOP_GAP`] below its top edge. The area excludes a
    /// taskbar docked at the top, so the banner sits under it rather than behind it. A banner
    /// wider than the area is aligned with its left edge.
    #[must_use]
    pub fn banner_position(&self, logical_width: f32) -> (i32, i32) {
        let free_width = self.width as f32 - logical_width * self.scale;
        let left = (free_width / 2.0).max(0.0);
        let top = BANNER_TOP_GAP * self.scale;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "offsets inside one monitor are far below i32::MAX"
        )]
        (self.x.saturating_add(left.round() as i32), self.y.saturating_add(top.round() as i32))
    }

    /// The width of the area in logical pixels, the unit a dialog is laid out in.
    #[must_use]
    pub fn logical_width(&self) -> f32 {
        self.width as f32 / self.scale
    }

    /// Where a banner of the given logical size goes so that it does not cover `prompt`, the
    /// window it labels. Windows centers the prompt on the dialog's place, which is often
    /// the middle of the screen, so the usual answer is [`WorkArea::banner_position`], the
    /// top of the area, clear above it. A prompt that reaches up to the banner's place gets
    /// the banner just below it, if that fits in the area. When neither is clear (a prompt
    /// that fills the screen), the banner stays at the top and [`BannerPlace::clear`] is
    /// false, for the caller to say so.
    #[must_use]
    pub fn banner_place(
        &self,
        logical_width: f32,
        logical_height: f32,
        prompt: Option<&ScreenRect>,
    ) -> BannerPlace {
        let (x, top) = self.banner_position(logical_width);
        let Some(prompt) = prompt else { return BannerPlace { x, y: top, clear: true } };
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "a banner is a few hundred pixels"
        )]
        let (width, height, gap) = (
            (logical_width * self.scale).round() as u32,
            (logical_height * self.scale).round() as u32,
            (BANNER_TOP_GAP * self.scale).round() as i32,
        );
        // The banner with a margin of the gap all round: a prompt that only touches it
        // would still look stacked on it.
        let is_clear = |y: i32| {
            let margin = u32::try_from(gap).unwrap_or(0);
            let padded = ScreenRect {
                x: x.saturating_sub(gap),
                y: y.saturating_sub(gap),
                width: width.saturating_add(margin * 2),
                height: height.saturating_add(margin * 2),
            };
            padded.overlap_area(prompt) == 0
        };
        if is_clear(top) {
            return BannerPlace { x, y: top, clear: true };
        }
        let below = i32::try_from(i64::from(prompt.y) + i64::from(prompt.height))
            .unwrap_or(i32::MAX)
            .saturating_add(gap);
        let area_bottom = i64::from(self.y) + i64::from(self.height);
        let fits = i64::from(below) + i64::from(height) <= area_bottom;
        if fits && is_clear(below) {
            return BannerPlace { x, y: below, clear: true };
        }
        BannerPlace { x, y: top, clear: false }
    }
}

/// Where [`WorkArea::banner_place`] puts a banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BannerPlace {
    /// Left edge, in desktop coordinates.
    pub x: i32,
    /// Top edge, in desktop coordinates.
    pub y: i32,
    /// False when the banner covers the prompt for lack of a place that does not.
    pub clear: bool,
}

/// How far a banner sits below the top edge of the work area, in logical pixels: enough that
/// it does not touch the edge of the screen or the taskbar. It is also the margin the banner
/// keeps from a prompt.
pub const BANNER_TOP_GAP: f32 = 8.0;

/// A rectangle on the desktop, in physical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenRect {
    /// Left edge, in desktop coordinates.
    pub x: i32,
    /// Top edge, in desktop coordinates.
    pub y: i32,
    /// Width in physical pixels.
    pub width: u32,
    /// Height in physical pixels.
    pub height: u32,
}

impl ScreenRect {
    /// The pixel in the middle of the rectangle. Computed in `i64`, so a window at the far
    /// edge of a large desktop cannot overflow.
    fn center(&self) -> (i64, i64) {
        (
            i64::from(self.x) + i64::from(self.width) / 2,
            i64::from(self.y) + i64::from(self.height) / 2,
        )
    }

    fn contains(&self, (x, y): (i64, i64)) -> bool {
        let (left, top) = (i64::from(self.x), i64::from(self.y));
        x >= left
            && y >= top
            && x < left + i64::from(self.width)
            && y < top + i64::from(self.height)
    }

    /// The area `self` and `other` share, in square pixels.
    fn overlap_area(&self, other: &Self) -> u64 {
        let span = |start: i32, length: u32, other_start: i32, other_length: u32| {
            let end = i64::from(start) + i64::from(length);
            let other_end = i64::from(other_start) + i64::from(other_length);
            u64::try_from(end.min(other_end) - i64::from(start.max(other_start))).unwrap_or(0)
        };
        span(self.x, self.width, other.x, other.width)
            * span(self.y, self.height, other.y, other.height)
    }
}

/// One monitor: the whole of it, and the part of it that windows may cover.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Monitor {
    /// Everything the monitor shows, taskbar included.
    pub bounds: ScreenRect,
    /// What a taskbar leaves, with the monitor's scale.
    pub work: WorkArea,
    /// True for the monitor that holds the origin of the desktop.
    pub primary: bool,
}

/// The monitors the desktop spans, in the order the system lists them. Empty on systems that
/// do not say where the monitors are, and when they cannot be queried.
#[must_use]
pub fn monitors() -> Vec<Monitor> {
    #[cfg(windows)]
    {
        windows::monitors()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// The monitor a window belongs on, given where it is: `places` lists the rectangles to try,
/// most telling first (the Windows Hello prompt, then the dialog itself).
///
/// The first place whose center lies on a monitor decides. A place that straddles two
/// monitors with its center in a gap between them falls to the monitor it overlaps most.
/// Without any overlap, which a window on a monitor that was just unplugged can have, the
/// primary monitor, or else the first one listed. `None` for no monitors.
#[must_use]
pub fn monitor_for<'a>(monitors: &'a [Monitor], places: &[ScreenRect]) -> Option<&'a Monitor> {
    let by_center = places.iter().find_map(|place| {
        let center = place.center();
        monitors.iter().find(|monitor| monitor.bounds.contains(center))
    });
    let by_overlap = || {
        places
            .iter()
            .filter_map(|place| {
                // Reversed because `max_by_key` keeps the last of equal areas: a tie goes to
                // the monitor listed first.
                monitors
                    .iter()
                    .rev()
                    .map(|monitor| (monitor, monitor.bounds.overlap_area(place)))
                    .filter(|&(_, area)| area > 0)
                    .max_by_key(|&(_, area)| area)
            })
            .map(|(monitor, _)| monitor)
            .next()
    };
    by_center
        .or_else(by_overlap)
        .or_else(|| monitors.iter().find(|monitor| monitor.primary))
        .or_else(|| monitors.first())
}

/// Marks the window `window` (an `HWND`) so that neither a click nor the system makes it the
/// active window, or clears the mark, and keeps it on top without activating it. Returns
/// whether the window now has the state asked for; `false` when it has no such handle, and
/// elsewhere than Windows.
///
/// A banner uses it so it never takes the keyboard from the Windows Hello prompt it labels.
/// A click on a marked window still reaches the program, so its buttons work.
#[must_use]
pub fn set_no_activate(window: u64, no_activate: bool) -> bool {
    #[cfg(windows)]
    {
        windows::set_no_activate(window, no_activate)
    }
    #[cfg(not(windows))]
    {
        let _ = (window, no_activate);
        false
    }
}

/// True when the window this process has on screen is the one with the keyboard.
#[must_use]
pub fn has_keyboard() -> bool {
    #[cfg(windows)]
    {
        windows::has_keyboard()
    }
    #[cfg(not(windows))]
    {
        false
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

    /// A monitor of `width` x `height` at (`x`, `y`) whose work area starts `taskbar_top`
    /// pixels down, as with a taskbar docked at the top.
    fn fake_monitor(
        (x, y): (i32, i32),
        (width, height): (u32, u32),
        taskbar_top: u32,
        scale: f32,
        primary: bool,
    ) -> Monitor {
        Monitor {
            bounds: ScreenRect { x, y, width, height },
            work: WorkArea {
                x,
                y: y + i32::try_from(taskbar_top).unwrap(),
                width,
                height: height - taskbar_top,
                scale,
            },
            primary,
        }
    }

    fn rect(x: i32, y: i32, width: u32, height: u32) -> ScreenRect {
        ScreenRect { x, y, width, height }
    }

    /// Three monitors as a desk may have them: one to the left of the primary (so its
    /// origin is negative), the primary, and one to its right with a taskbar at the top.
    fn three_monitors() -> [Monitor; 3] {
        [
            fake_monitor((0, 0), (1920, 1080), 0, 1.0, true),
            fake_monitor((-2560, -200), (2560, 1440), 0, 1.5, false),
            fake_monitor((1920, 0), (1920, 1080), 48, 1.25, false),
        ]
    }

    #[test]
    fn the_prompts_monitor_wins_over_the_dialogs() {
        let monitors = three_monitors();
        let prompt = rect(700, 300, 400, 350);
        let dialog = rect(2500, 300, 460, 400);
        let chosen = monitor_for(&monitors, &[prompt, dialog]);
        assert_eq!(chosen, Some(&monitors[0]), "(prompt on the primary, dialog on the right)");
    }

    #[test]
    fn the_dialogs_monitor_is_used_while_no_prompt_is_on_screen() {
        let monitors = three_monitors();
        let dialog = rect(2500, 300, 460, 400);
        let chosen = monitor_for(&monitors, &[dialog]);
        assert_eq!(chosen, Some(&monitors[2]), "(no prompt, dialog on the right monitor)");
    }

    #[test]
    fn a_monitor_left_of_the_primary_has_a_negative_origin() {
        let monitors = three_monitors();
        let left = rect(-1500, 100, 460, 400);
        let chosen = monitor_for(&monitors, &[left]).expect("a monitor holds the window");
        assert_eq!(chosen.bounds.x, -2560, "(window at x = -1500): expected the left monitor");
        // 2560 px wide at 150 %: a 700 px banner takes 1050 px, 755 px free on each side.
        assert_eq!(
            chosen.work.banner_position(700.0),
            (-2560 + 755, -200 + 12),
            "(banner on the left monitor): expected (x, y) of its top-left corner"
        );
    }

    #[test]
    fn a_banner_sits_under_a_taskbar_at_the_top_not_behind_it() {
        let monitor = fake_monitor((1920, 0), (1920, 1080), 48, 1.25, false);
        // 1920 px at 125 %: a 640 px banner takes 800 px, 560 px free on each side. The taskbar
        // takes the first 48 px; 8 logical px more is 10 physical ones.
        assert_eq!(
            monitor.work.banner_position(640.0),
            (1920 + 560, 48 + 10),
            "(taskbar at the top): expected the banner below the taskbar"
        );
        let bottom_taskbar = fake_monitor((0, 0), (1920, 1080), 0, 1.0, true);
        assert_eq!(
            bottom_taskbar.work.banner_position(640.0),
            (640, 8),
            "(no taskbar at the top): expected the banner 8 px below the edge"
        );
    }

    #[test]
    fn a_banner_wider_than_the_area_starts_at_its_left_edge() {
        let narrow = fake_monitor((-1000, 40), (800, 600), 0, 1.0, false);
        assert_eq!(narrow.work.banner_position(900.0), (-1000, 48));
    }

    fn place_of(monitor: &Monitor, prompt: Option<ScreenRect>) -> BannerPlace {
        monitor.work.banner_place(700.0, 48.0, prompt.as_ref())
    }

    #[test]
    fn a_banner_stays_at_the_top_when_the_prompt_leaves_room_above_it() {
        let monitor = fake_monitor((0, 0), (1920, 1080), 0, 1.0, true);
        let centered = rect(660, 300, 600, 400);
        assert_eq!(
            place_of(&monitor, Some(centered)),
            BannerPlace { x: 610, y: 8, clear: true },
            "(prompt centered, room above): expected the top of the area"
        );
        assert_eq!(
            place_of(&monitor, None),
            BannerPlace { x: 610, y: 8, clear: true },
            "(no prompt): expected the top of the area"
        );
        // The strip and its 8 px margin end at y 64: a prompt at 64 is clear, one at 63 is not.
        assert!(place_of(&monitor, Some(rect(660, 64, 600, 400))).clear);
        assert_eq!(
            place_of(&monitor, Some(rect(660, 63, 600, 400))),
            BannerPlace { x: 610, y: 471, clear: true },
            "(prompt 1 px inside the margin): expected the banner below it"
        );
    }

    #[test]
    fn a_banner_goes_below_a_prompt_that_leaves_no_room_above() {
        let monitor = fake_monitor((0, 0), (1920, 1080), 0, 1.0, true);
        let high = rect(660, 30, 600, 400);
        assert_eq!(
            place_of(&monitor, Some(high)),
            BannerPlace { x: 610, y: 438, clear: true },
            "(prompt from y 30 to 430): expected the banner 8 px under its bottom edge"
        );
    }

    #[test]
    fn a_prompt_beside_the_banner_does_not_move_it() {
        let monitor = fake_monitor((0, 0), (1920, 1080), 0, 1.0, true);
        let left = rect(0, 0, 300, 1080);
        assert_eq!(
            place_of(&monitor, Some(left)),
            BannerPlace { x: 610, y: 8, clear: true },
            "(prompt in the left strip of the screen): expected the top, clear of it"
        );
    }

    #[test]
    fn a_banner_covers_a_prompt_that_fills_the_screen_and_says_so() {
        let monitor = fake_monitor((0, 0), (1920, 1080), 0, 1.0, true);
        assert_eq!(
            place_of(&monitor, Some(rect(0, 0, 1920, 1080))),
            BannerPlace { x: 610, y: 8, clear: false },
            "(full-screen prompt): expected the top of the area, not clear"
        );
        // Below it there is no room either: it reaches the bottom of the area.
        assert_eq!(
            place_of(&monitor, Some(rect(660, 30, 600, 1040))),
            BannerPlace { x: 610, y: 8, clear: false },
            "(prompt from y 30 to 1070 in a 1080 px area): expected the top, not clear"
        );
    }

    #[test]
    fn the_clear_place_counts_the_scale_and_the_origin_of_the_monitor() {
        // 150 %: the banner is 1050 x 72 px with a 12 px margin, on a monitor whose origin is
        // negative.
        let monitor = fake_monitor((-2560, -200), (2560, 1440), 0, 1.5, false);
        assert_eq!(
            place_of(&monitor, Some(rect(-1800, -120, 900, 600))),
            BannerPlace { x: -1805, y: 492, clear: true },
            "(prompt reaching the banner at 150 %): expected the banner under it"
        );
        assert_eq!(
            place_of(&monitor, Some(rect(-1800, 100, 900, 600))),
            BannerPlace { x: -1805, y: -188, clear: true },
            "(prompt with room above at 150 %): expected the top of the area"
        );
    }

    #[test]
    fn the_logical_width_divides_out_the_scale() {
        let monitor = fake_monitor((0, 0), (1920, 1080), 0, 1.5, true);
        assert_eq!(monitor.work.logical_width(), 1280.0);
    }

    #[test]
    fn a_window_between_monitors_goes_to_the_one_it_overlaps_most() {
        // Two monitors with a 100 px gap; the window's center falls in the gap.
        let monitors = [
            fake_monitor((0, 0), (1000, 800), 0, 1.0, true),
            fake_monitor((1100, 0), (1000, 800), 0, 1.0, false),
        ];
        let window = rect(900, 100, 300, 300);
        assert_eq!(window.center(), (1050, 250), "(window): expected its center in the gap");
        let chosen = monitor_for(&monitors, &[window]);
        // 100 px on the first, 100 px on the second: the first is kept on a tie.
        assert_eq!(chosen, Some(&monitors[0]), "(window across a gap)");
        // Center at 1090, still in the gap: 60 px on the first monitor, 140 px on the second.
        let mostly_right = rect(940, 100, 300, 300);
        assert_eq!(mostly_right.center(), (1090, 250));
        assert_eq!(
            monitor_for(&monitors, &[mostly_right]),
            Some(&monitors[1]),
            "(window across a gap, mostly on the right)"
        );
    }

    #[test]
    fn a_window_on_no_monitor_falls_back_to_the_primary_then_the_first() {
        let off_screen = rect(9000, 9000, 460, 400);
        let monitors = three_monitors();
        assert_eq!(monitor_for(&monitors, &[off_screen]), Some(&monitors[0]));
        let none_primary = [
            fake_monitor((0, 0), (1920, 1080), 0, 1.0, false),
            fake_monitor((1920, 0), (1920, 1080), 0, 1.0, false),
        ];
        assert_eq!(monitor_for(&none_primary, &[off_screen]), Some(&none_primary[0]));
        assert_eq!(monitor_for(&monitors, &[]), Some(&monitors[0]), "(no places)");
        assert_eq!(monitor_for(&[], &[off_screen]), None, "(no monitors)");
    }

    #[test]
    fn the_edge_of_a_monitor_belongs_to_the_next_one() {
        let monitors = three_monitors();
        // x = 1920 is the first pixel of the right monitor, not the last of the primary.
        let on_the_seam = rect(1920 - 5, 400, 10, 10);
        assert_eq!(on_the_seam.center(), (1920, 405));
        assert_eq!(monitor_for(&monitors, &[on_the_seam]), Some(&monitors[2]));
    }

    #[test]
    fn rectangles_at_the_limits_of_the_desktop_do_not_overflow() {
        let huge = rect(i32::MAX - 10, i32::MAX - 10, u32::MAX, u32::MAX);
        assert_eq!(huge.overlap_area(&huge), u64::from(u32::MAX) * u64::from(u32::MAX));
        assert!(monitor_for(&three_monitors(), &[huge]).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn windows_lists_a_primary_monitor_whose_work_area_is_inside_it() {
        let monitors = monitors();
        let primary = monitors.iter().find(|monitor| monitor.primary);
        assert!(
            primary.is_some_and(|monitor| {
                let (work, bounds) = (monitor.work, monitor.bounds);
                work.x >= bounds.x
                    && work.y >= bounds.y
                    && work.width <= bounds.width
                    && work.height <= bounds.height
            }),
            "(monitors): expected a primary monitor with its work area inside it | received: \
             {monitors:?}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_do_not_say_where_the_monitors_are() {
        assert!(monitors().is_empty(), "(monitors): expected none | received: {:?}", monitors());
    }

    #[test]
    fn a_handle_that_names_no_window_cannot_be_marked_and_no_window_has_the_keyboard() {
        // 0 is no window: the call fails, and the state asked for is not reached.
        assert!(!set_no_activate(0, true), "(set_no_activate on handle 0): expected false");
        assert!(!set_no_activate(0, false), "(clear no_activate on handle 0): expected false");
        // The test runner has no window of its own.
        assert!(!has_keyboard(), "(has_keyboard): expected false for a process without a window");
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
