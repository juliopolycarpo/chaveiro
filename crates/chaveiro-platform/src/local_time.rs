// SPDX-License-Identifier: GPL-3.0-or-later

//! The offset of the user's local time from UTC, as the operating system knows it.
//!
//! The offset is asked for a given instant, not once: a record written in summer and read
//! in winter is shown with the summer offset, the one the clock showed when it happened.
//! Windows answers with `SystemTimeToTzSpecificLocalTimeEx` and the zone of
//! `GetDynamicTimeZoneInformation`, which carries the rules of each year. Unix answers with
//! `localtime_r` and its `tm_gmtoff`, which reads `TZ` or `/etc/localtime`.

#![allow(unsafe_code)]

/// Where the offset of local time from UTC comes from. The window and `chaveiro log` take
/// one, so that tests can name the offset instead of reading the machine's.
pub trait UtcOffsets: Send + Sync {
    /// Seconds east of UTC that local time was at `unix_seconds`: `-10800` for 3 hours
    /// behind. `None` when the system cannot say; the caller then shows UTC only.
    fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32>;
}

/// The offset as this machine's time zone settings give it.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemUtcOffsets;

impl UtcOffsets for SystemUtcOffsets {
    fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32> {
        system_offset_at(unix_seconds)
    }
}

#[cfg(windows)]
fn system_offset_at(unix_seconds: u64) -> Option<i32> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{
        DYNAMIC_TIME_ZONE_INFORMATION, FileTimeToSystemTime, GetDynamicTimeZoneInformation,
        SystemTimeToFileTime, SystemTimeToTzSpecificLocalTimeEx,
    };

    /// Seconds from 1601-01-01, where FILETIME counts from, to 1970-01-01.
    const FILETIME_EPOCH_TO_UNIX: u64 = 11_644_473_600;
    /// FILETIME counts in 100 ns ticks.
    const TICKS_PER_SECOND: u64 = 10_000_000;
    const TIME_ZONE_ID_INVALID: u32 = u32::MAX;

    let ticks = unix_seconds.checked_add(FILETIME_EPOCH_TO_UNIX)?.checked_mul(TICKS_PER_SECOND)?;
    let to_filetime = |ticks: u64| FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let utc_filetime = to_filetime(ticks);
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    let mut zone = DYNAMIC_TIME_ZONE_INFORMATION::default();
    let mut local_filetime = to_filetime(0);
    // In each call below every pointer is to a local of the type the call expects, alive
    // for the call, and none is kept after it.
    // SAFETY: as above.
    let to_utc = unsafe { FileTimeToSystemTime(&utc_filetime, &mut utc) };
    // SAFETY: as above.
    let zone_id = unsafe { GetDynamicTimeZoneInformation(&mut zone) };
    if to_utc == 0 || zone_id == TIME_ZONE_ID_INVALID {
        return None;
    }
    // SAFETY: as above; `zone` and `utc` were filled by the calls before.
    let to_local = unsafe { SystemTimeToTzSpecificLocalTimeEx(&zone, &utc, &mut local) };
    if to_local == 0 {
        return None;
    }
    // SAFETY: as above.
    if unsafe { SystemTimeToFileTime(&local, &mut local_filetime) } == 0 {
        return None;
    }
    let local_ticks =
        (u64::from(local_filetime.dwHighDateTime) << 32) | u64::from(local_filetime.dwLowDateTime);
    let difference = i128::from(local_ticks) - i128::from(ticks);
    i32::try_from(difference / i128::from(TICKS_PER_SECOND)).ok()
}

#[cfg(unix)]
fn system_offset_at(unix_seconds: u64) -> Option<i32> {
    let time: libc::time_t = unix_seconds.try_into().ok()?;
    let mut broken_down = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: both pointers are to locals alive for the call; localtime_r writes only into
    // the `tm` it is given, unlike localtime, so threads do not share its result.
    let filled = unsafe { libc::localtime_r(&time, broken_down.as_mut_ptr()) };
    if filled.is_null() {
        return None;
    }
    // SAFETY: localtime_r returned the pointer it was given, so it filled the struct, and
    // the zeroed start already made every field valid.
    let broken_down = unsafe { broken_down.assume_init() };
    i32::try_from(broken_down.tm_gmtoff).ok()
}

#[cfg(not(any(windows, unix)))]
fn system_offset_at(_unix_seconds: u64) -> Option<i32> {
    None
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    /// No zone in use is more than 14 hours from UTC, and today's all count whole minutes.
    const LARGEST_OFFSET: i32 = 14 * 3600;

    #[test]
    fn the_system_offset_now_is_a_real_zone_offset() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let offset = SystemUtcOffsets.utc_offset_at(now);
        let Some(offset) = offset else {
            panic!("(offset now): expected the system's offset | received: None");
        };
        assert!(
            offset.abs() <= LARGEST_OFFSET && offset % 60 == 0,
            "(offset now): expected whole minutes within 14 hours | received: {offset} s"
        );
    }

    #[test]
    fn the_system_offset_is_asked_for_each_instant() {
        // Half a year apart, so one of them is in summer time wherever there is one. Each
        // answer is still a zone offset; which one depends on the machine's zone.
        for instant in [1_784_000_000, 1_799_000_000] {
            let offset = SystemUtcOffsets.utc_offset_at(instant);
            assert!(
                offset.is_some_and(|offset| offset.abs() <= LARGEST_OFFSET),
                "(offset at {instant}): expected an offset within 14 hours | received: {offset:?}"
            );
        }
    }

    #[test]
    fn an_instant_past_what_the_system_counts_has_no_offset() {
        assert_eq!(SystemUtcOffsets.utc_offset_at(u64::MAX), None, "(offset at u64::MAX)");
    }
}
