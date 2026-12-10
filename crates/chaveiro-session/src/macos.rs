// SPDX-License-Identifier: MIT OR Apache-2.0

//! macOS: a thread running its own CoreFoundation run loop, with three sources on it.
//!
//! - Observers on the distributed notification center for the screen lock and unlock
//!   notifications (see [`crate::macos_events`] for why they are only one of the sources).
//! - `IORegisterForSystemPower`'s notification port, for sleep and wake.
//! - A SystemConfiguration dynamic store session watching the console user key, for fast
//!   user switching and the login window.
//!
//! Each callback runs on the monitor thread, inside its run loop, and finds the delivery in
//! a thread local, as the Windows window procedure does. Nothing passes a raw pointer to
//! Rust data through the OS. `Drop` stops the run loop with `CFRunLoopStop` and joins.
//!
//! The functions are declared here rather than taken from a crate: the surface is small,
//! and the CoreFoundation, IOKit and SystemConfiguration frameworks ship with the system.

#![allow(unsafe_code)]
// The frameworks' own names, kept as they are so they can be searched for in Apple's docs.
#![allow(non_upper_case_globals, non_camel_case_types)]

use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_void};
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use crate::delivery::Delivery;
use crate::macos_events::{ConsoleUser, PowerChangeAcknowledger, ScreenNotifications};

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
type CFNotificationCenterRef = *mut c_void;
type CFIndex = isize;
type CFTimeInterval = f64;
type Boolean = u8;
type SCDynamicStoreRef = *mut c_void;
type IONotificationPortRef = *mut c_void;
type mach_port_t = u32;
type io_object_t = mach_port_t;
type io_connect_t = mach_port_t;
type io_service_t = io_object_t;
type IOReturn = i32;
type uid_t = u32;
type gid_t = u32;

// The Mach and BSD types above are 32-bit on every Apple target; a mismatch would misread
// IOKit's handles and the console user ID.
const _: () = assert!(size_of::<mach_port_t>() == 4 && size_of::<uid_t>() == 4);
// CFIndex is a signed long and the notification ID an intptr_t: both pointer-sized.
const _: () = assert!(size_of::<CFIndex>() == size_of::<*const c_void>());

/// `kCFStringEncodingUTF8`.
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `CFNotificationSuspensionBehaviorDeliverImmediately`: deliver even while the process is
/// marked suspended, which a daemon without an app bundle never undoes.
const CF_NOTIFICATION_DELIVER_IMMEDIATELY: CFIndex = 4;
/// `kCFRunLoopRunFinished`: the run loop has no sources left.
const CF_RUN_LOOP_RUN_FINISHED: i32 = 1;
/// The longest a lost `CFRunLoopStop` can delay `Drop`. A stop that arrives before the
/// thread enters the run loop does not carry over to the next run, so the loop runs in
/// slices and checks the stop flag between them.
const RUN_SLICE_SECONDS: CFTimeInterval = 0.25;
/// The longest notification name read back. Longer names are no name the monitor knows.
const NOTIFICATION_NAME_CAPACITY: usize = 256;

/// The callback tables of `CFArrayCreate`, never read here, only passed by address.
#[repr(C)]
struct CFArrayCallBacks {
    _opaque: [u8; 0],
}

type CFNotificationCallback = extern "C" fn(
    center: CFNotificationCenterRef,
    observer: *mut c_void,
    name: CFStringRef,
    object: *const c_void,
    user_info: CFDictionaryRef,
);
type SCDynamicStoreCallBack =
    extern "C" fn(store: SCDynamicStoreRef, changed_keys: CFArrayRef, info: *mut c_void);
type IOServiceInterestCallback = extern "C" fn(
    refcon: *mut c_void,
    service: io_service_t,
    message_type: u32,
    message_argument: *mut c_void,
);

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFRunLoopDefaultMode: CFStringRef;
    static kCFTypeArrayCallBacks: CFArrayCallBacks;

    fn CFRelease(object: CFTypeRef);
    fn CFRetain(object: CFTypeRef) -> CFTypeRef;
    fn CFStringCreateWithBytes(
        allocator: CFAllocatorRef,
        bytes: *const u8,
        length: CFIndex,
        encoding: u32,
        is_external_representation: Boolean,
    ) -> CFStringRef;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> Boolean;
    fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const CFTypeRef,
        count: CFIndex,
        callbacks: *const CFArrayCallBacks,
    ) -> CFArrayRef;
    fn CFRunLoopGetCurrent() -> CFRunLoopRef;
    fn CFRunLoopRunInMode(
        mode: CFStringRef,
        seconds: CFTimeInterval,
        return_after_source_handled: Boolean,
    ) -> i32;
    fn CFRunLoopStop(run_loop: CFRunLoopRef);
    fn CFRunLoopWakeUp(run_loop: CFRunLoopRef);
    fn CFRunLoopAddSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRemoveSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFNotificationCenterGetDistributedCenter() -> CFNotificationCenterRef;
    fn CFNotificationCenterAddObserver(
        center: CFNotificationCenterRef,
        observer: *const c_void,
        callback: CFNotificationCallback,
        name: CFStringRef,
        object: *const c_void,
        suspension_behavior: CFIndex,
    );
    fn CFNotificationCenterRemoveEveryObserver(
        center: CFNotificationCenterRef,
        observer: *const c_void,
    );
    #[cfg(test)]
    fn CFNotificationCenterPostNotification(
        center: CFNotificationCenterRef,
        name: CFStringRef,
        object: *const c_void,
        user_info: CFDictionaryRef,
        deliver_immediately: Boolean,
    );
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: Option<SCDynamicStoreCallBack>,
        context: *mut c_void,
    ) -> SCDynamicStoreRef;
    fn SCDynamicStoreKeyCreateConsoleUser(allocator: CFAllocatorRef) -> CFStringRef;
    fn SCDynamicStoreSetNotificationKeys(
        store: SCDynamicStoreRef,
        keys: CFArrayRef,
        patterns: CFArrayRef,
    ) -> Boolean;
    fn SCDynamicStoreCreateRunLoopSource(
        allocator: CFAllocatorRef,
        store: SCDynamicStoreRef,
        order: CFIndex,
    ) -> CFRunLoopSourceRef;
    fn SCDynamicStoreCopyConsoleUser(
        store: SCDynamicStoreRef,
        user_id: *mut uid_t,
        group_id: *mut gid_t,
    ) -> CFStringRef;
}

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(
        refcon: *mut c_void,
        port: *mut IONotificationPortRef,
        callback: IOServiceInterestCallback,
        notifier: *mut io_object_t,
    ) -> io_connect_t;
    fn IODeregisterForSystemPower(notifier: *mut io_object_t) -> IOReturn;
    fn IOAllowPowerChange(kernel_port: io_connect_t, notification_id: isize) -> IOReturn;
    fn IONotificationPortGetRunLoopSource(port: IONotificationPortRef) -> CFRunLoopSourceRef;
    fn IONotificationPortDestroy(port: IONotificationPortRef);
    fn IOServiceClose(connect: io_connect_t) -> i32;
}

unsafe extern "C" {
    fn getuid() -> uid_t;
}

thread_local! {
    /// The delivery of the monitor whose run loop is this thread's.
    static DELIVERY: RefCell<Option<Arc<Delivery>>> = const { RefCell::new(None) };
    /// The notification names the screen observer maps to events.
    static SCREEN_NAMES: RefCell<Option<ScreenNotifications>> = const { RefCell::new(None) };
    /// The root power domain connection `IOAllowPowerChange` answers on; 0 when none.
    static ROOT_POWER_DOMAIN: Cell<io_connect_t> = const { Cell::new(0) };
}

pub(crate) struct Monitor {
    thread: Option<JoinHandle<()>>,
    run_loop: RunLoopHandle,
    stop: Arc<AtomicBool>,
}

impl Monitor {
    pub(crate) fn start(delivery: Arc<Delivery>) -> io::Result<Monitor> {
        Monitor::start_observing(delivery, ScreenNotifications::system())
    }

    /// Starts with `names` as the screen lock notifications. Tests pass private names.
    fn start_observing(delivery: Arc<Delivery>, names: ScreenNotifications) -> io::Result<Monitor> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (ready_sender, ready) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("chaveiro-session".to_owned())
            .spawn(move || run_monitor_thread(delivery, names, &thread_stop, &ready_sender))?;
        match ready.recv() {
            Ok(Ok(run_loop)) => Ok(Monitor { thread: Some(thread), run_loop, stop }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "(monitor thread): expected a running run loop | received: the thread exited",
                ))
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.run_loop.stop();
        if let Some(thread) = self.thread.take() {
            // A callback that drops the monitor runs on the monitor thread, which cannot
            // join itself; it exits once the callback returns.
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

/// A retained reference to the monitor thread's run loop, for stopping it from another
/// thread.
struct RunLoopHandle(CFRunLoopRef);

// SAFETY: CFRunLoopStop and CFRunLoopWakeUp are documented as callable from any thread, and
// they are all the handle is used for; the retained reference keeps the run loop alive.
unsafe impl Send for RunLoopHandle {}
// SAFETY: as above; both calls take the run loop's own lock.
unsafe impl Sync for RunLoopHandle {}

impl RunLoopHandle {
    /// Retains the calling thread's run loop.
    fn current() -> RunLoopHandle {
        // SAFETY: CFRunLoopGetCurrent has no preconditions and never returns null; the
        // retain is released in `Drop`.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: `run_loop` is a valid CoreFoundation object.
        unsafe { CFRetain(run_loop.cast_const()) };
        RunLoopHandle(run_loop)
    }

    fn stop(&self) {
        // SAFETY: the run loop is retained; both calls are thread-safe.
        unsafe { CFRunLoopStop(self.0) };
        // SAFETY: as above.
        unsafe { CFRunLoopWakeUp(self.0) };
    }
}

impl Drop for RunLoopHandle {
    fn drop(&mut self) {
        // SAFETY: releases the reference taken in `current`, once.
        unsafe { CFRelease(self.0.cast_const()) };
    }
}

fn run_monitor_thread(
    delivery: Arc<Delivery>,
    names: ScreenNotifications,
    stop: &AtomicBool,
    ready: &mpsc::Sender<io::Result<RunLoopHandle>>,
) {
    DELIVERY.set(Some(delivery));
    SCREEN_NAMES.set(Some(names));
    match Subscriptions::create() {
        Ok(subscriptions) => {
            if ready.send(Ok(RunLoopHandle::current())).is_ok() {
                run_until_stopped(stop);
            }
            // Teardown happens here, on the thread whose run loop holds the sources.
            drop(subscriptions);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
    SCREEN_NAMES.set(None);
    DELIVERY.set(None);
}

fn run_until_stopped(stop: &AtomicBool) {
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: the mode is the framework's constant; the call runs this thread's loop.
        let result = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, RUN_SLICE_SECONDS, 0) };
        // The power and console sources stay until the subscriptions drop, so this means a
        // source was invalidated behind the monitor's back; spinning would burn a core.
        if result == CF_RUN_LOOP_RUN_FINISHED {
            return;
        }
    }
}

/// The delivery for this thread's monitor, if one runs here.
fn current_delivery() -> Option<Arc<Delivery>> {
    DELIVERY
        .try_with(|slot| slot.try_borrow().ok().and_then(|delivery| delivery.clone()))
        .ok()
        .flatten()
}

/// Every source on the monitor's run loop. Fields drop in declaration order.
struct Subscriptions {
    _screen: ScreenObserver,
    _console: ConsoleUserWatch,
    _power: SystemPowerWatch,
}

impl Subscriptions {
    fn create() -> io::Result<Subscriptions> {
        let power = SystemPowerWatch::register()?;
        let console = ConsoleUserWatch::register()?;
        let screen = ScreenObserver::register()?;
        Ok(Subscriptions { _screen: screen, _console: console, _power: power })
    }
}

/// A CoreFoundation object this code owns one reference to, released on drop.
struct Owned(CFTypeRef);

impl Owned {
    /// Takes ownership of `object`, which a `Create` or `Copy` function returned. Null means
    /// the call failed.
    fn new(object: CFTypeRef, call: &str) -> io::Result<Owned> {
        if object.is_null() {
            return Err(io::Error::other(format!("({call}): expected an object | received: null")));
        }
        Ok(Owned(object))
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: non-null (checked in `new`), and the one reference `new` took over.
        unsafe { CFRelease(self.0) };
    }
}

/// A `CFString` made from `text`.
fn cf_string(text: &str) -> io::Result<Owned> {
    let length = CFIndex::try_from(text.len())
        .map_err(|_| io::Error::other("(CFString): expected a string under isize::MAX bytes"))?;
    // SAFETY: `text` is valid for `length` bytes, which CoreFoundation copies; a null
    // allocator is the default one. The result follows the Create rule.
    let string = unsafe {
        CFStringCreateWithBytes(ptr::null(), text.as_ptr(), length, CF_STRING_ENCODING_UTF8, 0)
    };
    Owned::new(string, "CFStringCreateWithBytes")
}

/// The UTF-8 text of `string`, or `None` when it does not fit in `capacity` bytes.
fn read_cf_string(string: CFStringRef, capacity: usize) -> Option<String> {
    if string.is_null() {
        return None;
    }
    let mut buffer = vec![0u8; capacity];
    let size = CFIndex::try_from(buffer.len()).ok()?;
    // SAFETY: `string` is a valid CFString borrowed for the call, and `buffer` is writable
    // for `size` bytes; the call writes a NUL-terminated string or fails.
    let ok = unsafe {
        CFStringGetCString(string, buffer.as_mut_ptr().cast(), size, CF_STRING_ENCODING_UTF8)
    };
    if ok == 0 {
        return None;
    }
    let end = buffer.iter().position(|&byte| byte == 0)?;
    buffer.truncate(end);
    String::from_utf8(buffer).ok()
}

/// Observers for the screen lock and unlock notifications on the distributed center.
struct ScreenObserver {
    center: CFNotificationCenterRef,
    /// The observer's identity for the center: the address of this allocation, unique for
    /// as long as the observer lives.
    token: Box<u8>,
}

impl ScreenObserver {
    fn register() -> io::Result<ScreenObserver> {
        let names =
            SCREEN_NAMES.with_borrow(Clone::clone).unwrap_or_else(ScreenNotifications::system);
        // SAFETY: no preconditions; the distributed center is a process-wide singleton.
        let center = unsafe { CFNotificationCenterGetDistributedCenter() };
        if center.is_null() {
            return Err(io::Error::other(
                "(CFNotificationCenterGetDistributedCenter): expected the distributed center \
                 | received: null",
            ));
        }
        let observer = ScreenObserver { center, token: Box::new(0) };
        for name in [&names.locked, &names.unlocked] {
            let name = cf_string(name)?;
            // SAFETY: `center` is valid, the token is a unique non-null address that stays
            // valid until `Drop` removes it, and the center copies the name. A null object
            // matches the notification from every sender.
            unsafe {
                CFNotificationCenterAddObserver(
                    observer.center,
                    observer.token_address(),
                    screen_notification_received,
                    name.0,
                    ptr::null(),
                    CF_NOTIFICATION_DELIVER_IMMEDIATELY,
                );
            }
        }
        Ok(observer)
    }

    fn token_address(&self) -> *const c_void {
        ptr::from_ref::<u8>(&self.token).cast()
    }
}

impl Drop for ScreenObserver {
    fn drop(&mut self) {
        // SAFETY: removes the registrations `register` made under this token, which is
        // still allocated.
        unsafe { CFNotificationCenterRemoveEveryObserver(self.center, self.token_address()) };
    }
}

extern "C" fn screen_notification_received(
    _center: CFNotificationCenterRef,
    _observer: *mut c_void,
    name: CFStringRef,
    _object: *const c_void,
    _user_info: CFDictionaryRef,
) {
    let Some(name) = read_cf_string(name, NOTIFICATION_NAME_CAPACITY) else { return };
    let event = SCREEN_NAMES
        .try_with(|names| names.borrow().as_ref().and_then(|names| names.event_for(&name)))
        .ok()
        .flatten();
    if let (Some(event), Some(delivery)) = (event, current_delivery()) {
        delivery.deliver(event);
    }
}

/// A dynamic store session told about changes to the console user.
struct ConsoleUserWatch {
    run_loop: CFRunLoopRef,
    source: Owned,
    _store: Owned,
}

impl ConsoleUserWatch {
    fn register() -> io::Result<ConsoleUserWatch> {
        let label = cf_string("chaveiro-session")?;
        // SAFETY: `label` is a valid CFString; a null context means the callback gets a
        // null `info`. The result follows the Create rule.
        let store = unsafe {
            SCDynamicStoreCreate(ptr::null(), label.0, Some(console_user_changed), ptr::null_mut())
        };
        let store = Owned::new(store.cast_const(), "SCDynamicStoreCreate")?;
        // SAFETY: a null allocator is the default one. The result follows the Create rule.
        let key = Owned::new(
            unsafe { SCDynamicStoreKeyCreateConsoleUser(ptr::null()) },
            "SCDynamicStoreKeyCreateConsoleUser",
        )?;
        // SAFETY: one valid CFString, and the framework's CFType callback table, whose
        // address only is taken. The array retains the key. Create rule.
        let keys = unsafe {
            CFArrayCreate(ptr::null(), &raw const key.0, 1, &raw const kCFTypeArrayCallBacks)
        };
        let keys = Owned::new(keys, "CFArrayCreate")?;
        // SAFETY: `store` and `keys` are valid; no patterns.
        let watching =
            unsafe { SCDynamicStoreSetNotificationKeys(store.0.cast_mut(), keys.0, ptr::null()) };
        if watching == 0 {
            return Err(io::Error::other(
                "(SCDynamicStoreSetNotificationKeys): expected the console user key watched \
                 | received: failure",
            ));
        }
        // SAFETY: `store` is valid; order 0. Create rule.
        let source =
            unsafe { SCDynamicStoreCreateRunLoopSource(ptr::null(), store.0.cast_mut(), 0) };
        let source = Owned::new(source.cast_const(), "SCDynamicStoreCreateRunLoopSource")?;
        // SAFETY: no preconditions.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: the run loop is this thread's and the source is valid; the run loop
        // retains it until `Drop` removes it.
        unsafe { CFRunLoopAddSource(run_loop, source.0.cast_mut(), kCFRunLoopDefaultMode) };
        Ok(ConsoleUserWatch { run_loop, source, _store: store })
    }
}

impl Drop for ConsoleUserWatch {
    fn drop(&mut self) {
        // SAFETY: on the thread that added it, which still owns the run loop.
        unsafe {
            CFRunLoopRemoveSource(self.run_loop, self.source.0.cast_mut(), kCFRunLoopDefaultMode)
        };
    }
}

extern "C" fn console_user_changed(
    store: SCDynamicStoreRef,
    _keys: CFArrayRef,
    _info: *mut c_void,
) {
    let mut user_id: uid_t = 0;
    let mut group_id: gid_t = 0;
    // SAFETY: `store` is the live session the callback belongs to, and both outputs are
    // writable. The name follows the Copy rule and may be null.
    let name = unsafe { SCDynamicStoreCopyConsoleUser(store, &mut user_id, &mut group_id) };
    let text = read_cf_string(name, NOTIFICATION_NAME_CAPACITY);
    if !name.is_null() {
        // SAFETY: the one reference the Copy rule handed over.
        unsafe { CFRelease(name) };
    }
    // SAFETY: getuid cannot fail.
    let own_user_id = unsafe { getuid() };
    let event = ConsoleUser::from_store(text.as_deref(), user_id).event_for(own_user_id);
    if let Some(delivery) = current_delivery() {
        delivery.deliver(event);
    }
}

/// A registration with the root power domain for system sleep and wake messages.
struct SystemPowerWatch {
    run_loop: CFRunLoopRef,
    port: IONotificationPortRef,
    notifier: io_object_t,
    root_domain: io_connect_t,
}

impl SystemPowerWatch {
    fn register() -> io::Result<SystemPowerWatch> {
        let mut port: IONotificationPortRef = ptr::null_mut();
        let mut notifier: io_object_t = 0;
        // SAFETY: both outputs are writable; the refcon is unused (the callback reads the
        // thread local instead).
        let root_domain = unsafe {
            IORegisterForSystemPower(
                ptr::null_mut(),
                &mut port,
                system_power_changed,
                &mut notifier,
            )
        };
        if root_domain == 0 {
            return Err(io::Error::other(
                "(IORegisterForSystemPower): expected a root power domain connection \
                 | received: MACH_PORT_NULL",
            ));
        }
        ROOT_POWER_DOMAIN.set(root_domain);
        // SAFETY: `port` came from the registration above. The source belongs to the port.
        let source = unsafe { IONotificationPortGetRunLoopSource(port) };
        // SAFETY: no preconditions.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: this thread's run loop and the port's valid source.
        unsafe { CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode) };
        Ok(SystemPowerWatch { run_loop, port, notifier, root_domain })
    }
}

impl Drop for SystemPowerWatch {
    fn drop(&mut self) {
        // The order of Apple's sample: source, notifier, connection, port.
        // SAFETY: the port is still alive; its source was added on this thread.
        let source = unsafe { IONotificationPortGetRunLoopSource(self.port) };
        // SAFETY: as above.
        unsafe { CFRunLoopRemoveSource(self.run_loop, source, kCFRunLoopDefaultMode) };
        // SAFETY: the notifier from IORegisterForSystemPower, released once.
        unsafe { IODeregisterForSystemPower(&mut self.notifier) };
        // SAFETY: the connection from IORegisterForSystemPower, closed once.
        unsafe { IOServiceClose(self.root_domain) };
        // SAFETY: the port from IORegisterForSystemPower, destroyed once, after its source.
        unsafe { IONotificationPortDestroy(self.port) };
        ROOT_POWER_DOMAIN.set(0);
    }
}

/// Answers on the root power domain connection of this thread's monitor.
struct RootPowerDomain(io_connect_t);

impl PowerChangeAcknowledger for RootPowerDomain {
    fn allow_power_change(&self, notification_id: isize) {
        if self.0 != 0 {
            // SAFETY: a live connection from IORegisterForSystemPower and the ID IOKit sent.
            unsafe { IOAllowPowerChange(self.0, notification_id) };
        }
    }
}

extern "C" fn system_power_changed(
    _refcon: *mut c_void,
    _service: io_service_t,
    message_type: u32,
    message_argument: *mut c_void,
) {
    // The argument of a power message is the notification ID IOAllowPowerChange takes back,
    // carried in a pointer.
    let notification_id = message_argument.addr().cast_signed();
    let root_domain = RootPowerDomain(ROOT_POWER_DOMAIN.try_with(Cell::get).unwrap_or(0));
    let delivery = current_delivery();
    crate::macos_events::handle_power_message(
        message_type,
        notification_id,
        |event| {
            if let Some(delivery) = &delivery {
                delivery.deliver(event);
            }
        },
        &root_domain,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SessionEvent::{Locked, Unlocked};
    use crate::test_support::{
        PATIENCE, drop_promptly, expect_events, expect_no_more_events, record_events,
    };
    use std::time::Instant;

    /// Notification names private to this process and test, so a test run never tells the
    /// rest of the login session that the screen locked.
    fn private_names(test: &str) -> ScreenNotifications {
        let prefix =
            format!("com.github.juliopolycarpo.chaveiro.test.{}.{test}", std::process::id());
        ScreenNotifications {
            locked: format!("{prefix}.locked"),
            unlocked: format!("{prefix}.unlocked"),
        }
    }

    fn post_distributed(name: &str) {
        let name = cf_string(name).unwrap();
        // SAFETY: no preconditions.
        let center = unsafe { CFNotificationCenterGetDistributedCenter() };
        // SAFETY: the distributed center and a valid name; no object or user info.
        unsafe {
            CFNotificationCenterPostNotification(center, name.0, ptr::null(), ptr::null(), 1);
        }
    }

    #[test]
    fn a_posted_lock_notification_arrives_as_locked_then_unlocked() {
        let names = private_names("lock-unlock");
        let (delivery, events) = record_events();
        let monitor = Monitor::start_observing(delivery, names.clone()).unwrap();
        post_distributed(&names.locked);
        post_distributed(&names.locked);
        post_distributed(&names.unlocked);
        expect_events(&events, &[Locked, Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    /// The real notification name, end to end. It tells every process in the login
    /// session that the screen locked, so it runs on CI only.
    #[test]
    fn the_system_screen_lock_notification_arrives_as_locked() {
        if std::env::var_os("GITHUB_ACTIONS").is_none() {
            eprintln!("skipped: posts com.apple.screenIsLocked to the whole session; CI only");
            return;
        }
        let (delivery, events) = record_events();
        let monitor = Monitor::start(delivery).unwrap();
        post_distributed(crate::macos_events::SCREEN_IS_LOCKED);
        expect_events(&events, &[Locked]);
        post_distributed(crate::macos_events::SCREEN_IS_UNLOCKED);
        expect_events(&events, &[Unlocked]);
        drop_promptly(monitor);
    }

    #[test]
    fn unknown_notifications_are_ignored() {
        let names = private_names("unknown");
        let (delivery, events) = record_events();
        let monitor = Monitor::start_observing(delivery, names.clone()).unwrap();
        post_distributed(&format!("{}.other", names.locked));
        post_distributed(&names.unlocked);
        expect_events(&events, &[Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn drop_stops_the_run_loop_well_within_a_slice_of_patience() {
        let (delivery, _events) = record_events();
        let monitor = Monitor::start_observing(delivery, private_names("drop")).unwrap();
        let started = Instant::now();
        drop(monitor);
        let elapsed = started.elapsed();
        assert!(
            elapsed < PATIENCE / 5,
            "(Drop): expected the monitor thread to join within {:?} | received: {elapsed:?}",
            PATIENCE / 5
        );
    }

    #[test]
    fn several_monitors_run_side_by_side() {
        let (first_delivery, first_events) = record_events();
        let (second_delivery, second_events) = record_events();
        let first_names = private_names("first");
        let second_names = private_names("second");
        let first = Monitor::start_observing(first_delivery, first_names.clone()).unwrap();
        let second = Monitor::start_observing(second_delivery, second_names.clone()).unwrap();
        post_distributed(&first_names.locked);
        post_distributed(&second_names.unlocked);
        expect_events(&first_events, &[Locked]);
        expect_events(&second_events, &[Unlocked]);
        drop_promptly(first);
        drop_promptly(second);
    }

    #[test]
    fn callback_may_drop_its_own_monitor() {
        let names = private_names("self-drop");
        let slot = Arc::new(std::sync::Mutex::new(None::<Monitor>));
        let (dropped, dropped_in_callback) = mpsc::channel();
        let callback_slot = Arc::clone(&slot);
        let delivery = Delivery::new(move |_| {
            drop(callback_slot.lock().unwrap().take());
            let _ = dropped.send(());
        });
        *slot.lock().unwrap() = Some(Monitor::start_observing(delivery, names.clone()).unwrap());
        post_distributed(&names.locked);
        assert!(
            dropped_in_callback.recv_timeout(PATIENCE).is_ok(),
            "(Drop in callback): expected the callback to finish | received: timeout"
        );
    }

    #[test]
    fn the_console_user_is_readable_from_a_store_session() {
        let label = cf_string("chaveiro-session-test").unwrap();
        // SAFETY: a valid label and no callback. Create rule.
        let store = unsafe { SCDynamicStoreCreate(ptr::null(), label.0, None, ptr::null_mut()) };
        let store = Owned::new(store.cast_const(), "SCDynamicStoreCreate").unwrap();
        let mut user_id = 0;
        let mut group_id = 0;
        // SAFETY: as in `console_user_changed`.
        let name = unsafe {
            SCDynamicStoreCopyConsoleUser(store.0.cast_mut(), &mut user_id, &mut group_id)
        };
        let text = read_cf_string(name, NOTIFICATION_NAME_CAPACITY);
        if !name.is_null() {
            // SAFETY: Copy rule.
            unsafe { CFRelease(name) };
        }
        // A CI runner may have its user, the login window or nobody at the console; any is
        // fine, as long as reading it neither fails nor crashes.
        eprintln!("console user: {text:?} (uid {user_id})");
    }

    #[test]
    fn read_cf_string_round_trips_and_refuses_what_does_not_fit() {
        let string = cf_string("com.apple.screenIsLocked").unwrap();
        assert_eq!(read_cf_string(string.0, 64).as_deref(), Some("com.apple.screenIsLocked"));
        assert_eq!(
            read_cf_string(string.0, 8),
            None,
            "(read_cf_string): expected None for an 8-byte buffer"
        );
        assert_eq!(read_cf_string(ptr::null(), 8), None);
    }

    #[test]
    fn public_monitor_starts_and_stops() {
        let monitor = crate::SessionMonitor::start(|_| {}).unwrap();
        assert_eq!(format!("{monitor:?}"), "SessionMonitor { .. }");
        drop(monitor);
    }
}
