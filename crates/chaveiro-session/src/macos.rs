// SPDX-License-Identifier: MIT OR Apache-2.0

//! macOS: a thread running its own CoreFoundation run loop, with two sources on it.
//!
//! - `IORegisterForSystemPower`'s notification port, for sleep and wake.
//! - A SystemConfiguration dynamic store session watching the console user key, for fast
//!   user switching and the login window.
//!
//! Each callback runs on the monitor thread, inside its run loop, and finds the delivery in
//! a thread local, as the Windows window procedure does. Nothing passes a raw pointer to
//! Rust data through the OS. `Drop` signals a stop source on the run loop, whose callback
//! calls `CFRunLoopStop`, and joins. The loop has no timeout, so an idle monitor never wakes.
//!
//! Screen lock is missing. Its `com.apple.screenIsLocked` distributed notification reaches
//! only observers on the main thread's run loop: on a CI runner an observer on this thread
//! received nothing, while one on the main thread of the same process received the post.
//! A library cannot own the main thread, so that source waits for another design (#61).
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
use crate::macos_events::{ConsoleUser, PowerChangeAcknowledger};

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;
type CFRunLoopRef = *mut c_void;
type CFRunLoopSourceRef = *mut c_void;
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
/// `kCFRunLoopRunFinished`: the run loop has no sources left.
const CF_RUN_LOOP_RUN_FINISHED: i32 = 1;
/// How long one run of the loop may last: effectively forever (about 3,000 years), since only
/// the stop source ends a run.
const RUN_FOREVER_SECONDS: CFTimeInterval = 1.0e11;
/// The longest console user name read back; macOS short names are far shorter.
const USER_NAME_CAPACITY: usize = 256;

/// The callback tables of `CFArrayCreate`, never read here, only passed by address.
#[repr(C)]
struct CFArrayCallBacks {
    _opaque: [u8; 0],
}

/// `CFRunLoopSourceContext`, the version-0 layout: ten pointer-sized fields.
#[repr(C)]
struct CFRunLoopSourceContext {
    version: CFIndex,
    info: *mut c_void,
    retain: Option<extern "C" fn(info: *const c_void) -> *const c_void>,
    release: Option<extern "C" fn(info: *const c_void)>,
    copy_description: Option<extern "C" fn(info: *const c_void) -> CFStringRef>,
    equal: Option<extern "C" fn(first: *const c_void, second: *const c_void) -> Boolean>,
    hash: Option<extern "C" fn(info: *const c_void) -> usize>,
    schedule: Option<extern "C" fn(info: *mut c_void, run_loop: CFRunLoopRef, mode: CFStringRef)>,
    cancel: Option<extern "C" fn(info: *mut c_void, run_loop: CFRunLoopRef, mode: CFStringRef)>,
    perform: Option<extern "C" fn(info: *mut c_void)>,
}

const _: () = assert!(size_of::<CFRunLoopSourceContext>() == 10 * size_of::<*const c_void>());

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
    fn CFRunLoopSourceCreate(
        allocator: CFAllocatorRef,
        order: CFIndex,
        context: *mut CFRunLoopSourceContext,
    ) -> CFRunLoopSourceRef;
    fn CFRunLoopSourceSignal(source: CFRunLoopSourceRef);
    fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
    fn CFRunLoopWakeUp(run_loop: CFRunLoopRef);
    fn CFRunLoopAddSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
    fn CFRunLoopRemoveSource(run_loop: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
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
    /// The root power domain connection `IOAllowPowerChange` answers on; 0 when none.
    static ROOT_POWER_DOMAIN: Cell<io_connect_t> = const { Cell::new(0) };
}

pub(crate) struct Monitor {
    thread: Option<JoinHandle<()>>,
    stop_signal: StopSignal,
    stop: Arc<AtomicBool>,
    #[cfg(test)]
    root_power_domain: io_connect_t,
}

impl Monitor {
    pub(crate) fn start(delivery: Arc<Delivery>) -> io::Result<Monitor> {
        delivery.admit_repeated_suspending();
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (ready_sender, ready) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("chaveiro-session".to_owned())
            .spawn(move || run_monitor_thread(delivery, &thread_stop, &ready_sender))?;
        match ready.recv() {
            Ok(Ok(started)) => Ok(Monitor {
                thread: Some(thread),
                stop_signal: started.stop_signal,
                stop,
                #[cfg(test)]
                root_power_domain: started.root_power_domain,
            }),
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
        self.stop_signal.signal();
        if let Some(thread) = self.thread.take() {
            // A callback that drops the monitor runs on the monitor thread, which cannot
            // join itself; it exits once the callback returns.
            if thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

/// What the monitor thread hands back once its sources are on the run loop.
struct Started {
    stop_signal: StopSignal,
    /// The connection `IOAllowPowerChange` answers on, as the thread saw it once its
    /// sources were registered.
    #[cfg(test)]
    root_power_domain: io_connect_t,
}

/// A version-0 run loop source on the monitor thread whose only job is to stop that run
/// loop, with retained references to both.
///
/// `CFRunLoopStop` alone loses a stop sent before the thread enters the loop: the stop is
/// per run. A signalled source stays pending until the loop runs it, so the stop arrives
/// whenever the thread gets there, and the loop needs no timeout to recheck a flag.
struct StopSignal {
    run_loop: CFRunLoopRef,
    source: CFRunLoopSourceRef,
}

// SAFETY: CFRunLoopSourceSignal and CFRunLoopWakeUp are documented as callable from any
// thread, and they are all another thread does with the handle; the retained references keep
// both objects alive.
unsafe impl Send for StopSignal {}
// SAFETY: as above; both calls take the objects' own locks.
unsafe impl Sync for StopSignal {}

impl StopSignal {
    /// Creates the source and adds it to the calling thread's run loop.
    fn install() -> io::Result<StopSignal> {
        let mut context = CFRunLoopSourceContext {
            version: 0,
            info: ptr::null_mut(),
            retain: None,
            release: None,
            copy_description: None,
            equal: None,
            hash: None,
            schedule: None,
            cancel: None,
            perform: Some(stop_current_run_loop),
        };
        // SAFETY: a valid version-0 context, which CoreFoundation copies; order 0. Create
        // rule: the reference is released in `Drop`.
        let source = unsafe { CFRunLoopSourceCreate(ptr::null(), 0, &mut context) };
        if source.is_null() {
            return Err(io::Error::other(
                "(CFRunLoopSourceCreate): expected a stop source | received: null",
            ));
        }
        // SAFETY: no preconditions; never null.
        let run_loop = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: a valid run loop; the retain is released in `Drop`.
        unsafe { CFRetain(run_loop.cast_const()) };
        // SAFETY: this thread's run loop and a valid source.
        unsafe { CFRunLoopAddSource(run_loop, source, kCFRunLoopDefaultMode) };
        Ok(StopSignal { run_loop, source })
    }

    /// Asks the monitor thread's run loop to stop, from any thread.
    fn signal(&self) {
        // SAFETY: the source is retained; signalling is thread-safe, and harmless once the
        // source is invalidated.
        unsafe { CFRunLoopSourceSignal(self.source) };
        // SAFETY: the run loop is retained; waking it is thread-safe.
        unsafe { CFRunLoopWakeUp(self.run_loop) };
    }

    /// Another handle to the same source and run loop.
    fn retained(&self) -> StopSignal {
        // SAFETY: both objects are valid; each retain is released by the new handle's Drop.
        unsafe { CFRetain(self.source.cast_const()) };
        // SAFETY: as above.
        unsafe { CFRetain(self.run_loop.cast_const()) };
        StopSignal { run_loop: self.run_loop, source: self.source }
    }

    /// Takes the source off every run loop. The monitor thread calls this as it leaves.
    fn invalidate(&self) {
        // SAFETY: the source is retained and valid.
        unsafe { CFRunLoopSourceInvalidate(self.source) };
    }
}

impl Drop for StopSignal {
    fn drop(&mut self) {
        // SAFETY: the two references `install` took, each released once.
        unsafe { CFRelease(self.source.cast_const()) };
        // SAFETY: as above.
        unsafe { CFRelease(self.run_loop.cast_const()) };
    }
}

/// The perform callback of the stop source; it runs inside the loop it stops.
extern "C" fn stop_current_run_loop(_info: *mut c_void) {
    // SAFETY: called by the run loop on its own thread; both calls have no preconditions.
    let run_loop = unsafe { CFRunLoopGetCurrent() };
    // SAFETY: as above.
    unsafe { CFRunLoopStop(run_loop) };
}

fn run_monitor_thread(
    delivery: Arc<Delivery>,
    stop: &AtomicBool,
    ready: &mpsc::Sender<io::Result<Started>>,
) {
    DELIVERY.set(Some(delivery));
    match Subscriptions::create().and_then(|subscriptions| {
        let stop_signal = StopSignal::install()?;
        Ok((subscriptions, stop_signal))
    }) {
        Ok((subscriptions, stop_signal)) => {
            // The thread keeps its own handle to invalidate the source on the way out, even
            // when the monitor (and the handle it holds) was dropped inside a callback.
            let own_handle = stop_signal.retained();
            let started = Started {
                stop_signal,
                #[cfg(test)]
                root_power_domain: ROOT_POWER_DOMAIN.get(),
            };
            if ready.send(Ok(started)).is_ok() {
                run_until_stopped(stop);
            }
            own_handle.invalidate();
            // Teardown happens here, on the thread whose run loop holds the sources.
            drop(subscriptions);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
    DELIVERY.set(None);
}

fn run_until_stopped(stop: &AtomicBool) {
    // The stop source is the only way out of a run, so the flag is checked only after one.
    while !stop.load(Ordering::SeqCst) {
        // SAFETY: the mode is the framework's constant; the call runs this thread's loop.
        let result = unsafe { CFRunLoopRunInMode(kCFRunLoopDefaultMode, RUN_FOREVER_SECONDS, 0) };
        // The stop source stays until this function returns, so this means a source was
        // invalidated behind the monitor's back; looping would burn a core.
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
    _console: ConsoleUserWatch,
    _power: SystemPowerWatch,
}

impl Subscriptions {
    fn create() -> io::Result<Subscriptions> {
        let power = SystemPowerWatch::register()?;
        let console = ConsoleUserWatch::register()?;
        Ok(Subscriptions { _console: console, _power: power })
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
    // SAFETY: getuid cannot fail.
    let own_user_id = unsafe { getuid() };
    let event = read_console_user(store).event_for(own_user_id);
    if let Some(delivery) = current_delivery() {
        delivery.deliver(event);
    }
}

/// Who holds the console now, as `store` reports it.
fn read_console_user(store: SCDynamicStoreRef) -> ConsoleUser {
    let mut user_id: uid_t = 0;
    let mut group_id: gid_t = 0;
    // SAFETY: `store` is a live dynamic store session, and both outputs are writable. The
    // name follows the Copy rule and may be null.
    let name = unsafe { SCDynamicStoreCopyConsoleUser(store, &mut user_id, &mut group_id) };
    let text = read_cf_string(name, USER_NAME_CAPACITY);
    if !name.is_null() {
        // SAFETY: the one reference the Copy rule handed over.
        unsafe { CFRelease(name) };
    }
    ConsoleUser::from_store(text.as_deref(), user_id)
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
    use crate::SessionEvent::Resumed;
    use crate::macos_events::IO_MESSAGE_SYSTEM_HAS_POWERED_ON;
    use crate::test_support::{
        PATIENCE, drop_promptly, expect_events, expect_no_more_events, record_events,
    };
    use std::time::{Duration, Instant};

    /// Runs `body` with `delivery` installed as this thread's monitor delivery, the way the
    /// monitor thread has it while its callbacks run.
    fn with_thread_delivery(delivery: Arc<Delivery>, body: impl FnOnce()) {
        DELIVERY.set(Some(delivery));
        body();
        DELIVERY.set(None);
    }

    /// A dynamic store session with no callback, for reading the console user.
    fn store_session() -> Owned {
        let label = cf_string("chaveiro-session-test").unwrap();
        // SAFETY: a valid label and no callback. Create rule.
        let store = unsafe { SCDynamicStoreCreate(ptr::null(), label.0, None, ptr::null_mut()) };
        Owned::new(store.cast_const(), "SCDynamicStoreCreate").unwrap()
    }

    #[test]
    fn drop_stops_the_run_loop_well_within_patience() {
        let (delivery, _events) = record_events();
        let monitor = Monitor::start(delivery).unwrap();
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
    fn drop_right_after_start_still_joins_promptly() {
        // The stop is signalled before the thread is likely to have entered its run loop;
        // a stop lost there would hang the join for good.
        for attempt in 0..20 {
            let (delivery, _events) = record_events();
            let monitor = Monitor::start(delivery).unwrap();
            let started = Instant::now();
            drop(monitor);
            let elapsed = started.elapsed();
            assert!(
                elapsed < Duration::from_secs(1),
                "(Drop, attempt {attempt}): expected a join under 1s | received: {elapsed:?}"
            );
        }
    }

    #[test]
    fn several_monitors_start_and_stop_side_by_side() {
        let (first_delivery, first_events) = record_events();
        let (second_delivery, second_events) = record_events();
        let first = Monitor::start(first_delivery).unwrap();
        let second = Monitor::start(second_delivery).unwrap();
        drop_promptly(first);
        drop_promptly(second);
        expect_no_more_events(&first_events);
        expect_no_more_events(&second_events);
    }

    #[test]
    fn a_console_change_delivers_what_the_store_reports() {
        // On a runner the console holds the runner's own user, the login window or nobody;
        // whichever it is, the callback must read it and deliver its event once.
        let store = store_session();
        // SAFETY: getuid cannot fail.
        let own_user_id = unsafe { getuid() };
        let expected = read_console_user(store.0.cast_mut()).event_for(own_user_id);
        let (delivery, events) = record_events();
        with_thread_delivery(delivery, || {
            console_user_changed(store.0.cast_mut(), ptr::null(), ptr::null_mut());
            // The same state again is a repeat the delivery drops.
            console_user_changed(store.0.cast_mut(), ptr::null(), ptr::null_mut());
        });
        expect_events(&events, &[expected]);
        expect_no_more_events(&events);
    }

    #[test]
    fn a_wake_message_delivers_resumed_without_a_power_domain() {
        let (delivery, events) = record_events();
        // No registration on this thread, so the root domain is 0 and nothing is
        // acknowledged; a wake asks for no acknowledgement anyway.
        with_thread_delivery(delivery, || {
            system_power_changed(
                ptr::null_mut(),
                0,
                IO_MESSAGE_SYSTEM_HAS_POWERED_ON,
                ptr::null_mut(),
            );
        });
        expect_events(&events, &[Resumed]);
        expect_no_more_events(&events);
    }

    #[test]
    fn callbacks_on_another_thread_do_not_reach_a_running_monitor() {
        let (delivery, events) = record_events();
        let monitor = Monitor::start(delivery).unwrap();
        let store = store_session();
        // This test thread has no delivery of its own; the callbacks must not find the
        // monitor's, which lives on the monitor thread only.
        console_user_changed(store.0.cast_mut(), ptr::null(), ptr::null_mut());
        system_power_changed(ptr::null_mut(), 0, IO_MESSAGE_SYSTEM_HAS_POWERED_ON, ptr::null_mut());
        let stray = events.recv_timeout(Duration::from_millis(200));
        assert!(
            stray.is_err(),
            "(callbacks off the monitor thread): expected no event | received: {stray:?}"
        );
        drop_promptly(monitor);
    }

    #[test]
    fn the_monitor_thread_holds_a_root_power_domain_to_acknowledge_on() {
        let (delivery, _events) = record_events();
        let monitor = Monitor::start(delivery).unwrap();
        assert_ne!(
            monitor.root_power_domain, 0,
            "(ROOT_POWER_DOMAIN after Subscriptions::create): expected a connection | received: 0"
        );
        drop_promptly(monitor);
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
