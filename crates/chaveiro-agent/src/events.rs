// SPDX-License-Identifier: GPL-3.0-or-later

//! [`EventHub`]: the daemon's side of `watch`. Each subscription is a control connection
//! that waits for events; the hub hands every event to all of them.
//!
//! The hub never waits for a subscriber. Each has a short queue, and one whose queue is
//! full is dropped: its connection closes, and the client reads the state again when it
//! subscribes again. A slow window cannot hold up a signature that unlocked a key.

use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use chaveiro_platform::ipc::Stream;
use chaveiro_proto::{ControlError, ErrorCode, Event, write_event};

/// Subscriptions served at once to clients other than the daemon's own window. Each
/// holds a control connection for as long as it lasts: the rest stay for requests.
pub(crate) const MAX_SUBSCRIBERS: usize = 4;

/// Subscriptions the daemon's own window may hold on top of those. It needs one; the
/// second covers the moment it subscribes again before the hub saw the first one end.
const MAX_WINDOW_SUBSCRIBERS: usize = 2;

/// Events a subscriber may have waiting before it is dropped. A change sends two or three
/// at most, so a client that is reading never comes near.
const QUEUE_LENGTH: usize = 16;

/// How often a subscription with nothing to send checks that its client is still there.
const HANG_UP_CHECK: Duration = Duration::from_secs(5);

/// One subscriber as the hub holds it.
#[derive(Debug)]
struct Subscriber {
    events: SyncSender<Event>,
    /// Dead once the [`Subscription`] is dropped, before any event shows it.
    alive: Weak<()>,
    /// The daemon's own window: it alone hears [`Event::Raise`].
    window: bool,
}

/// The receiving end of a subscription. Dropping it ends the subscription.
#[derive(Debug)]
pub(crate) struct Subscription {
    events: Receiver<Event>,
    _alive: Arc<()>,
}

#[cfg(test)]
impl Subscription {
    /// The events waiting, without waiting for more.
    pub(crate) fn queued(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }
}

/// Hands every event to every subscriber.
#[derive(Debug, Default)]
pub(crate) struct EventHub {
    subscribers: Mutex<Vec<Subscriber>>,
}

impl EventHub {
    /// A new subscription, for the daemon's own window when `window` is true, or a
    /// refusal when [`MAX_SUBSCRIBERS`] are served already.
    pub(crate) fn subscribe(&self, window: bool) -> Result<Subscription, ControlError> {
        let mut subscribers = self.subscribers.lock().unwrap_or_else(PoisonError::into_inner);
        subscribers.retain(|subscriber| subscriber.alive.strong_count() > 0);
        // Counted apart, so that other clients cannot take the window's places.
        let (kind, limit) = if window {
            ("subscriptions of the window", MAX_WINDOW_SUBSCRIBERS)
        } else {
            ("subscriptions", MAX_SUBSCRIBERS)
        };
        let held = subscribers.iter().filter(|subscriber| subscriber.window == window).count();
        if held >= limit {
            return Err(ControlError::new(
                ErrorCode::Failed,
                format!(
                    "(watch): expected at most {limit} {kind} at once | received: {}",
                    held + 1
                ),
            )
            .with_reason("too-many-watchers"));
        }
        let (events, receiver) = mpsc::sync_channel(QUEUE_LENGTH);
        let alive = Arc::new(());
        subscribers.push(Subscriber { events, alive: Arc::downgrade(&alive), window });
        Ok(Subscription { events: receiver, _alive: alive })
    }

    /// Hands `event` to every subscriber, and drops the ones that are gone or behind.
    pub(crate) fn publish(&self, event: &Event) {
        self.publish_to(event, |_| true);
    }

    /// Hands `event` to the subscriptions of the daemon's own window.
    pub(crate) fn publish_to_window(&self, event: &Event) {
        self.publish_to(event, |subscriber| subscriber.window);
    }

    fn publish_to(&self, event: &Event, wanted: impl Fn(&Subscriber) -> bool) {
        let mut subscribers = self.subscribers.lock().unwrap_or_else(PoisonError::into_inner);
        subscribers.retain(|subscriber| {
            !wanted(subscriber) || subscriber.events.try_send(event.clone()).is_ok()
        });
    }
}

/// Where a subscription writes its events: the control connection, in the daemon.
pub(crate) trait EventSink {
    /// Writes one event line.
    fn send(&mut self, event: &Event) -> io::Result<()>;
    /// Whether the client closed its end.
    fn hung_up(&self) -> bool;
}

impl EventSink for Stream {
    fn send(&mut self, event: &Event) -> io::Result<()> {
        write_event(self, event)
    }

    fn hung_up(&self) -> bool {
        self.peer_has_hung_up()
    }
}

/// Writes the events of `subscription` to `sink` until the client hangs up, a write
/// fails, or the hub drops the subscription.
pub(crate) fn forward_events(subscription: &Subscription, sink: &mut dyn EventSink) {
    forward_events_checking_every(subscription, sink, HANG_UP_CHECK);
}

fn forward_events_checking_every(
    subscription: &Subscription,
    sink: &mut dyn EventSink,
    hang_up_check: Duration,
) {
    loop {
        match subscription.events.recv_timeout(hang_up_check) {
            Ok(event) => {
                if sink.send(&event).is_err() {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if sink.hung_up() {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultChange;

    use super::*;

    /// An event sink that records what it was sent, and hangs up when told.
    #[derive(Default)]
    struct RecordingEventSink {
        sent: Vec<Event>,
        hung_up: bool,
        /// Fails every write after this many.
        fails_after: Option<usize>,
    }

    impl EventSink for RecordingEventSink {
        fn send(&mut self, event: &Event) -> io::Result<()> {
            if self.fails_after.is_some_and(|limit| self.sent.len() >= limit) {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            self.sent.push(event.clone());
            Ok(())
        }

        fn hung_up(&self) -> bool {
            self.hung_up
        }
    }

    const LOCKED: Event = Event::Vault { change: VaultChange::Locked };

    #[test]
    fn every_subscriber_hears_every_event_in_order() {
        let hub = EventHub::default();
        let first = hub.subscribe(false).unwrap();
        let second = hub.subscribe(false).unwrap();
        hub.publish(&LOCKED);
        hub.publish(&Event::SshKeys);
        for subscription in [first, second] {
            let heard: Vec<Event> = subscription.events.try_iter().collect();
            assert_eq!(heard, [LOCKED, Event::SshKeys]);
        }
    }

    #[test]
    fn only_the_window_hears_what_is_meant_for_it() {
        let hub = EventHub::default();
        let window = hub.subscribe(true).unwrap();
        let other = hub.subscribe(false).unwrap();
        hub.publish_to_window(&Event::Raise);
        hub.publish(&Event::SshKeys);
        assert_eq!(window.events.try_iter().collect::<Vec<_>>(), [Event::Raise, Event::SshKeys]);
        assert_eq!(other.events.try_iter().collect::<Vec<_>>(), [Event::SshKeys]);
    }

    #[test]
    fn a_subscriber_that_falls_behind_is_dropped_and_the_others_kept() {
        let hub = EventHub::default();
        let behind = hub.subscribe(false).unwrap();
        let reading = hub.subscribe(false).unwrap();
        for _ in 0..=QUEUE_LENGTH {
            hub.publish(&Event::SshKeys);
            assert_eq!(reading.events.try_recv(), Ok(Event::SshKeys), "(subscriber that reads)");
        }
        let queued = behind.events.try_iter().count();
        assert_eq!(queued, QUEUE_LENGTH, "(subscriber behind): expected a full queue only");
        assert_eq!(
            behind.events.try_recv(),
            Err(mpsc::TryRecvError::Disconnected),
            "(subscriber behind): expected it dropped"
        );
    }

    #[test]
    fn subscriptions_are_capped_and_a_closed_one_frees_its_place() {
        let hub = EventHub::default();
        let mut held: Vec<Subscription> =
            (0..MAX_SUBSCRIBERS).map(|_| hub.subscribe(false).unwrap()).collect();
        let refused = hub.subscribe(false).unwrap_err();
        assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"));
        assert!(
            refused.message.ends_with(&format!("received: {}", MAX_SUBSCRIBERS + 1)),
            "received: {refused}"
        );
        drop(held.pop());
        assert!(hub.subscribe(false).is_ok(), "(after one closed): expected a place");
    }

    #[test]
    fn other_clients_cannot_take_the_windows_places() {
        let hub = EventHub::default();
        let _others: Vec<Subscription> =
            (0..MAX_SUBSCRIBERS).map(|_| hub.subscribe(false).unwrap()).collect();
        let _window: Vec<Subscription> = (0..MAX_WINDOW_SUBSCRIBERS)
            .map(|_| hub.subscribe(true).expect("(window, hub full of others): expected a place"))
            .collect();
        let refused = hub.subscribe(true).unwrap_err();
        assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"));
        assert_eq!(
            refused.message,
            format!(
                "(watch): expected at most {MAX_WINDOW_SUBSCRIBERS} subscriptions of the window \
                 at once | received: {}",
                MAX_WINDOW_SUBSCRIBERS + 1
            )
        );
    }

    #[test]
    fn forwarding_ends_when_the_client_hangs_up_a_write_fails_or_the_hub_drops_it() {
        let hub = EventHub::default();
        let subscription = hub.subscribe(false).unwrap();
        hub.publish(&LOCKED);
        let mut sink = RecordingEventSink { hung_up: true, ..RecordingEventSink::default() };
        forward_events_checking_every(&subscription, &mut sink, Duration::from_millis(1));
        assert_eq!(sink.sent, [LOCKED], "(hung up): expected what was queued, then the end");

        let subscription = hub.subscribe(false).unwrap();
        hub.publish(&Event::SshKeys);
        hub.publish(&Event::Reloaded);
        let mut sink = RecordingEventSink { fails_after: Some(1), ..RecordingEventSink::default() };
        forward_events_checking_every(&subscription, &mut sink, Duration::from_secs(60));
        assert_eq!(sink.sent, [Event::SshKeys], "(write failed): expected the end");

        let subscription = hub.subscribe(false).unwrap();
        drop(hub);
        let mut sink = RecordingEventSink::default();
        forward_events_checking_every(&subscription, &mut sink, Duration::from_secs(60));
        assert!(sink.sent.is_empty(), "(hub gone): expected the end at once");
    }
}
