//! An awaitable, staged view over a single send.
//!
//! An outgoing request goes through two send stages: hand off (the frame was actually
//! sent on air, either to a next hop or as an initial broadcast) and delivery
//! (dependent on the request: APS ACK, broadcast relay quorum, etc.). A send point can
//! decide what stage to block on (if any).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::{Mutex, Notify};

use super::{CoreInstant, DeliveryError, TxPriority};
use alloc::boxed::Box;

// Keep timestamps on the tracked send, including indirect delivery and NWK retries.
// Neither a back-filled handoff nor successful enqueue is a radio observation.
#[derive(Debug)]
pub(super) struct RadioTiming {
    start: CoreInstant,
    requested: TxPriority,
    first: Option<(CoreInstant, Option<u16>, TxPriority)>,
    attempts: u32,
    mac: Option<CoreInstant>,
    aps: Option<CoreInstant>,
}

impl RadioTiming {
    pub(super) fn new(start: CoreInstant, requested: TxPriority) -> Self {
        Self {
            start,
            requested,
            first: None,
            attempts: 0,
            mac: None,
            aps: None,
        }
    }

    pub(super) fn transmit(&mut self, now: CoreInstant, hop: Option<u16>, priority: TxPriority) {
        self.first.get_or_insert((now, hop, priority));
        self.attempts = self.attempts.saturating_add(1);
    }

    pub(super) fn mac_ack(&mut self, now: CoreInstant) {
        self.mac.get_or_insert(now);
    }

    pub(super) fn aps_ack(&mut self, now: CoreInstant) {
        self.aps.get_or_insert(now);
    }

    fn from_first(&self, end: Option<CoreInstant>) -> Option<u64> {
        end?.as_micros().checked_sub(self.first?.0.as_micros())
    }

    fn to_first(&self) -> Option<u64> {
        self.first?
            .0
            .as_micros()
            .checked_sub(self.start.as_micros())
    }
}

/// Which of a send's two verdicts a resolution supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackStage {
    /// The mesh accepted the frame (next-hop MAC ack, or the first broadcast copy on
    /// air).
    HandOff,
    /// The send's final verdict. Delivery subsumes acceptance, so it also back-fills a
    /// still-unset `handed_off` with the same result.
    Delivery,
}

/// The two write-once verdicts of a send, plus the tracker's aggregate wake.
#[derive(Debug, Default)]
struct Progress {
    handed_off: Option<Result<(), DeliveryError>>,
    delivered: Option<Result<(), DeliveryError>>,
    /// Also notified on any stage resolution, so a poller (the wire `SendTracker`) can
    /// sweep without occupying either per-stage waiter. Set via
    /// [`SendHandle::set_completion_wake`].
    completion_wake: Option<Arc<Notify>>,
}

/// The shared slot a send's outcome is written into.
///
/// Two write-once verdicts, a per-stage wake each (so the stages can be awaited
/// independently), and a cancellation flag the reactors honour. The producer and every
/// awaiter/poller share one via `Arc`.
#[derive(Debug)]
pub struct SendSlot {
    progress: Mutex<Progress>,
    pub(super) timing: Option<Box<Mutex<RadioTiming>>>,
    handed_off_wake: Notify,
    delivered_wake: Notify,
    cancelled: AtomicBool,
}

/// A non-blocking snapshot of a slot's two verdicts, taken by the wire tracker's sweep.
#[derive(Debug, Clone)]
pub struct SendProgress {
    pub handed_off: Option<Result<(), DeliveryError>>,
    pub delivered: Option<Result<(), DeliveryError>>,
}

impl SendSlot {
    fn new(timing: Option<RadioTiming>) -> Self {
        Self {
            timing: timing.map(|t| Box::new(Mutex::new(t))),
            progress: Mutex::new(Progress::default()),
            handed_off_wake: Notify::new(),
            delivered_wake: Notify::new(),
            cancelled: AtomicBool::new(false),
        }
    }

    /// Whether the send has been cancelled. Checked by each reactor before it acts on the
    /// entry holding this slot.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }

    // An early APS ack can complete the send while the MAC still has a
    // retry pending. Never send that retry once a terminal result exists.
    pub(super) fn stopped(&self) -> bool {
        self.is_cancelled() || self.progress.lock().delivered.is_some()
    }

    /// Resolve one of the send's stages, applying the write rules:
    ///
    /// 1. **First write wins** — both fields are write-once; a later write is ignored.
    /// 2. **`Ok` writes its own stage** — a `HandOff` `Ok` leaves `delivered` unset.
    /// 3. **`Err` at either stage writes both** — a failed handoff is a failed delivery.
    /// 4. **A `Delivery` write back-fills `handed_off`** if unset, with the same result,
    ///    so `handed_off().await` can never outlive the send.
    ///
    /// Rules 1, 3 and 4 collapse to: any resolution establishes `handed_off` if still
    /// unset; `delivered` is written by a `Delivery` resolution or by any failure.
    pub(crate) fn resolve(&self, stage: TrackStage, result: Result<(), DeliveryError>) {
        let (woke_handed_off, woke_delivered, completion) = {
            let mut progress = self.progress.lock();

            let woke_handed_off = progress.handed_off.is_none();
            if woke_handed_off {
                progress.handed_off = Some(result.clone());
            }

            let woke_delivered = progress.delivered.is_none()
                && (matches!(stage, TrackStage::Delivery) || result.is_err());
            if woke_delivered {
                progress.delivered = Some(result);
            }

            (
                woke_handed_off,
                woke_delivered,
                progress.completion_wake.clone(),
            )
        };

        if woke_handed_off {
            self.handed_off_wake.notify_one();
        }
        if woke_delivered {
            self.delivered_wake.notify_one();
        }
        if (woke_handed_off || woke_delivered)
            && let Some(completion) = completion
        {
            completion.notify_one();
        }
    }
}

/// An awaitable, detachable view over one send.
///
/// Cloning it is deliberately not offered: each stage has a single-waiter wake (see the
/// module docs), so a send is awaited by one task. Dropping the handle detaches — the
/// producer keeps its own `Arc` and resolves harmlessly into the slot; nothing is
/// cancelled (fire-and-forget is "drop the handle").
#[derive(Debug)]
pub struct SendHandle {
    slot: Arc<SendSlot>,
}

impl SendHandle {
    /// Create a fresh slot and a handle over it. The caller passes the returned
    /// `Arc<SendSlot>` into the send's [`TxOutcome::Track`](super::TxOutcome::Track) so
    /// the producer and this handle share it.
    pub(crate) fn new() -> (Self, Arc<SendSlot>) {
        Self::with_timing(None)
    }

    /// Emit one bounded summary at terminal sweep. No frame contents or EUI64.
    pub fn log_radio_timing(&self, request_id: u16) {
        if let Some(timing) = &self.slot.timing {
            let t = timing.lock();
            tracing::info!(
                request_id,
                requested = ?t.requested,
                effective = ?t.first.map(|f| f.2),
                first_hop = t.first.and_then(|f| f.1),
                attempts = t.attempts,
                to_first_tx_us = t.to_first(),
                tx_to_mac_ack_us = t.from_first(t.mac),
                tx_to_aps_ack_us = t.from_first(t.aps),
                "Zigbee radio timing"
            );
        }
    }

    pub(super) fn with_timing(timing: Option<RadioTiming>) -> (Self, Arc<SendSlot>) {
        let slot = Arc::new(SendSlot::new(timing));
        (Self { slot: slot.clone() }, slot)
    }

    /// Await the mesh accepting the (first) frame: the next-hop MAC ack of a unicast, or
    /// the first broadcast copy reaching the air. Resolves early with the terminal error
    /// if the send fails before it is ever accepted.
    pub async fn handed_off(&self) -> Result<(), DeliveryError> {
        loop {
            // Arm the wake before checking, so a resolution between the check and the
            // await is not lost. Bind the snapshot to a local so the guard drops before
            // the await.
            let wait = self.slot.handed_off_wake.notified();
            let resolved = self.slot.progress.lock().handed_off.clone();
            if let Some(result) = resolved {
                return result;
            }
            wait.await;
        }
    }

    /// Await the send's final verdict: the end-to-end APS ack for an ack unicast, the
    /// next-hop acceptance for a no-ack unicast, or the passive-ack quorum for a
    /// broadcast/groupcast.
    pub async fn delivered(&self) -> Result<(), DeliveryError> {
        loop {
            let wait = self.slot.delivered_wake.notified();
            let resolved = self.slot.progress.lock().delivered.clone();
            if let Some(result) = resolved {
                return result;
            }
            wait.await;
        }
    }

    /// A non-blocking snapshot of both stages, what the wire tracker sweeps with. Never
    /// occupies either per-stage waiter.
    pub fn status(&self) -> SendProgress {
        let progress = self.slot.progress.lock();
        SendProgress {
            handed_off: progress.handed_off.clone(),
            delivered: progress.delivered.clone(),
        }
    }

    /// Cancel outstanding stages now. Queue cleanup is lazy. A transmission
    /// already handed to the radio cannot be recalled.
    pub fn cancel(&self) {
        self.slot.cancelled.store(true, Ordering::Relaxed);
        self.slot
            .resolve(TrackStage::Delivery, Err(DeliveryError::Cancelled));
    }

    /// Register the tracker's aggregate wake, notified on any stage resolution in
    /// addition to the per-stage wakes. Set once, by the tracker, after the send returns;
    /// the slot may already be resolved, so the tracker self-notifies once after
    /// registration and re-checks.
    pub fn set_completion_wake(&self, wake: Arc<Notify>) {
        self.slot.progress.lock().completion_wake = Some(wake);
    }
}

#[cfg(test)]
mod timing_tests {
    use super::super::{SendKind, SendRequest, TxOutcome};
    use super::*;
    use crate::frame_token::{TrafficClass, take};
    use alloc::collections::BinaryHeap;
    use ziggurat_ieee_802154::Ieee802154Frame;

    #[test]
    fn first_attempt_survives_retry_and_ack_does_not_invent_mac() {
        let at = CoreInstant::from_micros;
        let mut t = RadioTiming::new(at(100), TxPriority::UserHigh);
        assert_eq!(t.to_first(), None);
        assert_eq!(t.from_first(t.aps), None);
        t.transmit(at(150), Some(42), TxPriority::StackCritical);
        t.transmit(at(200), Some(43), TxPriority::UserHigh);
        assert_eq!(
            t.first,
            Some((at(150), Some(42), TxPriority::StackCritical))
        );
        assert_eq!(t.attempts, 2);
        t.aps_ack(at(700));
        t.aps_ack(at(750));
        assert_eq!(t.to_first(), Some(50));
        assert_eq!(t.from_first(t.aps), Some(550));
        assert_eq!(t.from_first(t.mac), None);
        t.mac_ack(at(720));
        assert_eq!(t.from_first(t.mac), Some(570));
        assert_eq!(t.from_first(Some(at(149))), None);
    }

    #[test]
    fn host_high_passes_normal_but_preserves_stack_priority_and_fifo() {
        let mut queue = BinaryHeap::new();
        for (seq, priority) in [
            TxPriority::from_host(0),
            TxPriority::from_host(1),
            TxPriority::from_host(1),
            TxPriority::StackCritical,
        ]
        .into_iter()
        .enumerate()
        {
            let frame = Ieee802154Frame::from_bytes_without_fcs(&[2, 0, 1]).unwrap();
            queue.push(SendRequest {
                seq: seq as u32,
                priority,
                kind: Box::new(SendKind::Raw { frame }),
                outcome: TxOutcome::Discard,
                token: take(TrafficClass::Host).unwrap(),
            });
        }
        for expected in [3, 1, 2, 0] {
            assert_eq!(queue.pop().unwrap().seq, expected);
        }
    }
}
