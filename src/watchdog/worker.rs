//! The thread that writes records and sends alerts, off the sampling loop (#91).
//!
//! Why: a notify command may take 20 s and there is one per alert. In the loop, three
//! slow ones would blind the watchdog for a minute, at the moment processes grow.
//! What: [`Worker::queue`] hands one look's outcome to the thread through a bounded
//! queue and never waits. The thread runs [`alert::persist`]. An alert record that was
//! not written counts as lost, whatever the cause: a failed append, a full queue, a
//! thread that is gone, or a stop that ran out of time. [`Worker::take_lost`] hands the
//! count to the look log.
//! Test: `src/watchdog/tests/worker.rs`.
// See #91

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, channel, sync_channel};
use std::time::Duration;

use super::Outcome;
use super::alert::{self, Files, Notifier};
use super::log;

/// Most looks with something to write that may wait for the thread.
pub const QUEUE: usize = 64;

/// The sampling loop's side of the thread.
pub struct Worker {
    tx: Option<SyncSender<Outcome>>,
    /// Closed when the thread ends.
    done: Receiver<()>,
    lost: Arc<AtomicU64>,
    /// Alerts queued or in hand, whose record is not decided yet.
    pending: Arc<AtomicU64>,
}

impl Worker {
    pub fn start(files: Files, mut notifier: Box<dyn Notifier + Send>, queue: usize) -> Worker {
        let (tx, rx) = sync_channel::<Outcome>(queue);
        let (done_tx, done) = channel::<()>();
        let lost = Arc::new(AtomicU64::new(0));
        let pending = Arc::new(AtomicU64::new(0));
        let (l, p) = (lost.clone(), pending.clone());
        let spawned = std::thread::Builder::new()
            .name("watchdog-alerts".to_string())
            .spawn(move || {
                let _open = done_tx;
                for out in rx {
                    let alerts = out.alerts.len() as u64;
                    let written = alert::persist(&out, &files, notifier.as_mut()).len() as u64;
                    l.fetch_add(alerts - written, Ordering::SeqCst);
                    p.fetch_sub(alerts, Ordering::SeqCst);
                }
            });
        // With no thread the queue has no reader: every alert then counts as lost.
        if let Err(e) = spawned {
            log::say(&format!("agentdog watchdog: alert thread not started: {e}"));
        }
        Worker {
            tx: Some(tx),
            done,
            lost,
            pending,
        }
    }

    /// Queues what `out` has to write; returns at once.
    pub fn queue(&self, out: Outcome) {
        if out.traces.is_empty() && out.alerts.is_empty() {
            return;
        }
        let alerts = out.alerts.len() as u64;
        self.pending.fetch_add(alerts, Ordering::SeqCst);
        let sent = self.tx.as_ref().is_some_and(|tx| tx.try_send(out).is_ok());
        if !sent {
            self.pending.fetch_sub(alerts, Ordering::SeqCst);
            self.lost.fetch_add(alerts, Ordering::SeqCst);
            log::say(&format!(
                "agentdog watchdog: record queue full or closed: {alerts} alerts not written"
            ));
        }
    }

    /// Alert records lost since the last call.
    pub fn take_lost(&self) -> u64 {
        self.lost.swap(0, Ordering::SeqCst)
    }

    /// Takes no more, waits up to `bound` for the thread to finish, and returns the
    /// records lost by then. One still in hand counts as lost: the process ends now.
    pub fn stop(&mut self, bound: Duration) -> u64 {
        self.tx = None;
        let late = self.done.recv_timeout(bound) == Err(RecvTimeoutError::Timeout);
        let pending = self.pending.load(Ordering::SeqCst);
        if late || pending > 0 {
            log::say(&format!(
                "agentdog watchdog: stopped with {pending} alerts not written"
            ));
        }
        self.take_lost() + pending
    }
}
