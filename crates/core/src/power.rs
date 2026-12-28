//! Radio-saving policies: batching small writes while the screen is off, and learning which
//! connections are worth keeping alive.

use std::{
    collections::{BTreeSet, HashMap},
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use tokio::{task::JoinHandle, time::Instant};

const MAX_HOLD: Duration = Duration::from_secs(1);
/// After traffic the radio stays awake, so sending more costs little.
const RADIO_AWAKE_MS: u64 = 2000;
const BULK: usize = 4096;

#[derive(Default)]
struct Held {
    wakers: Vec<Waker>,
    timer: Option<JoinHandle<()>>,
}

/// One gate for the whole process: held writes leave together.
pub(crate) struct SendGate {
    base: Instant,
    batching: AtomicBool,
    last_activity_ms: AtomicU64,
    has_held: AtomicBool,
    held: Mutex<Held>,
}

impl SendGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            batching: AtomicBool::new(false),
            last_activity_ms: AtomicU64::new(0),
            has_held: AtomicBool::new(false),
            held: Mutex::default(),
        })
    }

    fn now_ms(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    fn release(&self, expired: Option<tokio::task::Id>) {
        let wakers = {
            let mut held = self.held.lock().unwrap();
            if let Some(id) = expired {
                // abort() cannot stop a timer already running on another worker.
                if held.timer.as_ref().map(JoinHandle::id) != Some(id) {
                    return;
                }
                held.timer = None;
                self.last_activity_ms.store(self.now_ms(), Ordering::SeqCst);
            } else if let Some(timer) = held.timer.take() {
                timer.abort();
            }
            self.has_held.store(false, Ordering::SeqCst);
            std::mem::take(&mut held.wakers)
        };
        wakers.into_iter().for_each(Waker::wake);
    }

    pub fn set_interactive(&self, on: bool) {
        self.batching.store(!on, Ordering::SeqCst);
        if on {
            self.release(None);
        }
    }

    pub fn is_interactive(&self) -> bool {
        !self.batching.load(Ordering::Relaxed)
    }

    /// Records traffic on any outer connection and lets held data go along.
    pub fn note_activity(&self) {
        self.last_activity_ms.store(self.now_ms(), Ordering::SeqCst);
        if self.has_held.load(Ordering::SeqCst) {
            self.release(None);
        }
    }

    fn may_send(&self, pending: usize) -> bool {
        !self.batching.load(Ordering::SeqCst)
            || pending > BULK
            || self.now_ms().saturating_sub(self.last_activity_ms.load(Ordering::SeqCst)) < RADIO_AWAKE_MS
    }

    pub fn poll_permit(self: &Arc<Self>, cx: &mut Context<'_>, pending: usize) -> Poll<()> {
        if !self.may_send(pending) {
            let mut held = self.held.lock().unwrap();
            self.has_held.store(true, Ordering::SeqCst);
            // Activity noted before `has_held` was set would not have released us.
            if !self.may_send(pending) {
                if !held.wakers.iter().any(|waker| waker.will_wake(cx.waker())) {
                    held.wakers.push(cx.waker().clone());
                }
                if held.timer.is_none() {
                    let gate = self.clone();
                    held.timer = Some(tokio::spawn(async move {
                        tokio::time::sleep(MAX_HOLD).await;
                        gate.release(Some(tokio::task::id()));
                    }));
                }
                return Poll::Pending;
            }
        }
        self.note_activity();
        Poll::Ready(())
    }
}

const RECONNECT_WITHIN: Duration = Duration::from_secs(10);
const RECONNECTS_TO_KEEP: u32 = 2;
const MAX_LEARNED: usize = 256;

struct Learned {
    /// Taken by the first reconnect: one close explains one reconnect, however many connections
    /// the application opens.
    closed_at: Option<Instant>,
    reconnects: u32,
}

/// Decides which connections the server should keep alive. Closing an idle connection only saves
/// power if the application does not immediately open it again.
#[derive(Default)]
pub(crate) struct KeepList {
    learned: Mutex<HashMap<SocketAddr, Learned>>,
}

impl KeepList {
    pub fn on_idle_close(&self, target: SocketAddr) {
        let mut learned = self.learned.lock().unwrap();
        if learned.len() >= MAX_LEARNED && !learned.contains_key(&target) {
            let oldest = learned.iter().min_by_key(|(_, entry)| entry.closed_at).map(|(target, _)| *target);
            if let Some(oldest) = oldest {
                learned.remove(&oldest);
            }
        }
        let entry = learned.entry(target).or_insert(Learned { closed_at: None, reconnects: 0 });
        entry.closed_at = Some(Instant::now());
    }

    pub fn on_open(&self, target: SocketAddr, keep_ports: &BTreeSet<u16>) -> bool {
        if keep_ports.contains(&target.port()) {
            return true;
        }
        let mut learned = self.learned.lock().unwrap();
        let Some(entry) = learned.get_mut(&target) else { return false };
        if entry.closed_at.take().is_some_and(|at| at.elapsed() <= RECONNECT_WITHIN) {
            entry.reconnects += 1;
        }
        entry.reconnects >= RECONNECTS_TO_KEEP
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    async fn permit(gate: &Arc<SendGate>, pending: usize) -> Duration {
        let start = Instant::now();
        poll_fn(|cx| gate.poll_permit(cx, pending)).await;
        start.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn small_writes_wait_only_while_the_screen_is_off_and_the_radio_idle() {
        let gate = SendGate::new();
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(permit(&gate, 10).await, Duration::ZERO);
        gate.set_interactive(false);
        assert_eq!(permit(&gate, 10).await, Duration::ZERO, "radio is still awake");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(permit(&gate, 5000).await, Duration::ZERO, "bulk data is not held");
        tokio::time::sleep(Duration::from_secs(3)).await;
        let held = permit(&gate, 10).await;
        assert!((MAX_HOLD..MAX_HOLD * 2).contains(&held), "{held:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn held_writes_leave_together() {
        for trigger in 0..2 {
            let gate = SendGate::new();
            gate.set_interactive(false);
            tokio::time::sleep(Duration::from_secs(5)).await;
            let release = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                if trigger == 0 { gate.note_activity() } else { gate.set_interactive(true) }
            };
            let (a, b, ()) = tokio::join!(permit(&gate, 1), permit(&gate, 2), release);
            assert!(a == b && a < Duration::from_millis(400), "{a:?} {b:?}");
            // More than two seconds after release, but less than two seconds after
            // the cancelled deadline: the next small write must wait a full hold.
            gate.set_interactive(false);
            tokio::time::sleep(Duration::from_millis(RADIO_AWAKE_MS + 100)).await;
            assert!(permit(&gate, 3).await >= MAX_HOLD);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connections_reopened_twice_after_idle_close_are_kept() {
        let list = KeepList::default();
        let ports = BTreeSet::from([5228]);
        let target: SocketAddr = "1.2.3.4:443".parse().unwrap();
        assert!(list.on_open("1.2.3.4:5228".parse().unwrap(), &ports));
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!list.on_open(target, &ports));
        list.on_idle_close(target);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(!list.on_open(target, &ports), "a late reconnect does not count");
        list.on_idle_close(target);
        assert!(!list.on_open(target, &ports));
        assert!(!list.on_open(target, &ports), "parallel connections count once");
        list.on_idle_close(target);
        assert!(list.on_open(target, &ports));
        assert!(list.on_open(target, &ports));
    }
}
