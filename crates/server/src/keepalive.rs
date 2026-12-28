//! Keeps the idle connections of one device alive at common moments, so that the phone's radio
//! wakes once for all of them.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use atomic_waker::AtomicWaker;
use tokio::{
    sync::Notify,
    time::{Instant, sleep_until},
};
use tunnel_proto::relay::Command;

/// Traffic within this time before a tick makes a ping pointless.
const JUST_ACTIVE_MS: u64 = 1000;

pub struct Slot {
    keep: bool,
    last_activity: AtomicU64,
    ping: AtomicBool,
    abort: AtomicBool,
    waker: AtomicWaker,
}

impl Slot {
    pub fn poll_command(&self, cx: &mut Context<'_>) -> Poll<Command> {
        self.waker.register(cx.waker());
        if self.abort.load(Ordering::Acquire) {
            return Poll::Ready(Command::Abort);
        }
        if self.ping.swap(false, Ordering::AcqRel) {
            return Poll::Ready(Command::Ping);
        }
        Poll::Pending
    }
}

#[derive(Default)]
struct Group {
    slots: HashMap<u64, Arc<Slot>>,
    next_id: u64,
    running: bool,
}

pub struct Keepalive {
    base: Instant,
    interval_ms: AtomicU64,
    last_tick: AtomicU64,
    earlier: Notify,
    group: Mutex<Group>,
}

/// Membership of one connection.
pub struct Member {
    keepalive: Arc<Keepalive>,
    id: u64,
    pub slot: Arc<Slot>,
}

impl Drop for Member {
    fn drop(&mut self) {
        self.keepalive.group.lock().unwrap().slots.remove(&self.id);
    }
}

impl Member {
    /// Records traffic in either direction.
    pub fn touch(&self) {
        self.slot.last_activity.store(self.keepalive.now(), Ordering::Relaxed);
    }

    /// A notification wakes the phone even when the application sends nothing back.
    /// Only move the group if all other streams are quiet push streams near their deadline.
    pub(crate) fn on_download(&self) {
        if !self.slot.keep {
            return self.touch();
        }
        let clock = &self.keepalive;
        let now = clock.now();
        let previous = self.slot.last_activity.load(Ordering::Relaxed);
        self.slot.last_activity.store(now, Ordering::Relaxed);
        // Check only the first chunk after a gap, not every read in a bulk transfer.
        if now.saturating_sub(previous) < JUST_ACTIVE_MS {
            return;
        }
        let interval = clock.interval_ms.load(Ordering::Relaxed);
        if now.saturating_sub(clock.last_tick.load(Ordering::Relaxed)) * 2 < interval {
            return;
        }
        let group = clock.group.lock().unwrap();
        let count = group.slots.len() as u64;
        if count < 2 {
            return;
        }
        // We send N-1 pings instead of N. Waiting at least (N-1)/N of the interval
        // bounds the ping rate by that of an idle group, even with periodic notifications.
        let minimum = interval - interval / count;
        if now.saturating_sub(clock.last_tick.load(Ordering::Relaxed)) < minimum {
            return;
        }
        for (&id, slot) in &group.slots {
            if id == self.id {
                continue;
            }
            if !slot.keep || now.saturating_sub(slot.last_activity.load(Ordering::Relaxed)) < minimum {
                return;
            }
        }
        clock.tick(&group);
    }

    /// Data from the device means its radio is awake. If at least half the interval has passed,
    /// pinging now replaces a wake-up later.
    pub fn on_device_data(&self) {
        let keepalive = &self.keepalive;
        let last = keepalive.last_tick.load(Ordering::Relaxed);
        if keepalive.now().saturating_sub(last) * 2 >= keepalive.interval_ms.load(Ordering::Relaxed) {
            keepalive.tick(&keepalive.group.lock().unwrap());
        }
    }
}

impl Keepalive {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            base: Instant::now(),
            interval_ms: AtomicU64::new(0),
            last_tick: AtomicU64::new(0),
            earlier: Notify::new(),
            group: Mutex::default(),
        })
    }

    fn now(&self) -> u64 {
        self.base.elapsed().as_millis() as u64
    }

    /// Adds a connection. `interval` applies to the whole device from now on.
    pub fn join(self: &Arc<Self>, keep: bool, interval: Duration) -> Member {
        let interval = interval.as_millis() as u64;
        let slot = Arc::new(Slot {
            keep,
            last_activity: AtomicU64::new(self.now()),
            ping: AtomicBool::new(false),
            abort: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        });
        let mut group = self.group.lock().unwrap();
        let previous = self.interval_ms.swap(interval, Ordering::Relaxed);
        if group.slots.is_empty() {
            // The previous network may have lost its last stream while run() was asleep.
            self.last_tick.store(self.now(), Ordering::Relaxed);
        }
        let id = group.next_id;
        group.next_id += 1;
        group.slots.insert(id, slot.clone());
        if !group.running {
            group.running = true;
            tokio::spawn(self.clone().run());
        } else if interval < previous {
            // notify_one retains a permit even if run() hasn't started waiting yet.
            self.earlier.notify_one();
        }
        Member { keepalive: self.clone(), id, slot }
    }

    async fn run(self: Arc<Self>) {
        loop {
            let due = self.last_tick.load(Ordering::Relaxed) + self.interval_ms.load(Ordering::Relaxed);
            tokio::select! {
                () = self.earlier.notified() => continue,
                () = sleep_until(self.base + Duration::from_millis(due)) => {}
            }
            let mut group = self.group.lock().unwrap();
            if group.slots.is_empty() {
                group.running = false;
                return;
            }
            // Traffic may have moved the tick while we slept.
            let last = self.last_tick.load(Ordering::Relaxed);
            let interval = self.interval_ms.load(Ordering::Relaxed);
            let now = self.now();
            if now >= last + interval {
                // Downlink notifications can refresh every push stream without any device data.
                // Keep one group deadline, bounded by the least recently active stream. Don't
                // move idle-close ticks or chase the immediate PONGs from the previous tick.
                let oldest = group.slots.values().try_fold(now, |oldest, slot| {
                    let active = slot.last_activity.load(Ordering::Relaxed);
                    (slot.keep && active > last + JUST_ACTIVE_MS).then_some(oldest.min(active))
                });
                if let Some(oldest) = oldest
                    && oldest + interval > now
                {
                    self.last_tick.store(oldest, Ordering::Relaxed);
                } else {
                    self.tick(&group);
                }
            }
        }
    }

    /// Pings kept connections and closes the others that were idle for a full interval.
    fn tick(&self, group: &Group) {
        let now = self.now();
        let interval = self.interval_ms.load(Ordering::Relaxed);
        self.last_tick.store(now, Ordering::Relaxed);
        for slot in group.slots.values() {
            let idle = now.saturating_sub(slot.last_activity.load(Ordering::Relaxed));
            let command = match slot.keep {
                true if idle >= JUST_ACTIVE_MS => &slot.ping,
                false if idle >= interval => &slot.abort,
                _ => continue,
            };
            command.store(true, Ordering::Release);
            slot.waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;

    const INTERVAL: Duration = Duration::from_secs(40);

    async fn next(member: &Member) -> Command {
        poll_fn(|cx| member.slot.poll_command(cx)).await
    }

    #[tokio::test(start_paused = true)]
    async fn all_kept_connections_are_pinged_at_the_same_moment() {
        let keepalive = Keepalive::new();
        let a = keepalive.join(true, INTERVAL);
        tokio::time::sleep(Duration::from_secs(13)).await;
        let b = keepalive.join(true, INTERVAL);
        let start = Instant::now();
        for _ in 0..3 {
            assert!(matches!(tokio::join!(next(&a), next(&b)), (Command::Ping, Command::Ping)));
        }
        let elapsed = start.elapsed().as_secs();
        assert!((107..=108).contains(&elapsed), "{elapsed}");
    }

    #[tokio::test(start_paused = true)]
    async fn unmarked_connections_are_closed_once_idle_for_an_interval() {
        let keepalive = Keepalive::new();
        let kept = keepalive.join(true, INTERVAL);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let idle = keepalive.join(false, INTERVAL);
        let start = Instant::now();
        assert!(matches!(next(&idle).await, Command::Abort));
        assert_eq!(start.elapsed().as_secs(), 79);
        assert!(matches!(next(&kept).await, Command::Ping));
    }

    #[tokio::test(start_paused = true)]
    async fn device_traffic_pulls_the_ping_forward() {
        let keepalive = Keepalive::new();
        let push = keepalive.join(true, INTERVAL);
        let web = keepalive.join(false, INTERVAL);
        tokio::time::sleep(Duration::from_secs(10)).await;
        web.on_device_data();
        assert!(tokio::time::timeout(Duration::ZERO, next(&push)).await.is_err(), "too early");
        tokio::time::sleep(Duration::from_secs(12)).await;
        web.on_device_data();
        assert!(matches!(tokio::time::timeout(Duration::ZERO, next(&push)).await, Ok(Command::Ping)));
        // The regular ping moves by a full interval.
        let start = Instant::now();
        assert!(matches!(next(&push).await, Command::Ping));
        assert_eq!(start.elapsed(), INTERVAL);
    }

    #[tokio::test(start_paused = true)]
    async fn notifications_defer_the_group_only_until_the_oldest_deadline() {
        let keepalive = Keepalive::new();
        let a = keepalive.join(true, INTERVAL);
        let b = keepalive.join(true, INTERVAL);
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(12)).await;
        a.touch();
        tokio::time::sleep(Duration::from_secs(16)).await;
        b.touch();
        assert!(matches!(tokio::join!(next(&a), next(&b)), (Command::Ping, Command::Ping)));
        assert_eq!(start.elapsed().as_secs(), 52);

        // More downlink on b cannot postpone a's next ping.
        tokio::time::sleep(Duration::from_secs(30)).await;
        b.touch();
        assert!(matches!(next(&a).await, Command::Ping));
        assert_eq!(start.elapsed().as_secs(), 92);
    }

    #[tokio::test(start_paused = true)]
    async fn downlink_shares_a_wakeup_with_quiet_push_streams() {
        let clock = Keepalive::new();
        let notified = clock.join(true, INTERVAL);
        let quiet = clock.join(true, INTERVAL);
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(15)).await;
        notified.on_download();
        assert!(tokio::time::timeout(Duration::ZERO, next(&quiet)).await.is_err());
        tokio::time::sleep(Duration::from_secs(15)).await;
        notified.on_download();
        assert!(matches!(tokio::time::timeout(Duration::ZERO, next(&quiet)).await, Ok(Command::Ping)));
        assert!(tokio::time::timeout(Duration::ZERO, next(&notified)).await.is_err());
        // The original deadline must not wake either stream again.
        assert!(matches!(tokio::join!(next(&notified), next(&quiet)), (Command::Ping, Command::Ping)));
        assert_eq!(start.elapsed().as_secs(), 70);
    }

    #[tokio::test(start_paused = true)]
    async fn larger_groups_wait_longer_before_pulling_pings_forward() {
        let clock = Keepalive::new();
        let group: Vec<_> = (0..5).map(|_| clock.join(true, INTERVAL)).collect();
        tokio::time::sleep(Duration::from_secs(30)).await;
        group[0].on_download();
        assert!(tokio::time::timeout(Duration::ZERO, next(&group[1])).await.is_err());
        tokio::time::sleep(Duration::from_secs(3)).await;
        group[0].on_download();
        for peer in &group[1..] {
            assert!(matches!(tokio::time::timeout(Duration::ZERO, next(peer)).await, Ok(Command::Ping)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn downlink_leaves_mixed_groups_and_recent_peers_on_schedule() {
        for keep in [false, true] {
            let clock = Keepalive::new();
            let notified = clock.join(true, INTERVAL);
            let quiet = clock.join(true, INTERVAL);
            let other = clock.join(keep, INTERVAL);
            let start = Instant::now();
            tokio::time::sleep(Duration::from_secs(20)).await;
            if keep {
                other.touch();
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
            notified.on_download();
            assert!(matches!(next(&quiet).await, Command::Ping));
            assert_eq!(start.elapsed().as_secs(), 40);
            if !keep {
                assert!(matches!(next(&other).await, Command::Abort));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn shorter_interval_rearms_the_sleeping_group() {
        for overlap in [false, true] {
            let clock = Keepalive::new();
            let mut wifi = Some(clock.join(true, Duration::from_secs(300)));
            tokio::time::sleep(Duration::from_secs(15)).await;
            if !overlap {
                wifi.take();
            }
            let start = Instant::now();
            let cellular = clock.join(true, INTERVAL);
            assert!(matches!(next(&cellular).await, Command::Ping));
            // Overlapping streams retain the previous group deadline. An empty group starts fresh.
            assert_eq!(start.elapsed().as_secs(), if overlap { 25 } else { 40 });
            drop(wifi);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn longer_interval_does_not_fire_at_the_old_deadline() {
        let clock = Keepalive::new();
        let cellular = clock.join(true, INTERVAL);
        tokio::time::sleep(Duration::from_secs(15)).await;
        drop(cellular);
        let start = Instant::now();
        let wifi = clock.join(true, Duration::from_secs(300));
        assert!(matches!(next(&wifi).await, Command::Ping));
        assert_eq!(start.elapsed().as_secs(), 300);
    }

    #[tokio::test(start_paused = true)]
    async fn no_timer_runs_without_connections() {
        let keepalive = Keepalive::new();
        drop(keepalive.join(true, INTERVAL));
        tokio::time::sleep(INTERVAL * 2).await;
        assert!(!keepalive.group.lock().unwrap().running);
        let again = keepalive.join(true, INTERVAL);
        assert!(matches!(next(&again).await, Command::Ping));
    }
}
