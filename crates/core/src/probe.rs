//! Measures how long a connection survives without traffic. The server derives the keepalive
//! interval from the result.

use std::{sync::Arc, time::Duration};

use serde::Serialize;
use tokio::{task::JoinSet, time::timeout};
use tunnel_proto::Mode;

use crate::{
    dial::{DialError, Request},
    engine::Shared,
};

/// Idle times tested in parallel, in seconds.
pub const STEPS: [u16; 16] = [15, 30, 45, 60, 90, 120, 150, 180, 240, 300, 420, 600, 900, 1200, 1500, 1800];
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub idle_seconds: u16,
    pub alive: bool,
}

/// Sends one byte before and after `idle`; both must come back.
async fn survives(shared: &Arc<Shared>, idle: u16) -> Result<bool, DialError> {
    let request = Request::control(Mode::Probe, vec![1]);
    let mut opened = shared.dialer.open(&request, Duration::from_secs(30)).await?;
    let conn = &mut opened.conn;
    let mut echo = Vec::new();
    let steps = async {
        if !matches!(timeout(ANSWER_TIMEOUT, conn.recv(&mut echo)).await, Ok(Ok(true))) {
            return false;
        }
        // Receiving anything here means the connection was closed early.
        if timeout(Duration::from_secs(idle.into()), conn.recv(&mut echo)).await.is_ok() {
            return false;
        }
        conn.send_all(&[2]).await.is_ok() && matches!(timeout(ANSWER_TIMEOUT, conn.recv(&mut echo)).await, Ok(Ok(true)))
    };
    tokio::select! {
        alive = steps => Ok(alive),
        () = opened.epoch.cancelled() => Err(DialError::NetworkChanged),
    }
}

/// Tests idle times up to `max_seconds`. Once one fails, longer ones are pointless and stop.
pub(crate) async fn run(shared: Arc<Shared>, max_seconds: u16) -> Result<Vec<ProbeResult>, DialError> {
    let mut running = JoinSet::new();
    for idle in STEPS.into_iter().filter(|step| *step <= max_seconds) {
        let shared = shared.clone();
        running.spawn(async move { (idle, survives(&shared, idle).await) });
    }
    let mut results = Vec::new();
    while let Some(Ok((idle_seconds, result))) = running.join_next().await {
        let alive = result?;
        results.push(ProbeResult { idle_seconds, alive });
        if !alive {
            break;
        }
    }
    results.sort_by_key(|result| result.idle_seconds);
    Ok(results)
}

/// Longest idle time for which that step and all shorter ones survived.
pub(crate) fn alive_seconds(results: &[ProbeResult]) -> Option<u16> {
    results.iter().take_while(|result| result.alive).last().map(|result| result.idle_seconds)
}
