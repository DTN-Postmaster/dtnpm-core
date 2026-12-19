//! Contact coordinator managing scheduled contact windows for amateur radio CLAs.

pub mod cron;
pub mod endpoint;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, sleep, sleep_until};
use tracing::{debug, error, info, warn};

use hardy_async::CancellationToken;
use hardy_bpv7::eid::NodeId;

use crate::backoff::{BackoffConfig, ExponentialBackoff};

use self::cron::CronExpr;
pub use self::endpoint::ContactExecutionEndpoint;

/// Contact schedule definition.
#[derive(Debug, Clone)]
pub enum ContactSchedule {
    /// Recurring contact triggered via cron expression with active duration.
    Recurring { cron: CronExpr, duration: Duration },
    /// One-shot contact defined by start and end timestamps.
    OneShot {
        start: Option<OffsetDateTime>,
        end: Option<OffsetDateTime>,
    },
}

/// A scheduled contact target.
#[derive(Debug, Clone)]
pub struct ContactTarget {
    pub callsign: String,
    pub node_id: Option<NodeId>,
    pub schedule: ContactSchedule,
    pub grace_period: Duration,
    pub backoff: BackoffConfig,
}

/// Runtime commands for controlling an active [`ContactCoordinator`].
#[derive(Debug, Clone)]
pub enum CoordinatorCommand {
    /// Suspend scheduled cron/one-shot windows (`PAUSED_BY_USER`).
    PauseByUser,
    /// Resume scheduled windows from `PAUSED_BY_USER`.
    Resume,
    /// Disable coordinator (`DISABLED`, persisted).
    Disable,
    /// Enable coordinator from `DISABLED`.
    Enable,
    /// Trigger an immediate opportunistic contact window without modifying config.
    OpenOpportunisticWindow {
        callsign: Option<String>,
        duration: Duration,
        until_drained: bool,
    },
}

/// Live window status exposed by [`ContactCoordinator`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorWindowStatus {
    pub mode: String, // "manual" | "scheduled" | "opportunistic"
    pub suspended: bool,
    pub draining: bool,
    pub active_peer: Option<String>,
    pub remaining_sec: Option<u64>,
    pub grace_remaining_sec: Option<u64>,
    pub next_window_utc: Option<String>,
}

/// Minimum sleep duration applied on an early wakeup (`current_now < next_start`) to prevent
/// tight spin-loops caused by sub-millisecond timer jitter or wall-clock/monotonic skew.
const MIN_EARLY_WAKEUP_SLEEP: Duration = Duration::from_millis(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowStopReason {
    Completed,
    Paused,
    Disabled,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    Ready,
    Reevaluate,
    Exit,
}

type ScheduledSlot<'a> = (usize, &'a ContactTarget, OffsetDateTime, Duration);
type ScheduleEval<'a> = (Option<ScheduledSlot<'a>>, Option<ScheduledSlot<'a>>);

/// Coordinates contact schedules and drives the execution endpoint.
pub struct ContactCoordinator {
    endpoint: Arc<dyn ContactExecutionEndpoint>,
    targets: Vec<ContactTarget>,
    cmd_tx: mpsc::Sender<CoordinatorCommand>,
    cmd_rx: mpsc::Receiver<CoordinatorCommand>,
    status_tx: watch::Sender<CoordinatorWindowStatus>,
    status_rx: watch::Receiver<CoordinatorWindowStatus>,
}

impl ContactCoordinator {
    /// Creates a new contact coordinator for the given endpoint and targets.
    #[must_use]
    pub fn new(endpoint: Arc<dyn ContactExecutionEndpoint>, targets: Vec<ContactTarget>) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel(16);
        let mode = if targets.is_empty() {
            "manual".to_string()
        } else {
            "scheduled".to_string()
        };
        let (status_tx, status_rx) = watch::channel(CoordinatorWindowStatus {
            mode,
            ..Default::default()
        });
        Self {
            endpoint,
            targets,
            cmd_tx,
            cmd_rx,
            status_tx,
            status_rx,
        }
    }

    /// Returns a command sender handle for runtime pause/resume/opportunistic control.
    #[must_use]
    pub fn control_handle(&self) -> mpsc::Sender<CoordinatorCommand> {
        self.cmd_tx.clone()
    }

    /// Returns a watch receiver for observing live window status.
    #[must_use]
    pub fn status_receiver(&self) -> watch::Receiver<CoordinatorWindowStatus> {
        self.status_rx.clone()
    }

    /// Runs a single bounded contact window (scheduled or opportunistic) with jittered exponential
    /// backoff on failed `start_contact` attempts, stopping on window expiry, `max_retries`,
    /// `PauseByUser`, `Disable`, or cancellation.
    #[allow(clippy::too_many_arguments)]
    async fn run_window_with_backoff(
        endpoint: &Arc<dyn ContactExecutionEndpoint>,
        cmd_rx: &mut mpsc::Receiver<CoordinatorCommand>,
        status_tx: &watch::Sender<CoordinatorWindowStatus>,
        cancel: &CancellationToken,
        callsign: &str,
        node_id: Option<&NodeId>,
        duration: Duration,
        grace_period: Duration,
        backoff_cfg: BackoffConfig,
        mode: &str,
    ) -> WindowStopReason {
        let deadline = Instant::now() + duration;
        let mut backoff = ExponentialBackoff::new(backoff_cfg);

        loop {
            let now_inst = Instant::now();
            if now_inst >= deadline {
                return WindowStopReason::Completed;
            }

            match endpoint.start_contact(callsign, node_id).await {
                Ok(()) => {
                    backoff.reset();
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let _ = status_tx.send(CoordinatorWindowStatus {
                        mode: mode.to_string(),
                        active_peer: Some(callsign.to_string()),
                        remaining_sec: Some(remaining.as_secs()),
                        ..Default::default()
                    });

                    loop {
                        tokio::select! {
                            _ = sleep_until(deadline) => {
                                if !grace_period.is_zero() && endpoint.is_active().await {
                                    let _ = status_tx.send(CoordinatorWindowStatus {
                                        mode: mode.to_string(),
                                        draining: true,
                                        active_peer: Some(callsign.to_string()),
                                        grace_remaining_sec: Some(grace_period.as_secs()),
                                        ..Default::default()
                                    });
                                    let grace_deadline = Instant::now() + grace_period;
                                    loop {
                                        tokio::select! {
                                            _ = sleep_until(grace_deadline) => break,
                                            cmd = cmd_rx.recv() => {
                                                match cmd {
                                                    Some(CoordinatorCommand::PauseByUser) => {
                                                        backoff.reset();
                                                        let _ = endpoint.end_contact(callsign).await;
                                                        return WindowStopReason::Paused;
                                                    }
                                                    Some(CoordinatorCommand::Disable) => {
                                                        backoff.reset();
                                                        let _ = endpoint.end_contact(callsign).await;
                                                        return WindowStopReason::Disabled;
                                                    }
                                                    Some(_) => {}
                                                    None => {
                                                        let _ = endpoint.end_contact(callsign).await;
                                                        return WindowStopReason::Cancelled;
                                                    }
                                                }
                                            }
                                            _ = cancel.cancelled() => {
                                                let _ = endpoint.end_contact(callsign).await;
                                                return WindowStopReason::Cancelled;
                                            }
                                        }
                                    }
                                }
                                if let Err(err) = endpoint.end_contact(callsign).await {
                                    warn!("error during contact teardown with {callsign}: {err}");
                                }
                                return WindowStopReason::Completed;
                            }
                            cmd = cmd_rx.recv() => {
                                match cmd {
                                    Some(CoordinatorCommand::PauseByUser) => {
                                        backoff.reset();
                                        let _ = endpoint.end_contact(callsign).await;
                                        return WindowStopReason::Paused;
                                    }
                                    Some(CoordinatorCommand::Disable) => {
                                        backoff.reset();
                                        let _ = endpoint.end_contact(callsign).await;
                                        return WindowStopReason::Disabled;
                                    }
                                    Some(CoordinatorCommand::Resume)
                                    | Some(CoordinatorCommand::Enable)
                                    | Some(CoordinatorCommand::OpenOpportunisticWindow { .. }) => {
                                        // Window is already active; keep holding until deadline.
                                    }
                                    None => {
                                        let _ = endpoint.end_contact(callsign).await;
                                        return WindowStopReason::Cancelled;
                                    }
                                }
                            }
                            _ = cancel.cancelled() => {
                                let _ = endpoint.end_contact(callsign).await;
                                return WindowStopReason::Cancelled;
                            }
                        }
                    }
                }
                Err(err) => {
                    error!("failed to start contact with {callsign}: {err}");
                    let Some(delay) = backoff.next_delay() else {
                        warn!(
                            "contact with {callsign} reached max_retries ({}); closing window",
                            backoff.attempts()
                        );
                        return WindowStopReason::Completed;
                    };
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return WindowStopReason::Completed;
                    }
                    let wait_until = Instant::now() + delay.min(remaining);
                    loop {
                        tokio::select! {
                            _ = sleep_until(wait_until) => {
                                if Instant::now() >= deadline {
                                    return WindowStopReason::Completed;
                                }
                                break;
                            }
                            cmd = cmd_rx.recv() => {
                                match cmd {
                                    Some(CoordinatorCommand::PauseByUser) => {
                                        backoff.reset();
                                        return WindowStopReason::Paused;
                                    }
                                    Some(CoordinatorCommand::Disable) => {
                                        backoff.reset();
                                        return WindowStopReason::Disabled;
                                    }
                                    Some(
                                        CoordinatorCommand::Resume
                                        | CoordinatorCommand::Enable
                                        | CoordinatorCommand::OpenOpportunisticWindow { .. },
                                    ) => {}
                                    None => return WindowStopReason::Cancelled,
                                }
                            }
                            _ = cancel.cancelled() => {
                                return WindowStopReason::Cancelled;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Computes the remaining sleep duration when a wakeup occurs before `next_start`.
    ///
    /// Returns `None` once `current_now >= next_start` (window may open). Otherwise clamps
    /// the remaining wait to at least [`MIN_EARLY_WAKEUP_SLEEP`] to prevent tight spin-loops
    /// on sub-millisecond timer jitter.
    fn early_wakeup_sleep(
        current_now: OffsetDateTime,
        next_start: OffsetDateTime,
    ) -> Option<Duration> {
        if current_now < next_start {
            let remaining = (next_start - current_now)
                .try_into()
                .unwrap_or(Duration::ZERO);
            Some(remaining.max(MIN_EARLY_WAKEUP_SLEEP))
        } else {
            None
        }
    }

    /// Evaluates all targets at `now`: returns an active in-progress window (mid-window catch-up)
    /// if any, or the earliest upcoming window start.
    fn evaluate_schedule<'a>(
        targets: &'a [ContactTarget],
        now: OffsetDateTime,
        handled_starts: &HashMap<usize, OffsetDateTime>,
    ) -> ScheduleEval<'a> {
        let mut active_catchup: Option<(usize, &'a ContactTarget, OffsetDateTime, Duration)> = None;
        let mut next_target: Option<(usize, &'a ContactTarget, OffsetDateTime, Duration)> = None;

        for (idx, target) in targets.iter().enumerate() {
            let handled = handled_starts.get(&idx).copied();
            match &target.schedule {
                ContactSchedule::Recurring { cron, duration } => {
                    if let Some(prev_start) = cron.prev_before(now)
                        && let Ok(dur_time) = time::Duration::try_from(*duration)
                        && let Some(prev_end) = prev_start.checked_add(dur_time)
                        && prev_start <= now
                        && now < prev_end
                        && handled != Some(prev_start)
                    {
                        let remaining = (prev_end - now).try_into().unwrap_or(Duration::ZERO);
                        if !remaining.is_zero()
                            && active_catchup
                                .as_ref()
                                .is_none_or(|(_, _, s, _)| prev_start < *s)
                        {
                            active_catchup = Some((idx, target, prev_start, remaining));
                        }
                    }
                    let candidate_start = cron.next_after(now).and_then(|s| {
                        if handled == Some(s) {
                            s.checked_add(time::Duration::minutes(1))
                                .and_then(|after_handled| cron.next_after(after_handled))
                        } else {
                            Some(s)
                        }
                    });
                    if let Some(next_start) = candidate_start
                        && next_target
                            .as_ref()
                            .is_none_or(|(_, _, t, _)| next_start < *t)
                    {
                        next_target = Some((idx, target, next_start, *duration));
                    }
                }
                ContactSchedule::OneShot { start, end } => {
                    let effective_start = start.unwrap_or(OffsetDateTime::UNIX_EPOCH);
                    if effective_start <= now
                        && let Some(e) = end
                        && now < *e
                        && handled != Some(effective_start)
                    {
                        let remaining = (*e - now).try_into().unwrap_or(Duration::ZERO);
                        if !remaining.is_zero()
                            && active_catchup
                                .as_ref()
                                .is_none_or(|(_, _, s, _)| effective_start < *s)
                        {
                            active_catchup = Some((idx, target, effective_start, remaining));
                        }
                    }
                    if let Some(s) = start
                        && *s > now
                        && handled != Some(*s)
                    {
                        let dur = if let Some(e) = end {
                            (*e - *s).try_into().unwrap_or(Duration::from_secs(60))
                        } else {
                            Duration::from_secs(180)
                        };
                        if next_target.as_ref().is_none_or(|(_, _, t, _)| *s < *t) {
                            next_target = Some((idx, target, *s, dur));
                        }
                    }
                }
            }
        }

        (active_catchup, next_target)
    }

    /// Spawns the coordinator loop in a background task using the given cancellation token.
    pub fn spawn(mut self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            // Keep `cmd_tx` alive inside the task so `cmd_rx` does not immediately close
            // when the caller does not retain a `control_handle()`.
            let _cmd_tx_guard = self.cmd_tx;
            info!(
                "starting ContactCoordinator with {} contact target(s)",
                self.targets.len()
            );

            let mut paused = false;
            let mut disabled = false;
            let mut handled_starts: HashMap<usize, OffsetDateTime> = HashMap::new();

            loop {
                if paused || disabled {
                    let _ = self.status_tx.send(CoordinatorWindowStatus {
                        mode: if self.targets.is_empty() {
                            "manual".to_string()
                        } else {
                            "scheduled".to_string()
                        },
                        suspended: true,
                        ..Default::default()
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        cmd = self.cmd_rx.recv() => {
                            match cmd {
                                Some(CoordinatorCommand::Resume) => {
                                    paused = false;
                                }
                                Some(CoordinatorCommand::Enable) => {
                                    disabled = false;
                                }
                                Some(CoordinatorCommand::Disable) => {
                                    disabled = true;
                                }
                                Some(CoordinatorCommand::PauseByUser) => {
                                    paused = true;
                                }
                                Some(CoordinatorCommand::OpenOpportunisticWindow { .. }) => {
                                    warn!("ignoring OpenOpportunisticWindow while coordinator is paused or disabled");
                                }
                                None => break,
                            }
                        }
                    }
                    continue;
                }

                let now = OffsetDateTime::now_utc();
                let (active_catchup, next_target) =
                    Self::evaluate_schedule(&self.targets, now, &handled_starts);

                if let Some((idx, target, window_start, remaining)) = active_catchup {
                    info!(
                        "mid-window catch-up for {}: joining active contact window (remaining={:?})",
                        target.callsign, remaining
                    );
                    handled_starts.insert(idx, window_start);
                    match Self::run_window_with_backoff(
                        &self.endpoint,
                        &mut self.cmd_rx,
                        &self.status_tx,
                        &cancel,
                        &target.callsign,
                        target.node_id.as_ref(),
                        remaining,
                        target.grace_period,
                        target.backoff,
                        "scheduled",
                    )
                    .await
                    {
                        WindowStopReason::Completed => {}
                        WindowStopReason::Paused => paused = true,
                        WindowStopReason::Disabled => disabled = true,
                        WindowStopReason::Cancelled => break,
                    }
                    continue;
                }

                let Some((idx, target, next_start, duration)) = next_target else {
                    let _ = self.status_tx.send(CoordinatorWindowStatus {
                        mode: "manual".to_string(),
                        ..Default::default()
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        cmd = self.cmd_rx.recv() => {
                            match cmd {
                                Some(CoordinatorCommand::PauseByUser) => paused = true,
                                Some(CoordinatorCommand::Disable) => disabled = true,
                                Some(CoordinatorCommand::Enable) => disabled = false,
                                Some(CoordinatorCommand::Resume) => paused = false,
                                Some(CoordinatorCommand::OpenOpportunisticWindow { callsign, duration, .. }) => {
                                    let target_call = callsign.unwrap_or_else(|| {
                                        self.targets.first().map_or_else(|| "ALL".to_string(), |t| t.callsign.clone())
                                    });
                                    let backoff_cfg = self.targets.first().map_or_else(BackoffConfig::default, |t| t.backoff);
                                    match Self::run_window_with_backoff(
                                        &self.endpoint,
                                        &mut self.cmd_rx,
                                        &self.status_tx,
                                        &cancel,
                                        &target_call,
                                        None,
                                        duration,
                                        Duration::ZERO,
                                        backoff_cfg,
                                        "opportunistic",
                                    ).await {
                                        WindowStopReason::Completed => {}
                                        WindowStopReason::Paused => paused = true,
                                        WindowStopReason::Disabled => disabled = true,
                                        WindowStopReason::Cancelled => break,
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                    continue;
                };

                let next_utc = next_start
                    .format(&time::format_description::well_known::Rfc3339)
                    .ok();
                let _ = self.status_tx.send(CoordinatorWindowStatus {
                    mode: "scheduled".to_string(),
                    suspended: false,
                    next_window_utc: next_utc,
                    ..Default::default()
                });

                let mut wait_delay = (next_start - now).try_into().unwrap_or(Duration::ZERO);
                debug!(
                    "next contact with {} scheduled at {} (in {:?})",
                    target.callsign, next_start, wait_delay
                );

                let wait_outcome = loop {
                    tokio::select! {
                        cmd = self.cmd_rx.recv() => {
                            match cmd {
                                Some(CoordinatorCommand::PauseByUser) => {
                                    paused = true;
                                    break WaitOutcome::Reevaluate;
                                }
                                Some(CoordinatorCommand::Disable) => {
                                    disabled = true;
                                    break WaitOutcome::Reevaluate;
                                }
                                Some(CoordinatorCommand::Enable) => {
                                    disabled = false;
                                    break WaitOutcome::Reevaluate;
                                }
                                Some(CoordinatorCommand::Resume) => {
                                    paused = false;
                                    break WaitOutcome::Reevaluate;
                                }
                                Some(CoordinatorCommand::OpenOpportunisticWindow { callsign, duration, .. }) => {
                                    let target_call = callsign.unwrap_or_else(|| target.callsign.clone());
                                    match Self::run_window_with_backoff(
                                        &self.endpoint,
                                        &mut self.cmd_rx,
                                        &self.status_tx,
                                        &cancel,
                                        &target_call,
                                        None,
                                        duration,
                                        Duration::ZERO,
                                        target.backoff,
                                        "opportunistic",
                                    )
                                    .await
                                    {
                                        WindowStopReason::Completed => {
                                            break WaitOutcome::Reevaluate;
                                        }
                                        WindowStopReason::Paused => {
                                            paused = true;
                                            break WaitOutcome::Reevaluate;
                                        }
                                        WindowStopReason::Disabled => {
                                            disabled = true;
                                            break WaitOutcome::Reevaluate;
                                        }
                                        WindowStopReason::Cancelled => break WaitOutcome::Exit,
                                    }
                                }
                                None => break WaitOutcome::Exit,
                            }
                        }
                        _ = sleep(wait_delay) => {
                            let current_now = OffsetDateTime::now_utc();
                            if let Some(remaining_wait) =
                                Self::early_wakeup_sleep(current_now, next_start)
                            {
                                debug!(
                                    "early wakeup for {} before {} (sleeping {:?})",
                                    target.callsign, next_start, remaining_wait
                                );
                                wait_delay = remaining_wait;
                                continue;
                            }
                            break WaitOutcome::Ready;
                        }
                        _ = cancel.cancelled() => {
                            info!("cancellation requested, exiting ContactCoordinator");
                            break WaitOutcome::Exit;
                        }
                    }
                };

                match wait_outcome {
                    WaitOutcome::Ready => {}
                    WaitOutcome::Reevaluate => continue,
                    WaitOutcome::Exit => break,
                }

                info!(
                    "contact window opened for {}: initiating contact (duration={:?})",
                    target.callsign, duration
                );
                handled_starts.insert(idx, next_start);
                match Self::run_window_with_backoff(
                    &self.endpoint,
                    &mut self.cmd_rx,
                    &self.status_tx,
                    &cancel,
                    &target.callsign,
                    target.node_id.as_ref(),
                    duration,
                    target.grace_period,
                    target.backoff,
                    "scheduled",
                )
                .await
                {
                    WindowStopReason::Completed => {}
                    WindowStopReason::Paused => paused = true,
                    WindowStopReason::Disabled => disabled = true,
                    WindowStopReason::Cancelled => break,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardy_async::async_trait;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct MockEndpoint {
        fail_until_attempt: AtomicUsize,
        start_calls: AtomicUsize,
        end_calls: AtomicUsize,
        active: AtomicBool,
        first_start_utc: Mutex<Option<OffsetDateTime>>,
    }

    impl MockEndpoint {
        fn new(fail_until: usize) -> Arc<Self> {
            Arc::new(Self {
                fail_until_attempt: AtomicUsize::new(fail_until),
                start_calls: AtomicUsize::new(0),
                end_calls: AtomicUsize::new(0),
                active: AtomicBool::new(false),
                first_start_utc: Mutex::new(None),
            })
        }

        fn first_start_utc(&self) -> Option<OffsetDateTime> {
            self.first_start_utc.lock().ok().and_then(|g| *g)
        }
    }

    #[async_trait]
    impl ContactExecutionEndpoint for MockEndpoint {
        async fn start_contact(
            &self,
            _callsign: &str,
            _node_id: Option<&NodeId>,
        ) -> Result<(), String> {
            if let Ok(mut guard) = self.first_start_utc.lock()
                && guard.is_none()
            {
                *guard = Some(OffsetDateTime::now_utc());
            }
            let n = self.start_calls.fetch_add(1, Ordering::SeqCst);
            if n < self.fail_until_attempt.load(Ordering::SeqCst) {
                return Err(format!("simulated dial failure #{n}"));
            }
            self.active.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn end_contact(&self, _callsign: &str) -> Result<(), String> {
            self.end_calls.fetch_add(1, Ordering::SeqCst);
            self.active.store(false, Ordering::SeqCst);
            Ok(())
        }

        async fn is_active(&self) -> bool {
            self.active.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn test_mid_window_catchup_oneshot_joins_remaining_window() {
        let ep = MockEndpoint::new(0);
        let now = OffsetDateTime::now_utc();
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(now - time::Duration::seconds(5)),
                end: Some(now + time::Duration::milliseconds(200)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::with_bounds(
                Duration::from_millis(10),
                Duration::from_millis(50),
                None,
            ),
        };
        let coord = ContactCoordinator::new(ep.clone(), vec![target]);
        let cancel = CancellationToken::new();
        let handle = coord.spawn(cancel.clone());

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(ep.start_calls.load(Ordering::SeqCst), 1);

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(ep.end_calls.load(Ordering::SeqCst) >= 1);
        cancel.cancel();
        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_opportunistic_window_retries_with_backoff_and_respects_pause() {
        let ep = MockEndpoint::new(2); // Fails twice, succeeds on 3rd try
        let far_future = OffsetDateTime::now_utc() + time::Duration::hours(24);
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(far_future),
                end: Some(far_future + time::Duration::minutes(5)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::with_bounds(
                Duration::from_millis(15),
                Duration::from_millis(30),
                None,
            ),
        };
        let coord = ContactCoordinator::new(ep.clone(), vec![target]);
        let cmd = coord.control_handle();
        let cancel = CancellationToken::new();
        let handle = coord.spawn(cancel.clone());

        cmd.send(CoordinatorCommand::OpenOpportunisticWindow {
            callsign: Some("STATB".to_string()),
            duration: Duration::from_millis(300),
            until_drained: false,
        })
        .await
        .unwrap();

        tokio::time::sleep(Duration::from_millis(160)).await;
        assert_eq!(ep.start_calls.load(Ordering::SeqCst), 3);

        // Verify PauseByUser blocks OpenOpportunisticWindow:
        cmd.send(CoordinatorCommand::PauseByUser).await.unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        let calls_before = ep.start_calls.load(Ordering::SeqCst);
        cmd.send(CoordinatorCommand::OpenOpportunisticWindow {
            callsign: Some("STATB".to_string()),
            duration: Duration::from_millis(100),
            until_drained: false,
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(ep.start_calls.load(Ordering::SeqCst), calls_before);

        cancel.cancel();
        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_window_backoff_max_retries_and_window_expiry() {
        let ep = MockEndpoint::new(100);
        let now = OffsetDateTime::now_utc();
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(now - time::Duration::seconds(1)),
                end: Some(now + time::Duration::milliseconds(250)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::with_bounds(
                Duration::from_millis(15),
                Duration::from_millis(30),
                Some(2),
            ),
        };
        let coord = ContactCoordinator::new(ep.clone(), vec![target]);
        let cancel = CancellationToken::new();
        let handle = coord.spawn(cancel.clone());

        tokio::time::sleep(Duration::from_millis(200)).await;
        // 1 initial attempt + 2 retries = 3 total start_contact calls, then stopped by max_retries.
        assert_eq!(ep.start_calls.load(Ordering::SeqCst), 3);

        cancel.cancel();
        let _ = handle.await;
    }

    #[tokio::test]
    async fn test_window_backoff_without_external_control_handle_or_max_retries() {
        let ep = MockEndpoint::new(100);
        let now = OffsetDateTime::now_utc();
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(now - time::Duration::seconds(1)),
                end: Some(now + time::Duration::milliseconds(220)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::with_bounds(
                Duration::from_millis(80),
                Duration::from_millis(200),
                None,
            ),
        };
        let coord = ContactCoordinator::new(ep.clone(), vec![target]);
        let cancel = CancellationToken::new();
        let handle = coord.spawn(cancel.clone());

        tokio::time::sleep(Duration::from_millis(300)).await;
        let attempts = ep.start_calls.load(Ordering::SeqCst);
        assert!(
            (1..=4).contains(&attempts),
            "expected backed-off dial attempts in 1..=4 without control_handle, got {attempts}"
        );

        cancel.cancel();
        handle.await.unwrap();
    }

    #[test]
    fn test_early_wakeup_sleep_guards_sub_ms_jitter_and_exact_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        let next_start = OffsetDateTime::from_unix_timestamp(1_774_598_400)?;

        // Already at or past next_start: window may open immediately.
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(next_start, next_start),
            None
        );
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start + time::Duration::nanoseconds(1),
                next_start,
            ),
            None
        );

        // Sub-millisecond early wakeups are clamped to MIN_EARLY_WAKEUP_SLEEP to avoid spin-loops.
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start - time::Duration::nanoseconds(1),
                next_start,
            ),
            Some(MIN_EARLY_WAKEUP_SLEEP)
        );
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start - time::Duration::microseconds(500),
                next_start,
            ),
            Some(MIN_EARLY_WAKEUP_SLEEP)
        );
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start - time::Duration::try_from(MIN_EARLY_WAKEUP_SLEEP)?,
                next_start,
            ),
            Some(MIN_EARLY_WAKEUP_SLEEP)
        );

        // Larger early wakeups preserve the exact remaining delta.
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start - time::Duration::milliseconds(250),
                next_start,
            ),
            Some(Duration::from_millis(250))
        );
        assert_eq!(
            ContactCoordinator::early_wakeup_sleep(
                next_start - time::Duration::seconds(10),
                next_start,
            ),
            Some(Duration::from_secs(10))
        );
        Ok(())
    }

    #[test]
    fn test_evaluate_schedule_skips_handled_oneshot_next_start()
    -> Result<(), Box<dyn std::error::Error>> {
        let start = OffsetDateTime::from_unix_timestamp(1_774_598_400)?;
        let now = start - time::Duration::milliseconds(500);
        let target0 = ContactTarget {
            callsign: "STATA".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(start),
                end: Some(start + time::Duration::minutes(5)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::default(),
        };

        // Unhandled start is returned as next_target.
        let mut handled_starts = HashMap::new();
        let (catchup, next) = ContactCoordinator::evaluate_schedule(
            std::slice::from_ref(&target0),
            now,
            &handled_starts,
        );
        assert!(catchup.is_none());
        let Some((idx, tgt, next_start, dur)) = next else {
            return Err("expected unhandled oneshot target to be scheduled".into());
        };
        assert_eq!(idx, 0);
        assert_eq!(tgt.callsign, "STATA");
        assert_eq!(next_start, start);
        assert_eq!(dur, Duration::from_secs(300));

        // Once recorded in handled_starts, the exact same start is skipped.
        handled_starts.insert(0, start);
        let (catchup, next) = ContactCoordinator::evaluate_schedule(
            std::slice::from_ref(&target0),
            now,
            &handled_starts,
        );
        assert!(catchup.is_none());
        assert!(next.is_none());

        // Another target with a later start is still selected when target 0 is handled.
        let later_start = start + time::Duration::minutes(10);
        let target1_later = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(later_start),
                end: Some(later_start + time::Duration::minutes(2)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::default(),
        };
        let targets = vec![target0.clone(), target1_later];
        let (catchup, next) = ContactCoordinator::evaluate_schedule(&targets, now, &handled_starts);
        assert!(catchup.is_none());
        let Some((idx, tgt, next_start, dur)) = next else {
            return Err("expected second unhandled target to be scheduled".into());
        };
        assert_eq!(idx, 1);
        assert_eq!(tgt.callsign, "STATB");
        assert_eq!(next_start, later_start);
        assert_eq!(dur, Duration::from_secs(120));

        // A distinct target sharing the identical timestamp is not suppressed by target 0.
        let target1_same = ContactTarget {
            callsign: "STATC".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(start),
                end: Some(start + time::Duration::minutes(3)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::default(),
        };
        let targets = vec![target0, target1_same];
        let (catchup, next) = ContactCoordinator::evaluate_schedule(&targets, now, &handled_starts);
        assert!(catchup.is_none());
        let Some((idx, tgt, next_start, _)) = next else {
            return Err("expected sibling target at same timestamp to be scheduled".into());
        };
        assert_eq!(idx, 1);
        assert_eq!(tgt.callsign, "STATC");
        assert_eq!(next_start, start);
        Ok(())
    }

    #[test]
    fn test_evaluate_schedule_skips_handled_recurring_next_start()
    -> Result<(), Box<dyn std::error::Error>> {
        // 2026-03-27 08:00:00 UTC (daily 08:00 UTC cron)
        let slot_day1 = OffsetDateTime::from_unix_timestamp(1_774_598_400)?;
        assert_eq!(slot_day1.hour(), 8);
        assert_eq!(slot_day1.minute(), 0);
        let slot_day0 = slot_day1 - time::Duration::days(1);
        let slot_day2 = slot_day1 + time::Duration::days(1);

        let cron = CronExpr::parse("0 8 * * *")?;
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::Recurring {
                cron,
                duration: Duration::from_secs(60),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::default(),
        };
        let targets = vec![target];

        // Just before slot_day1 with empty handled_starts: selects slot_day1.
        let mut handled_starts = HashMap::new();
        let before_slot1 = slot_day1 - time::Duration::milliseconds(1);
        let (catchup, next) =
            ContactCoordinator::evaluate_schedule(&targets, before_slot1, &handled_starts);
        assert!(catchup.is_none());
        let Some((_, _, next_start, _)) = next else {
            return Err("expected slot_day1 when unhandled".into());
        };
        assert_eq!(next_start, slot_day1);

        // Earlier handled slot (slot_day0) does not suppress slot_day1.
        handled_starts.insert(0, slot_day0);
        let (catchup, next) =
            ContactCoordinator::evaluate_schedule(&targets, before_slot1, &handled_starts);
        assert!(catchup.is_none());
        let Some((_, _, next_start, _)) = next else {
            return Err("expected slot_day1 when only slot_day0 was handled".into());
        };
        assert_eq!(next_start, slot_day1);

        // When slot_day1 is already handled and now is slightly before slot_day1, skip to slot_day2.
        handled_starts.insert(0, slot_day1);
        let (catchup, next) =
            ContactCoordinator::evaluate_schedule(&targets, before_slot1, &handled_starts);
        assert!(catchup.is_none());
        let Some((_, _, next_start, dur)) = next else {
            return Err("expected recurring schedule to advance to slot_day2".into());
        };
        assert_eq!(next_start, slot_day2);
        assert_eq!(dur, Duration::from_secs(60));

        // Exact boundary now == slot_day1 with slot_day1 handled: skips both catchup and slot_day1.
        let (catchup, next) =
            ContactCoordinator::evaluate_schedule(&targets, slot_day1, &handled_starts);
        assert!(catchup.is_none());
        let Some((_, _, next_start, _)) = next else {
            return Err(
                "expected recurring schedule at exact boundary to advance to slot_day2".into(),
            );
        };
        assert_eq!(next_start, slot_day2);
        Ok(())
    }

    #[tokio::test]
    async fn test_scheduled_oneshot_fast_failure_max_retries_zero_fires_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = MockEndpoint::new(100);
        let start = OffsetDateTime::now_utc() + time::Duration::milliseconds(60);
        let target = ContactTarget {
            callsign: "STATB".to_string(),
            node_id: None,
            schedule: ContactSchedule::OneShot {
                start: Some(start),
                end: Some(start + time::Duration::milliseconds(500)),
            },
            grace_period: Duration::ZERO,
            backoff: BackoffConfig::with_bounds(
                Duration::from_millis(10),
                Duration::from_millis(20),
                Some(0),
            ),
        };
        let coord = ContactCoordinator::new(ep.clone(), vec![target]);
        let cancel = CancellationToken::new();
        let handle = coord.spawn(cancel.clone());

        let deadline = Instant::now() + Duration::from_secs(2);
        while ep.start_calls.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Wait past potential re-fire window to verify the exact same start never re-fires.
        tokio::time::sleep(Duration::from_millis(80)).await;

        assert_eq!(ep.start_calls.load(Ordering::SeqCst), 1);
        let Some(fired_at) = ep.first_start_utc() else {
            return Err("expected start_contact to record timestamp".into());
        };
        assert!(
            fired_at >= start,
            "contact window opened early: fired_at={fired_at} < start={start}"
        );

        cancel.cancel();
        handle.await?;
        Ok(())
    }
}
