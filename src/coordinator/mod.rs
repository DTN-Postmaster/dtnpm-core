//! Contact coordinator managing scheduled contact windows for amateur radio CLAs.

pub mod cron;
pub mod endpoint;

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{mpsc, watch};
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

use hardy_async::CancellationToken;
use hardy_bpv7::eid::NodeId;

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
}

/// Runtime commands for controlling an active [`ContactCoordinator`].
#[derive(Debug, Clone)]
pub enum CoordinatorCommand {
    /// Suspend scheduled cron/one-shot windows (`PAUSED_BY_USER`).
    PauseByUser,
    /// Resume scheduled windows from `PAUSED_BY_USER`.
    Resume,
    /// Trigger an immediate opportunistic contact window without modifying YAML.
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

    /// Spawns the coordinator loop in a background task using the given cancellation token.
    pub fn spawn(mut self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            info!(
                "starting ContactCoordinator with {} contact target(s)",
                self.targets.len()
            );

            let mut suspended = false;
            loop {
                if suspended {
                    let _ = self.status_tx.send(CoordinatorWindowStatus {
                        mode: "scheduled".to_string(),
                        suspended: true,
                        ..Default::default()
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        cmd = self.cmd_rx.recv() => {
                            match cmd {
                                Some(CoordinatorCommand::Resume) => {
                                    suspended = false;
                                }
                                Some(CoordinatorCommand::OpenOpportunisticWindow { callsign, duration, .. }) => {
                                    let target_call = callsign.unwrap_or_else(|| {
                                        self.targets.first().map_or_else(|| "ALL".to_string(), |t| t.callsign.clone())
                                    });
                                    let _ = self.status_tx.send(CoordinatorWindowStatus {
                                        mode: "opportunistic".to_string(),
                                        suspended: true,
                                        active_peer: Some(target_call.clone()),
                                        remaining_sec: Some(duration.as_secs()),
                                        ..Default::default()
                                    });
                                    if self.endpoint.start_contact(&target_call, None).await.is_ok() {
                                        tokio::select! {
                                            _ = sleep(duration) => {
                                                let _ = self.endpoint.end_contact(&target_call).await;
                                            }
                                            cmd = self.cmd_rx.recv() => {
                                                if let Some(CoordinatorCommand::PauseByUser) = cmd {
                                                    let _ = self.endpoint.end_contact(&target_call).await;
                                                }
                                            }
                                            _ = cancel.cancelled() => {
                                                let _ = self.endpoint.end_contact(&target_call).await;
                                                break;
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    continue;
                }

                let now = OffsetDateTime::now_utc();
                let mut next_target: Option<(&ContactTarget, OffsetDateTime, Duration)> = None;

                for target in &self.targets {
                    match &target.schedule {
                        ContactSchedule::Recurring { cron, duration } => {
                            if let Some(next_start) = cron.next_after(now)
                                && next_target.as_ref().is_none_or(|(_, t, _)| next_start < *t)
                            {
                                next_target = Some((target, next_start, *duration));
                            }
                        }
                        ContactSchedule::OneShot { start, end } => {
                            if let Some(s) = start
                                && *s > now
                            {
                                let dur = if let Some(e) = end {
                                    (*e - *s).try_into().unwrap_or(Duration::from_secs(60))
                                } else {
                                    Duration::from_secs(180)
                                };
                                if next_target.as_ref().is_none_or(|(_, t, _)| *s < *t) {
                                    next_target = Some((target, *s, dur));
                                }
                            }
                        }
                    }
                }

                let Some((target, next_start, duration)) = next_target else {
                    let _ = self.status_tx.send(CoordinatorWindowStatus {
                        mode: "manual".to_string(),
                        ..Default::default()
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        cmd = self.cmd_rx.recv() => {
                            match cmd {
                                Some(CoordinatorCommand::PauseByUser) => suspended = true,
                                Some(CoordinatorCommand::OpenOpportunisticWindow { callsign, duration, .. }) => {
                                    let target_call = callsign.unwrap_or_else(|| {
                                        self.targets.first().map_or_else(|| "ALL".to_string(), |t| t.callsign.clone())
                                    });
                                    if self.endpoint.start_contact(&target_call, None).await.is_ok() {
                                        tokio::select! {
                                            _ = sleep(duration) => {
                                                let _ = self.endpoint.end_contact(&target_call).await;
                                            }
                                            cmd = self.cmd_rx.recv() => {
                                                if let Some(CoordinatorCommand::PauseByUser) = cmd {
                                                    let _ = self.endpoint.end_contact(&target_call).await;
                                                }
                                            }
                                            _ = cancel.cancelled() => {
                                                let _ = self.endpoint.end_contact(&target_call).await;
                                                break;
                                            }
                                        }
                                    }
                                }
                                _ => {}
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

                let delay = (next_start - now).try_into().unwrap_or(Duration::ZERO);
                debug!(
                    "next contact with {} scheduled at {} (in {:?})",
                    target.callsign, next_start, delay
                );

                tokio::select! {
                    cmd = self.cmd_rx.recv() => {
                        match cmd {
                            Some(CoordinatorCommand::PauseByUser) => {
                                suspended = true;
                            }
                            Some(CoordinatorCommand::OpenOpportunisticWindow { callsign, duration, .. }) => {
                                let target_call = callsign.unwrap_or_else(|| target.callsign.clone());
                                if self.endpoint.start_contact(&target_call, None).await.is_ok() {
                                    tokio::select! {
                                        _ = sleep(duration) => {
                                            let _ = self.endpoint.end_contact(&target_call).await;
                                        }
                                        cmd2 = self.cmd_rx.recv() => {
                                            if let Some(CoordinatorCommand::PauseByUser) = cmd2 {
                                                suspended = true;
                                            }
                                            let _ = self.endpoint.end_contact(&target_call).await;
                                        }
                                        _ = cancel.cancelled() => {
                                            let _ = self.endpoint.end_contact(&target_call).await;
                                            break;
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }
                    _ = sleep(delay) => {
                        info!(
                            "contact window opened for {}: initiating contact (duration={:?})",
                            target.callsign, duration
                        );
                        if let Err(err) = self.endpoint.start_contact(&target.callsign, target.node_id.as_ref()).await {
                            error!("failed to start contact with {}: {err}", target.callsign);
                            tokio::select! {
                                _ = sleep(Duration::from_secs(1)) => {}
                                _ = cancel.cancelled() => break,
                            }
                        } else {
                            let _ = self.status_tx.send(CoordinatorWindowStatus {
                                mode: "scheduled".to_string(),
                                active_peer: Some(target.callsign.clone()),
                                remaining_sec: Some(duration.as_secs()),
                                ..Default::default()
                            });
                            tokio::select! {
                                _ = sleep(duration) => {
                                    if !target.grace_period.is_zero() && self.endpoint.is_active().await {
                                        let _ = self.status_tx.send(CoordinatorWindowStatus {
                                            mode: "scheduled".to_string(),
                                            draining: true,
                                            active_peer: Some(target.callsign.clone()),
                                            grace_remaining_sec: Some(target.grace_period.as_secs()),
                                            ..Default::default()
                                        });
                                        tokio::select! {
                                            _ = sleep(target.grace_period) => {}
                                            cmd2 = self.cmd_rx.recv() => {
                                                if let Some(CoordinatorCommand::PauseByUser) = cmd2 {
                                                    suspended = true;
                                                }
                                            }
                                            _ = cancel.cancelled() => {}
                                        }
                                    }
                                    if let Err(err) = self.endpoint.end_contact(&target.callsign).await {
                                        warn!("error during contact teardown with {}: {err}", target.callsign);
                                    }
                                }
                                cmd = self.cmd_rx.recv() => {
                                    if let Some(CoordinatorCommand::PauseByUser) = cmd {
                                        suspended = true;
                                        let _ = self.endpoint.end_contact(&target.callsign).await;
                                    }
                                }
                                _ = cancel.cancelled() => {
                                    let _ = self.endpoint.end_contact(&target.callsign).await;
                                    break;
                                }
                            }
                        }
                    }
                    _ = cancel.cancelled() => {
                        info!("cancellation requested, exiting ContactCoordinator");
                        break;
                    }
                }
            }
        })
    }
}
