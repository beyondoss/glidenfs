//! One export under supervision: the kernel's state for it and the things its
//! actions are done to. Every event goes through [`Tenant::handle`].
use super::{
    cgroup::Cell,
    handed::Volume,
    process::{Process, persist_confined},
};
use crate::{report::report, server::say};
use glidenfs_kernels::supervise::{Action, Event, Export, Phase, delay_ms, new, step};
use rustix::process::Signal;
use std::{ffi::OsString, io, net::TcpListener, sync::Arc, thread};

pub(super) struct Tenant {
    pub(super) port: u16,
    /// What its process is started with.
    args: Vec<OsString>,
    /// Held until shutdown or giving up, so a restart never refuses a client.
    listener: Option<TcpListener>,
    volume: Arc<Volume>,
    cell: Option<Cell>,
    pub(super) state: Export,
    pub(super) process: Option<Process>,
    /// The supervisor's own marker write, off its loop.
    persisting: Option<thread::JoinHandle<io::Result<()>>>,
    /// The server identity its process reported.
    pub(super) identity: Option<String>,
    /// A revocation command has no answer yet.
    pub(super) asked: bool,
    /// The last answer the controller got.
    answered: Option<bool>,
    memory_kills: u64,
    /// A ready process did not exit cleanly during shutdown.
    pub(super) failed: bool,
}

impl Tenant {
    pub(super) fn new(
        port: u16,
        args: Vec<OsString>,
        listener: TcpListener,
        volume: Volume,
        cell: Option<Cell>,
    ) -> io::Result<Self> {
        let memory_kills = cell.as_ref().map(Cell::memory_kills).transpose()?;
        Ok(Self {
            port,
            args,
            listener: Some(listener),
            volume: Arc::new(volume),
            cell,
            state: new(),
            process: None,
            persisting: None,
            identity: None,
            asked: false,
            answered: None,
            memory_kills: memory_kills.unwrap_or(0),
            failed: false,
        })
    }

    /// Nothing runs for this export.
    pub(super) fn idle(&self) -> bool {
        self.process.is_none() && self.persisting.is_none()
    }

    /// Give the kernel one event and do what it says.
    pub(super) fn handle(&mut self, event: Event, now: u64) -> io::Result<()> {
        let (next, action) = step(self.state, event, now);
        self.state = next;
        if event == Event::Stop {
            // Shutdown stops admission at once: the socket leaves LISTEN when
            // the process has closed its copy too.
            self.listener = None;
        }
        match action {
            Action::Nothing => Ok(()),
            Action::Spawn => self.spawn(now),
            Action::Terminate => self.signal(Signal::TERM),
            Action::Kill => {
                report(format_args!(
                    "export {}: its process stopped answering; killing it",
                    self.port
                ));
                self.failed |= self.state.stopping;
                self.signal(Signal::KILL)
            }
            Action::Persist => self.persist(now),
            Action::GiveUp => {
                self.listener = None;
                report(format_args!(
                    "export {}: down after {} failures in a row; not restarting",
                    self.port, self.state.failures
                ));
                say(format_args!("DOWN {}", self.port))
            }
            Action::Answer { revoked } => {
                if self.state.phase == Phase::GaveUp {
                    // An export that cannot be revoked durably stays shut.
                    self.listener = None;
                }
                // A process may have answered for this command already.
                if self.asked {
                    self.answer(revoked)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Tell the controller how a revocation ended.
    pub(super) fn answer(&mut self, revoked: bool) -> io::Result<()> {
        self.asked = false;
        self.answered = Some(revoked);
        let word = if revoked { "REVOKED" } else { "REVOKE_FAILED" };
        say(format_args!("{word} {}", self.port))
    }

    /// The export is durably revoked and the controller was told.
    pub(super) fn revoked(&self) -> bool {
        self.answered == Some(true)
    }

    fn signal(&self, signal: Signal) -> io::Result<()> {
        self.process.as_ref().map_or(Ok(()), |p| p.signal(signal))
    }

    fn spawn(&mut self, now: u64) -> io::Result<()> {
        let started = match &self.listener {
            Some(listener) => Process::spawn(
                &self.args,
                self.cell.as_ref(),
                listener,
                self.volume.handed(),
            ),
            None => Err(io::Error::other("no listener")),
        };
        match started {
            Ok(process) => {
                self.process = Some(process);
                Ok(())
            }
            Err(e) => {
                report(format_args!(
                    "export {}: starting its process: {e}",
                    self.port
                ));
                self.handle(Event::Exited, now)
            }
        }
    }

    fn persist(&mut self, now: u64) -> io::Result<()> {
        let volume = Arc::clone(&self.volume);
        // A slow sync must not hold up the other exports.
        let port = self.port;
        let write = move || match &*volume {
            Volume::Path(directory) => directory.persist(),
            Volume::Handed(handed) => {
                report(format_args!(
                    "export {port}: a confined process writes its marker"
                ));
                persist_confined(handed)
            }
        };
        match thread::Builder::new().spawn(write) {
            Ok(writer) => {
                self.persisting = Some(writer);
                Ok(())
            }
            Err(e) => {
                report(format_args!("export {}: revoking: {e}", self.port));
                self.handle(Event::Persisted { durable: false }, now)
            }
        }
    }

    /// Collect a finished marker write and a finished process.
    pub(super) fn settle(&mut self, now: u64) -> io::Result<()> {
        if let Some(writer) = self.persisting.take_if(|w| w.is_finished()) {
            let written = crate::server::joined("revocation", writer.join()).and_then(|r| r);
            if let Err(e) = &written {
                report(format_args!("export {}: revoking: {e}", self.port));
            }
            let durable = written.is_ok();
            self.handle(Event::Persisted { durable }, now)?;
        }
        let Some(process) = self.process.as_mut().filter(|p| p.closed) else {
            return Ok(());
        };
        let Some(status) = process.reap()? else {
            return Ok(());
        };
        let ready = process.ready;
        self.process = None;
        self.failed |= self.state.stopping && ready && !status.success();
        let expected = self.state.stopping && status.success();
        let out_of_memory = self.killed_for_memory()?;
        self.handle(Event::Exited, now)?;
        if !expected {
            let why = if out_of_memory {
                " (killed for memory)"
            } else {
                ""
            };
            let next = match self.state.phase {
                Phase::Waiting { .. } => {
                    format!("; restart in {} ms", delay_ms(self.state.failures))
                }
                _ => String::new(),
            };
            report(format_args!(
                "export {}: its process ended: {status}{why}{next}",
                self.port
            ));
        }
        Ok(())
    }

    fn killed_for_memory(&mut self) -> io::Result<bool> {
        let Some(cell) = &self.cell else {
            return Ok(false);
        };
        let kills = cell.memory_kills()?;
        Ok(std::mem::replace(&mut self.memory_kills, kills) < kills)
    }
}
