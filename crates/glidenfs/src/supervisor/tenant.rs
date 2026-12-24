//! One export under supervision: the kernel's state for it and the things its
//! actions are done to. Every event goes through [`Tenant::handle`].
use super::{
    cgroup::Cell,
    handed::Volume,
    launcher::Name,
    process::{Process, persist_confined},
};
use crate::{report::report, server::say};
use glidenfs_kernels::supervise::{
    Action, End, Event, Export, Phase, delay_ms, new, step, stopped,
};
use rustix::process::Signal;
use std::{ffi::OsString, io, net::TcpListener, path::PathBuf, sync::Arc, thread};

/// What one export is, apart from what it is started with.
pub(super) struct Identity {
    pub(super) name: Name,
    pub(super) asked_with: Vec<OsString>,
    pub(super) data: PathBuf,
    /// Its folder is a restored copy.
    pub(super) restored: bool,
}

pub(super) struct Tenant {
    pub(super) port: u16,
    pub(super) name: Name,
    /// A launcher drives this server: it is told when the export first
    /// serves, and names it `ADDRESS PORT` as every line about it does.
    launched: bool,
    /// The folder and grant it was asked with, to know a repeated `ADD`.
    pub(super) asked_with: Vec<OsString>,
    /// Its client tree, which no other export's may contain or lie in.
    pub(super) data: PathBuf,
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
    /// Its last process ended because its open helper was gone.
    helper_gone: bool,
    /// A ready process did not exit cleanly during shutdown.
    pub(super) failed: bool,
    /// The token of the state its last process saved as it stopped.
    pub(super) saved: Option<blake3::Hash>,
}

impl Tenant {
    pub(super) fn new(
        Identity {
            name,
            asked_with,
            data,
            restored,
        }: Identity,
        launched: bool,
        args: Vec<OsString>,
        listener: TcpListener,
        volume: Volume,
        cell: Option<Cell>,
    ) -> io::Result<Self> {
        let memory_kills = cell.as_ref().map(Cell::memory_kills).transpose()?;
        Ok(Self {
            port: name.1,
            name,
            launched,
            asked_with,
            data,
            args,
            listener: Some(listener),
            volume: Arc::new(volume),
            cell,
            state: new(restored),
            process: None,
            persisting: None,
            identity: None,
            asked: false,
            answered: None,
            memory_kills: memory_kills.unwrap_or(0),
            helper_gone: false,
            failed: false,
            saved: None,
        })
    }

    /// Nothing runs for this export.
    pub(super) fn idle(&self) -> bool {
        self.process.is_none() && self.persisting.is_none()
    }

    /// How the export was left, once it has stopped and nothing runs for it.
    pub(super) fn ended(&self) -> Option<End> {
        stopped(self.state).filter(|_| self.idle())
    }

    /// Give up everything held for a stopped export: with it go the last
    /// descriptors of its volume and its cgroup.
    pub(super) fn release(self) {
        let Self {
            volume, cell, port, ..
        } = self;
        // The lanes go first: the open helper ends with them.
        drop(volume);
        if let Some(Err(e)) = cell.as_ref().map(Cell::remove) {
            report(format_args!("export {port}: {e}"));
        }
    }

    /// Give the kernel one event and do what it says. An error is the
    /// launcher's pipe: what concerns this export alone is handled here.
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
            Action::Announce if self.launched => {
                say(format_args!("READY {} {}", self.name.0, self.name.1))
            }
            Action::Announce => Ok(()),
            Action::Tell { busy } if self.launched => {
                let word = if busy { "BUSY" } else { "IDLE" };
                say(format_args!("{word} {} {}", self.name.0, self.name.1))
            }
            Action::Tell { .. } => Ok(()),
            Action::Spawn => self.spawn(now),
            Action::Terminate => {
                self.signal(Signal::TERM);
                Ok(())
            }
            Action::Kill => {
                report(format_args!(
                    "export {}: its process stopped answering; killing it",
                    self.port
                ));
                self.failed |= self.state.stopping;
                self.signal(Signal::KILL);
                Ok(())
            }
            Action::Persist => self.persist(now),
            Action::GiveUp => {
                self.listener = None;
                report(format_args!(
                    "export {}: down after {} failures in a row{}; not restarting",
                    self.port,
                    self.state.failures,
                    if self.helper_gone {
                        ", its open helper gone"
                    } else {
                        ""
                    }
                ));
                say(format_args!("DOWN {}", self.shown()))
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
        say(format_args!("{word} {}", self.shown()))
    }

    /// How the lines about this export name it.
    fn shown(&self) -> String {
        if self.launched {
            format!("{} {}", self.name.0, self.name.1)
        } else {
            self.port.to_string()
        }
    }

    /// The export is durably revoked and the controller was told.
    pub(super) fn revoked(&self) -> bool {
        self.answered == Some(true)
    }

    pub(super) fn signal(&self, signal: Signal) {
        if let Some(Err(e)) = self.process.as_ref().map(|p| p.signal(signal)) {
            report(format_args!(
                "export {}: signalling its process: {e}",
                self.port
            ));
        }
    }

    /// Its process can no longer be watched: end it, and count an exit like
    /// any other. The other exports are untouched.
    pub(super) fn lost(&mut self, what: &str, e: &io::Error, now: u64) -> io::Result<()> {
        report(format_args!("export {}: {what}: {e}", self.port));
        // Dropping the process kills and reaps it.
        self.process = None;
        self.failed |= self.state.stopping;
        self.handle(Event::Exited { success: false }, now)
    }

    fn spawn(&mut self, now: u64) -> io::Result<()> {
        let started = match &self.listener {
            Some(listener) => Process::spawn(
                &self.args,
                self.state.discard,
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
                self.handle(Event::Exited { success: false }, now)
            }
        }
    }

    fn persist(&mut self, now: u64) -> io::Result<()> {
        let volume = Arc::clone(&self.volume);
        // A slow sync must not hold up the other exports.
        let port = self.port;
        let cell = self.cell.clone();
        let write = move || match &*volume {
            #[cfg(any(test, feature = "fixture"))]
            Volume::Path(directory) => directory.persist(),
            Volume::Handed(handed) => {
                report(format_args!(
                    "export {port}: a confined process writes its marker"
                ));
                persist_confined(handed, cell.as_ref())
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
            let written = crate::report::joined("revocation", writer.join()).and_then(|r| r);
            if let Err(e) = &written {
                report(format_args!("export {}: revoking: {e}", self.port));
            }
            let durable = written.is_ok();
            self.handle(Event::Persisted { durable }, now)?;
        }
        let Some(process) = self.process.as_mut().filter(|p| p.closed) else {
            return Ok(());
        };
        let status = match process.reap() {
            Ok(Some(status)) => status,
            Ok(None) => return Ok(()),
            Err(e) => return self.lost("reaping its process", &e, now),
        };
        let ready = process.ready;
        self.process = None;
        self.failed |= self.state.stopping && ready && !status.success();
        let expected = self.state.stopping && status.success();
        let out_of_memory = self.killed_for_memory();
        self.helper_gone = status.code() == Some(crate::handover::HELPER_GONE);
        self.handle(
            Event::Exited {
                success: status.success(),
            },
            now,
        )?;
        if !expected {
            let why = if out_of_memory {
                " (killed for memory)"
            } else if self.helper_gone {
                " (its open helper is gone)"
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

    /// Only what the report of an exit says: unreadable is reported, and no.
    fn killed_for_memory(&mut self) -> bool {
        let Some(cell) = &self.cell else {
            return false;
        };
        match cell.memory_kills() {
            Ok(kills) => std::mem::replace(&mut self.memory_kills, kills) < kills,
            Err(e) => {
                report(format_args!("export {}: {e}", self.port));
                false
            }
        }
    }
}
