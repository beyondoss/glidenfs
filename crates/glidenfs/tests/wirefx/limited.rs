//! The server binary under a descriptor limit of its own, which an in-process
//! server cannot have: the limit is a property of the process.
use crate::{
    server::fresh_root,
    wire::{Client, Res, fail, free_ports},
};
use std::{
    io::{BufRead, BufReader},
    path::PathBuf,
    process::{Child, Command, Stdio},
};

/// The server binary under `prlimit --nofile=soft:hard`, one export per root.
pub(crate) struct Limited {
    child: Child,
    exports: Vec<(u16, PathBuf)>,
}

impl Limited {
    pub(crate) fn command(
        name: &str,
        exports: usize,
        limit: (usize, usize),
    ) -> Res<(Command, Vec<(u16, PathBuf)>)> {
        let mut command = Command::new("prlimit");
        command
            .arg(format!("--nofile={}:{}", limit.0, limit.1))
            .arg("--")
            .arg(env!("CARGO_BIN_EXE_glidenfs"));
        let mut served = Vec::new();
        for (index, port) in free_ports(exports)
            .map_err(|e| e.to_string())?
            .into_iter()
            .enumerate()
        {
            let root = fresh_root(&format!("limited-{name}-{index}"), false)?;
            command
                .args(["127.0.0.1", &port.to_string()])
                .arg(&root)
                .arg("127.0.0.1");
            served.push((port, root));
        }
        Ok((command, served))
    }

    pub(crate) fn start(name: &str, exports: usize, limit: (usize, usize)) -> Res<Self> {
        let (mut command, exports) = Self::command(name, exports, limit)?;
        let child = command
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("prlimit: {e}"))?;
        let mut server = Self { child, exports };
        let stdout = server.child.stdout.take().ok_or("no stdout")?;
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        if line.trim() != "READY" {
            return fail(format!("the server did not start: {line:?}"));
        }
        Ok(server)
    }

    /// A client of `owner` on export `export`.
    pub(crate) fn client(&self, export: usize, owner: &[u8]) -> Res<Client> {
        let (port, root) = self.exports.get(export).ok_or("no export")?;
        Client::on(*port, root.clone(), 2, owner)
    }
}

impl Drop for Limited {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
