//! The disk layer: GlideFS over its HTTP API, one ublk device a volume, ext4.
//! Both operations are safe to repeat, and a release that fails leaves the
//! disk attached and mounted.

use crate::{config::Spec, gate::Gates};
use std::{
    io,
    path::Path,
    process::{Command, Stdio},
};

/// The longest a drain may take before the release counts as failed.
const DRAIN_SECONDS: &str = "120";
const SIZE_GB: u64 = 1024;

#[derive(Clone)]
pub(crate) struct Disks {
    api: String,
}

fn run(command: &mut Command) -> io::Result<String> {
    let out = command.stdin(Stdio::null()).output()?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(io::Error::other)
    } else {
        Err(io::Error::other(format!(
            "{command:?}: {} {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

fn mounted(root: &Path) -> io::Result<bool> {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
    let root = root.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(mounts.lines().any(|l| l.split(' ').nth(4) == Some(root)))
}

impl Disks {
    pub(crate) fn new(api: String) -> Self {
        Self { api }
    }

    /// One request; the body of a 2xx answer.
    fn call(&self, method: &str, path: &str, body: Option<&str>) -> io::Result<String> {
        let mut curl = Command::new("curl");
        curl.args([
            "-sS",
            "--fail-with-body",
            "--max-time",
            DRAIN_SECONDS,
            "-X",
            method,
        ]);
        if let Some(body) = body {
            curl.args(["-H", "content-type: application/json", "-d", body]);
        }
        run(curl.arg(format!("{}{path}", self.api)))
    }

    /// GlideFS's entry for `name`, if it has one.
    fn export(&self, name: &str) -> io::Result<Option<serde_json::Value>> {
        let all: serde_json::Value =
            serde_json::from_str(&self.call("GET", "/api/exports", None)?)
                .map_err(io::Error::other)?;
        let exports = all.get("exports").and_then(serde_json::Value::as_array);
        let named = |e: &&serde_json::Value| e.get("name").and_then(|n| n.as_str()) == Some(name);
        Ok(exports.into_iter().flatten().find(named).cloned())
    }

    /// The block device of `name`, if the disk is attached.
    pub(crate) fn attached(&self, name: &str) -> io::Result<Option<String>> {
        let device = |e: serde_json::Value| Some(e.get("device")?.as_str()?.to_owned());
        Ok(self.export(name)?.and_then(device))
    }

    /// Mount the attached disk of `name` on `root`, if it is not.
    pub(crate) fn mount(&self, name: &str, root: &Path) -> io::Result<()> {
        if mounted(root)? {
            return Ok(());
        }
        let device = self
            .attached(name)?
            .ok_or_else(|| io::Error::other(format!("{name} is not attached")))?;
        run(Command::new("mount").arg(device).arg(root)).map(drop)
    }

    fn query(spec: &Spec) -> String {
        format!(
            "pool={}&inc={}&holder=1:1&class=instance",
            spec.pool, spec.inc
        )
    }

    /// Attach and mount. `intent=attach`: a volume that exists is never made
    /// blank.
    pub(crate) fn attach(&self, spec: &Spec, gates: &Gates) -> io::Result<()> {
        if self.attached(&spec.name)?.is_none() {
            let body = format!(
                r#"{{"size_gb":{SIZE_GB},"transport":"ublk","ublk_queues":1,"generation":{}}}"#,
                spec.generation
            );
            let path = format!(
                "/api/exports/{}?intent=attach&{}",
                spec.name,
                Self::query(spec)
            );
            self.call("PUT", &path, Some(&body))?;
            crate::say(&spec.name, format_args!("disk put"));
        }
        gates.pass("attached", &spec.name);
        self.mount(&spec.name, &spec.root)
    }

    /// Unmount, have everything uploaded, then release the disk, never with a
    /// purge.
    pub(crate) fn release(&self, spec: &Spec, gates: &Gates) -> io::Result<()> {
        if mounted(&spec.root)? {
            run(Command::new("umount").arg(&spec.root))?;
        }
        gates.pass("umounted", &spec.name);
        // Released only once GlideFS has no export: a removal that did not
        // finish leaves one with no device, and is asked again.
        if self.export(&spec.name)?.is_none() {
            return Ok(());
        }
        let export = format!("/api/exports/{}", spec.name);
        let drained = self.call(
            "POST",
            &format!("{export}/drain?{}", Self::query(spec)),
            None,
        );
        let released = drained.and_then(|_| {
            gates.pass("drained", &spec.name);
            self.call("DELETE", &format!("{export}?{}", Self::query(spec)), None)
        });
        match released {
            Ok(_) => Ok(()),
            Err(e) => {
                // Left as it was: attached and mounted.
                if let Err(m) = self.mount(&spec.name, &spec.root) {
                    return Err(io::Error::other(format!("{e}; not mounted again: {m}")));
                }
                Err(e)
            }
        }
    }
}
