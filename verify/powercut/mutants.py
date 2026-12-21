#!/usr/bin/env python3
"""Deliberate durability regressions of GlideNFS for the power-cut harness (never merged into the server).

Two classes (CLASS below). "flush": the production code drops or reorders an fsync, so a reply leaves
before the data or directory entry it promises is on stable storage. "claim": the code does not touch a
flush; it lies about durability (the committed field) or loses a durable record (the write verifier, the
exclusive-create verifier), which the harness sees only after a restart. Each makes one durability step
or claim wrong. The harness must go red
on it, naming the contract it breaks. `apply NAME SRC DST` copies SRC's crates into DST with exactly
one replacement made (it refuses to continue if the text is not found exactly once, so a mutant
cannot silently stop mutating after the server changes).

  list                       one line per mutant: name, the harness flags that expose it, the contract it breaks
  apply NAME SRC DST
"""
import shutil
import sys
from pathlib import Path

W = "crates/glidenfs/src/volume/"
MUTANTS = {
    "sync-noop": (W + "writeback.rs",
                  "        self.finish_sync(file.sync_all())\n",
                  "        let _ = file;\n        self.finish_sync(Ok(()))\n",
                  "every fsync is a no-op: FILE_SYNC data, COMMIT, SETATTR, directory syncs"),
    "filesync-lie": (W + "writeback.rs",
                     "(n, 0)\n        } else {",
                     "(n, 2)\n        } else {",
                     "an UNSTABLE write answers committed=FILE_SYNC4 without syncing (18.32.3)"),
    "commit-nosync": (W + "writeback.rs",
                      "        export.sync(&witness.file)?;\n        lock(&self.pending)?.flushing = None;",
                      "        let _ = &witness;\n        lock(&self.pending)?.flushing = None;",
                      "COMMIT returns OK without flushing the UNSTABLE data (18.3.3)"),
    "remove-nosync": (W + "namespace.rs",
                      "        self.volume.retire(&child)?;\n        self.volume.writeback.sync(&parent)?;\n",
                      "        self.volume.retire(&child)?;\n        let _ = &parent;\n",
                      "REMOVE replies before the directory is durable (policy)"),
    "rename-nosync": (W + "namespace.rs",
                      "        self.volume.writeback.sync(&to)?;\n        if let Some(from) = from {\n            self.volume.writeback.sync(&from)?;\n        }\n",
                      "        let _ = (&to, &from);\n",
                      "RENAME replies before either directory is durable (policy; atomicity 18.26.3 must still hold)"),
    "open-create-nosync": (W + "open.rs",
                           "            if let Some(dir) = sync_parent {\n                self.volume.writeback.sync(&dir)?;\n            }\n",
                           "            let _ = &sync_parent;\n",
                           "OPEN(CREATE) replies before the new directory entry is durable (policy)"),
    "setsize-nosync": (W + "namespace.rs",
                       "            if let Some(fd) = metadata_fd.as_ref().or(data_fd.as_deref()) {\n                self.volume.writeback.sync(fd)?;",
                       "            if let Some(fd) = metadata_fd.as_ref().or(data_fd.as_deref()) {\n                let _ = fd;",
                       "SETATTR(size) replies before the size is durable (policy)"),
    "filesync-write-nosync": (W + "writeback.rs",
                              "            let n = store()?;\n            export.sync(&fd)?;\n",
                              "            let n = store()?;\n            let _ = &fd;\n",
                              "a FILE_SYNC4/DATA_SYNC4 write replies before its data and metadata are synced (18.32.3)"),
    "filesync-sync-before-write": (W + "writeback.rs",
                                   "            let n = store()?;\n            export.sync(&fd)?;\n",
                                   "            export.sync(&fd)?;\n            let n = store()?;\n",
                                   "a FILE_SYNC4/DATA_SYNC4 write syncs, then writes: the reply leaves with the data unflushed (18.32.3)"),
    "create-parent-nosync": (W + "namespace.rs",
                             "        self.settle_created(&target, &dir, name, &child, &parent, mode)?;\n        self.volume.writeback.sync(&parent)?;\n",
                             "        self.settle_created(&target, &dir, name, &child, &parent, mode)?;\n        let _ = &parent;\n",
                             "CREATE (mkdir, symlink, special) replies before the directory entry is durable (policy)"),
    "link-nosync": (W + "namespace.rs",
                    "        })?;\n        self.volume.writeback.sync(&parent)?;\n        change_info(out, before, dir.change()?);\n        Ok(())\n    }\n",
                    "        })?;\n        let _ = &parent;\n        change_info(out, before, dir.change()?);\n        Ok(())\n    }\n",
                    "LINK replies before the new name is durable (policy)"),
    "verifier-static": (W + "epoch.rs",
                        "    Ok(encode_epoch(next, mask(key)).to_be_bytes())",
                        "    Ok(encode_epoch(next.min(1), mask(key)).to_be_bytes())",
                        "the write verifier is the same after a restart (18.32.3, 18.3.3)"),
    "excl-verifier-lost": (W + "creation.rs",
                           "            fs::fsetxattr(&staged, record.name(), &[], fs::XattrFlags::CREATE)?;\n",
                           "            let _ = record.name();\n",
                           "the exclusive-create verifier is not stored (18.16.4)"),
}


# "flush" mutants drop or reorder a sync in production code; "claim" mutants lie about durability or lose a
# durable record without touching a flush (filesync-lie answers committed=FILE_SYNC4 for an UNSTABLE write).
CLASS = {"verifier-static": "claim", "excl-verifier-lost": "claim", "filesync-lie": "claim"}


# The default is a filesystem-level run (no server restart); the verifier and exclusive-create
# mutants are only visible through a restarted server, whose first reads wait out a 90 s grace.
FLAGS = {"verifier-static": "--limit 6", "excl-verifier-lost": "--first-op 49 --limit 3"}


def apply(name, src, dst):
    path, old, new, _ = MUTANTS[name]
    src, dst = Path(src), Path(dst)
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("target", ".git"))
    f = dst / path
    text = f.read_text()
    if text.count(old) != 1:
        sys.exit(f"mutant {name}: expected exactly one match in {path}, found {text.count(old)}")
    f.write_text(text.replace(old, new))


if __name__ == "__main__":
    if sys.argv[1] == "list":
        for n, m in MUTANTS.items():
            print(f"{n}\t{FLAGS.get(n, '--no-server')}\t{m[3]}\t{CLASS.get(n, 'flush')}")
    else:
        apply(*sys.argv[2:5])
