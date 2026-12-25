//! What the launcher keeps of each volume: [`sleep::kept`], on a file system
//! that survives the machine. A file is one token in hex, or `-`.
//!
//! [`sleep::kept`]: glidenfs_kernels::sleep::kept

use crate::Token;
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

fn directory(state: &Path) -> std::path::PathBuf {
    state.join("kept")
}

pub(crate) fn read(state: &Path, name: &str) -> io::Result<Option<Token>> {
    match fs::read_to_string(directory(state).join(name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
        Ok(text) if text == "-" => Ok(None),
        Ok(text) => Token::from_hex(text).map(Some).map_err(io::Error::other),
    }
}

/// Durable when it returns: the file is synced, then renamed over the old one,
/// then the directory is synced.
pub(crate) fn write(state: &Path, name: &str, token: Option<Token>) -> io::Result<()> {
    let directory = directory(state);
    fs::create_dir_all(&directory)?;
    let new = directory.join(format!("{name}.new"));
    let mut file = File::create(&new)?;
    let text = token.map_or_else(|| "-".to_owned(), |t| t.to_hex().to_string());
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&new, directory.join(name))?;
    File::open(&directory)?.sync_all()
}
