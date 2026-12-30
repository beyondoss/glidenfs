//! The server's process: its own copy of the library, on a thread of a process of the simulation.

use std::ffi::{CString, c_char, c_void};
use std::io::{self, Read as _, Write as _};
use std::net::TcpStream;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

/// `sim_server_run` of `server-node`.
type Run = unsafe extern "C" fn(*const c_char, usize, *const AtomicBool) -> i32;

/// An empty volume with the identity key and epoch file a new one starts from.
pub(crate) fn fresh_volume(root: &Path) -> io::Result<()> {
    let _ = std::fs::remove_dir_all(root);
    std::fs::create_dir_all(root.join("v000"))?;
    for (name, contents) in [(".glidenfs-key", &[7_u8; 32][..]), (".glidenfs-epoch", b"GNFSNEW1")] {
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join(name))?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    Ok(())
}

/// A copy of the server's library, loaded and not yet started: a process's image. Each start takes one, so that it begins with a new
/// process's statics.
pub(crate) struct Image(Run);

/// Load `starts` images of `lib`. Before the simulation: loading is not simulated.
pub(crate) fn load(lib: &Path, starts: usize) -> Result<Vec<Image>, String> {
    let one = |n: usize| {
        let copy = format!("./server-{n}.so");
        std::fs::copy(lib, &copy).map_err(|e| format!("copy the server: {e}"))?;
        let path = CString::new(copy).expect("no nul");
        // SAFETY: a C string; the library's initializers are the server's.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            // SAFETY: `dlerror` after a failed `dlopen` is a C string.
            return Err(unsafe { std::ffi::CStr::from_ptr(libc::dlerror()) }.to_string_lossy().into_owned());
        }
        // SAFETY: the handle just opened and a C string.
        let entry = unsafe { libc::dlsym(handle, c"sim_server_run".as_ptr()) };
        if entry.is_null() {
            return Err("the library has no sim_server_run".to_string());
        }
        // SAFETY: that symbol has this signature.
        Ok(Image(unsafe { std::mem::transmute::<*mut c_void, Run>(entry) }))
    };
    (0..starts).map(one).collect()
}

pub(crate) struct Server {
    stop: Arc<AtomicBool>,
    ended: Arc<AtomicI32>,
    thread: JoinHandle<()>,
}

impl Server {
    /// Start `image` as `proc` with the words `args`.
    pub(crate) fn start(image: Image, proc: simos::Proc, args: &[&str]) -> Self {
        let run = image.0;
        let words: Vec<u8> = args.join("\0").into_bytes();
        let stop = Arc::new(AtomicBool::new(false));
        let ended = Arc::new(AtomicI32::new(-1));
        let (flag, code) = (Arc::clone(&stop), Arc::clone(&ended));
        let thread = simos::spawn_in(proc, move || {
            // SAFETY: the words and the flag live as long as this thread.
            let ended = unsafe { run(words.as_ptr().cast(), words.len(), Arc::as_ptr(&flag)) };
            code.store(ended, Ordering::Relaxed);
        });
        Self { stop, ended, thread }
    }

    pub(crate) fn stop(self) -> Result<(), String> {
        self.stop.store(true, Ordering::Release);
        self.thread.join().map_err(|_| "the server panicked".to_string())?;
        match self.ended.load(Ordering::Relaxed) {
            0 => Ok(()),
            code => Err(format!("the server ended with {code}")),
        }
    }
}

/// Whether a NULL call to `port` gets a reply (RFC 5531 §9).
fn answers(port: u16) -> bool {
    let call: [u32; 11] = [0x8000_0028, 1, 0, 2, 100_003, 4, 0, 0, 0, 0, 0];
    let ask = || -> io::Result<()> {
        let mut stream = TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(Duration::from_millis(100)))?;
        stream.write_all(&call.map(u32::to_be_bytes).concat())?;
        stream.read_exact(&mut [0; 4])
    };
    ask().is_ok()
}

pub(crate) fn wait_until_serving(port: u16) -> Result<(), String> {
    for _ in 0..400 {
        if answers(port) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Err(format!("the server on {port} never answered"))
}
