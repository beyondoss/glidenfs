//! The server's process: its own copy of the library, on a thread of a process of the simulation.

use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketFlags, SocketType};
use std::ffi::{CString, c_char, c_void};
use std::io::{self, Read as _, Write as _};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// `sim_server_run` of `server-node`.
type Run = unsafe extern "C" fn(*const c_char, usize, *const AtomicBool, u32) -> i32;

/// `sim_server_watch` of `server-node`.
type Watch = unsafe extern "C" fn(glidenfs::watch::Watch);

/// `sim_cover` of each copy loaded, when the lines that run are counted.
type Cover = unsafe extern "C" fn(*const c_char);
static COVERS: std::sync::Mutex<Vec<Cover>> = std::sync::Mutex::new(Vec::new());

/// Write what each copy ran, after the story: into `SIM_COVER`, by seed and copy.
pub(crate) fn covered(seed: u64) {
    let Some(dir) = std::env::var_os("SIM_COVER") else { return };
    for (n, write) in COVERS.lock().expect("no panic").iter().enumerate() {
        let to = Path::new(&dir).join(format!("{seed}-{n}.profraw"));
        let to = CString::new(to.into_os_string().into_encoded_bytes()).expect("no nul");
        // SAFETY: a C string.
        unsafe { write(to.as_ptr()) };
    }
}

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
    // SAFETY: that symbol has this signature.
    (0..starts)
        .map(|n| {
            let found = own_copy(lib, &format!("server-{n}"), &[c"sim_server_run", c"sim_server_watch"])?;
            // SAFETY: those symbols have these signatures; the watcher's types are of one build.
            let (run, watch) = unsafe {
                (std::mem::transmute::<*mut c_void, Run>(found[0]), std::mem::transmute::<*mut c_void, Watch>(found[1]))
            };
            // SAFETY: as above.
            unsafe { watch(crate::replay::server) };
            Ok(Image(run))
        })
        .collect()
}

/// The addresses of `symbols` in a copy of `lib` that nothing else has loaded.
pub(crate) fn own_copy(lib: &Path, name: &str, symbols: &[&std::ffi::CStr]) -> Result<Vec<*mut c_void>, String> {
    let copy = format!("./{name}.so");
    std::fs::copy(lib, &copy).map_err(|e| format!("copy {name}: {e}"))?;
    let path = CString::new(copy).expect("no nul");
    // SAFETY: a C string; the library's initializers are the server's.
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        // SAFETY: `dlerror` after a failed `dlopen` is a C string.
        return Err(unsafe { std::ffi::CStr::from_ptr(libc::dlerror()) }.to_string_lossy().into_owned());
    }
    if std::env::var_os("SIM_COVER").is_some() {
        // SAFETY: the handle just opened and a C string.
        let entry = unsafe { libc::dlsym(handle, c"sim_cover".as_ptr()) };
        assert!(!entry.is_null(), "{name} has no sim_cover");
        // SAFETY: that symbol has this signature.
        COVERS.lock().expect("no panic").push(unsafe { std::mem::transmute::<*mut c_void, Cover>(entry) });
    }
    symbols
        .iter()
        .map(|symbol| {
            // SAFETY: the handle just opened and a C string.
            let entry = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
            if entry.is_null() { Err(format!("{name} has no {symbol:?}")) } else { Ok(entry) }
        })
        .collect()
}

pub(crate) struct Server {
    proc: simos::Proc,
    stop: &'static AtomicBool,
    thread: std::thread::JoinHandle<()>,
    control: Option<Control>,
}

/// The control socket, on the server's machine.
const SOCKET: &str = "control.sock";
const NAME: &str = "127.0.0.1 2049";

/// A launcher's connection to the control socket. One message is one line.
struct Control(OwnedFd);

impl Control {
    fn connect() -> Result<Self, String> {
        let (send, made) = std::sync::mpsc::channel();
        // From a process of the server's machine, as the launcher is one.
        let connected = simos::spawn_in(simos::Proc(1999), move || {
            for _ in 0..400 {
                let socket = rustix::net::socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None).expect("a socket");
                let at = SocketAddrUnix::new(SOCKET).expect("a short path");
                if rustix::net::connect(&socket, &at).is_ok() {
                    drop(send.send(socket));
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        });
        connected.join().map_err(|_| "the launcher panicked")?;
        made.recv().map(Self).map_err(|_| "the control socket never answered".into())
    }

    fn tell(&self, line: &str) -> Result<(), String> {
        rustix::net::send(&self.0, line.as_bytes(), SendFlags::NOSIGNAL).map(drop).map_err(|e| format!("{line}: {e}"))
    }

    /// The next message that begins with `word`.
    fn hear(&self, word: &str) -> Result<String, String> {
        loop {
            let mut line = [0; 512];
            let (n, _) = rustix::net::recv(&self.0, &mut line, RecvFlags::empty()).map_err(|e| format!("waiting for {word}: {e}"))?;
            let line = String::from_utf8_lossy(&line[..n]).into_owned();
            if n == 0 || line.starts_with("REFUSED") || line.starts_with("DOWN") {
                return Err(format!("waiting for {word}, heard {line:?}"));
            }
            if line.starts_with(word) {
                return Ok(line);
            }
        }
    }
}

impl Server {
    /// Start `image` as `proc` with the words `args`, under a lease of `lease_s` seconds. It runs until the world kills or stops it.
    pub(crate) fn start(image: Image, proc: simos::Proc, args: &[&str], lease_s: u32) -> Self {
        let run = image.0;
        let words: Vec<u8> = args.join("\0").into_bytes();
        let stop: &'static AtomicBool = Box::leak(Box::default());
        let thread = simos::spawn_in(proc, move || {
            // SAFETY: the words live as long as this thread, and the flag for ever.
            let ended = unsafe { run(words.as_ptr().cast(), words.len(), stop, lease_s) };
            // A server that ends by itself is a fault of the product.
            assert!(ended == 0 && stop.load(Ordering::SeqCst), "the server ended with {ended}");
        });
        Self { proc, stop, thread, control: None }
    }

    /// The same, by way of the control socket: the volume is added with `words`, and serves when this returns.
    pub(crate) fn launch(image: Image, proc: simos::Proc, words: &str, lease_s: u32, lends: bool) -> Result<Self, String> {
        let mut args = vec!["--control", SOCKET, "--recovery"];
        if lends {
            args.push("--owners");
        }
        let mut server = Self::start(image, proc, &args, lease_s);
        let control = Control::connect()?;
        control.tell(&format!("ADD {NAME} volume 127.0.0.1{words} direct"))?;
        control.hear("READY ")?;
        server.control = Some(control);
        Ok(server)
    }

    /// Stop the volume, then the server. The words that hand what it saved to the next, if it saved everything.
    pub(crate) fn stop(self) -> Result<Option<String>, String> {
        let control = self.control.ok_or("a server with no control socket")?;
        control.tell(&format!("STOP {NAME}"))?;
        let said = control.hear("STOPPED ")?;
        self.stop.store(true, Ordering::SeqCst);
        self.thread.join().map_err(|_| "the server panicked")?;
        simos::kill(self.proc);
        Ok(said.split_once(" clean ").map(|(_, token)| format!(" resume={token}")))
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
