// ---------------------------------------------------------------------------
// Unix: a non-blocking `UnixListener` and a bounded pool of half-open clients.
// ---------------------------------------------------------------------------
use super::chan::{Channel, Conn, ReadOutcome, Recv, Sent, WriteOutcome};
use super::hold::{Held, Ticket};
use super::wire::{
    expired, reply_too_large, ACCEPT_PER_TICK, ACCEPT_RETRY, BUSY_REPLY, CLIENT_POLL,
    DRAIN_DEADLINE, DRAIN_GRACE, ENDPOINT_CHECK_EVERY, HANDOVER_CAP, HOLD_EXPIRED_REPLY,
    HOLD_FULL_REPLY, MAX_LINGER, MAX_OUTBOX, MAX_REPLY, MAX_SLOTS, OVERSIZE_REPLY,
    REFUSAL_REPORT_EVERY, REPLY_DEADLINE, REPLY_STALL, STOP_JOIN_UNIX, STOP_POLL, TOO_LARGE_REPLY,
};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

extern "C" {
    fn geteuid() -> u32;
    fn shutdown(fd: i32, how: i32) -> i32;
}

/// `SHUT_RDWR`: the same value on Linux, Android, macOS and the BSDs.
const SHUT_RDWR: i32 = 2;

/// What `poll` returns once the accept thread has exited: the endpoint takes
/// no more clients, and a host that keeps polling would otherwise never know.
fn accept_thread_gone() -> io::Error {
    io::Error::new(
        io::ErrorKind::Other,
        "the ctl accept thread has exited; the endpoint accepts no more clients",
    )
}

/// The waker a [`Listener::bind_waking`] accept thread rings on each connect.
pub type Wake = Box<dyn Fn() + Send + Sync + 'static>;

/// The accept thread and the bounded channel it hands accepted streams over.
///
/// `accept(2)` is the one call in this transport that can wait, so it gets a
/// thread of its own: the thread blocks on the listening socket, forwards each
/// accepted stream to the run loop over `rx`, rings the waker, and blocks
/// again. The peer-uid gate, the slot pool and its eviction still run in
/// [`Listener::accept_new`] on the run loop, on the stream the thread
/// forwarded instead of one `accept` returned. The one refusal the thread
/// makes itself is at the door: the hand-over holds at most [`HANDOVER_CAP`]
/// streams the loop has not taken yet (the kernel backlog used to be that
/// bound), and a client past it is answered [`BUSY_REPLY`] and closed at once,
/// counted in `busy` and reported by `report_refusals` with the credential
/// refusals, at the same bounded rate.
///
/// `O_NONBLOCK` is a property of the open file description, shared by every
/// dup of the socket, so the listener is set blocking as a whole and the run
/// loop never calls `accept` on it in this mode.
struct Acceptor {
    rx: Receiver<UnixStream>,
    stop: Arc<AtomicBool>,
    /// Clients turned away at the door since the last report.
    busy: Arc<AtomicUsize>,
    thread: Option<JoinHandle<()>>,
}

impl Acceptor {
    fn start(listener: &UnixListener, wake: Wake) -> io::Result<Acceptor> {
        let dup = listener.try_clone()?;
        dup.set_nonblocking(false)?;
        let (tx, rx) = mpsc::sync_channel(HANDOVER_CAP);
        let stop = Arc::new(AtomicBool::new(false));
        let busy = Arc::new(AtomicUsize::new(0));
        let (flag, counter) = (Arc::clone(&stop), Arc::clone(&busy));
        let thread = thread::Builder::new()
            .name("ipc-accept".to_string())
            .spawn(move || accept_loop(dup, tx, wake, flag, counter))?;
        Ok(Acceptor {
            rx,
            stop,
            busy,
            thread: Some(thread),
        })
    }

    /// Ask the thread to leave and wait for it, for at most [`STOP_JOIN_UNIX`].
    /// `shutdown(2)` on the listening socket wakes a blocked `accept` on Linux;
    /// where it does not (macOS reports `ENOTCONN` and the wait stands), a
    /// connect to our own path does. Both are attempted. A thread that cannot
    /// be woken (the path was taken over by another socket) is detached past
    /// the deadline and dies with the process rather than hanging the drop.
    /// Streams still in the hand-over are dropped here, so their clients see
    /// EOF rather than a connection nobody will ever read.
    ///
    /// The thread checks the stop flag immediately before ringing, so at most
    /// one ring can land after the listener is gone — when the check and the
    /// drop interleave just so. A waker must be harmless then (a doorbell
    /// `try_send` into a dropped or empty slot is).
    fn stop(&mut self, fd: i32, path: &Path) {
        self.stop.store(true, Ordering::SeqCst);
        // SAFETY: `fd` is the listener's open descriptor, borrowed for the
        // call; shutdown on a listening socket either wakes `accept` or fails
        // harmlessly, and either way touches nothing but that socket.
        unsafe { shutdown(fd, SHUT_RDWR) };
        let _ = UnixStream::connect(path);
        if let Some(thread) = self.thread.take() {
            let deadline = Instant::now() + STOP_JOIN_UNIX;
            while !thread.is_finished() && Instant::now() < deadline {
                thread::sleep(STOP_POLL);
            }
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                eprint!("[ipc] the accept thread did not stop in time; detached\r\n");
            }
        }
        while self.rx.try_recv().is_ok() {}
    }
}

/// The accept thread's body: block, forward, ring, repeat, until told to stop.
fn accept_loop(
    listener: UnixListener,
    tx: SyncSender<UnixStream>,
    wake: Wake,
    stop: Arc<AtomicBool>,
    busy: Arc<AtomicUsize>,
) {
    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                match tx.try_send(stream) {
                    Ok(()) => {}
                    Err(TrySendError::Full(stream)) => {
                        // The loop has not taken what it was handed: turn this
                        // one away at the door, with the reason where the
                        // close delivers it. One non-blocking write, no wait.
                        busy.fetch_add(1, Ordering::Relaxed);
                        refuse_busy(stream);
                        continue;
                    }
                    Err(TrySendError::Disconnected(_)) => return, // the Listener is gone
                }
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                // A waker that panics must not take acceptance down with it:
                // the thread is the only path clients have in.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(&wake));
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // EMFILE, ECONNABORTED, the socket shut down from `Drop`: the
            // stop flag decides whether this is the end; otherwise nap, so a
            // persistent error is a slow loop and not a hot one.
            Err(_) => {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(ACCEPT_RETRY);
            }
        }
    }
}

/// Tell a client turned away at the door why, and close. The stream is still
/// blocking here; it is switched first so the write cannot wait, and whatever
/// the kernel declines to take is simply not said.
fn refuse_busy(mut stream: UnixStream) {
    if stream.set_nonblocking(true).is_ok() {
        let mut line = BUSY_REPLY.as_bytes().to_vec();
        line.push(b'\n');
        let _ = stream.write(&line);
    }
}

/// The effective uid of the connected peer, if the OS can report it. `None`
/// means the credential could not be read — which the caller treats as a
/// REFUSAL, not as permission. An unverifiable peer is exactly the one to turn
/// away.
///
/// Linux/Android use `SO_PEERCRED`; macOS/BSD use `getpeereid`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    use std::ffi::c_void;
    #[repr(C)]
    struct Ucred {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut c_void,
            optlen: *mut u32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_PEERCRED: i32 = 17;
    let mut cred = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<Ucred>() as u32;
    // SAFETY: `cred` and `len` are live locals, and `len` is exactly the size of
    // the buffer getsockopt may write; `fd` is only borrowed for the call.
    let r = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            &mut cred as *mut Ucred as *mut c_void,
            &mut len,
        )
    };
    (r == 0).then_some(cred.uid)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn peer_uid(fd: std::os::unix::io::RawFd) -> Option<u32> {
    extern "C" {
        fn getpeereid(fd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    }
    let mut euid = 0u32;
    let mut egid = 0u32;
    // SAFETY: both out-pointers are live locals; `fd` is only borrowed.
    (unsafe { getpeereid(fd, &mut euid, &mut egid) } == 0).then_some(euid)
}

pub fn address(app: &str, pid: u32) -> String {
    std::env::temp_dir()
        .join(format!("{app}-ctl-{pid}.sock"))
        .to_string_lossy()
        .into_owned()
}

/// The syscall half of one accepted connection.
struct Stream(UnixStream);

impl Conn for Stream {
    fn recv(&mut self, buf: &mut [u8]) -> Recv {
        match self.0.read(buf) {
            Ok(0) => Recv::Closed,
            Ok(n) => Recv::Data(n),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Recv::WouldBlock,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => Recv::Retry,
            Err(_) => Recv::Closed,
        }
    }

    fn send(&mut self, buf: &[u8]) -> Sent {
        match self.0.write(buf) {
            Ok(n) => Sent::Wrote(n),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Sent::WouldBlock,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => Sent::WouldBlock,
            Err(_) => Sent::Failed,
        }
    }
}

/// `(dev, ino)` of the bound socket file: the identity a hijacker cannot
/// forge by unlinking the path and binding their own socket over it.
fn socket_ident(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Make way for a bind at `path`, without taking the path from a server
/// that is still serving on it.
///
/// The bind used to unlink whatever was there first. That was sound while
/// every address carried the binder's own pid; with an address the caller
/// chooses it unlinked a running server's socket from under it, and removed
/// any other file a mistyped path happened to name. So, in order: nothing
/// there is fine; something that is not a socket is refused and left alone
/// (a symlink included: it is not followed); a socket that accepts a connect
/// has a live server and is refused as `AddrInUse`; a socket that refuses one
/// is what a crash leaves, and is removed.
///
/// The probe is one connection that sends nothing and closes, which the live
/// server's pool sheds like any client that hangs up. Between the probe and
/// the unlink another same-user process could bind the path; that race is the
/// same-user non-goal the crate documents, and the loser's tripwire fires.
fn clear_stale(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if !meta.file_type().is_socket() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "refusing to bind {}: a file that is not a socket is already there",
                path.display()
            ),
        ));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AddrInUse,
            format!("a server is already listening on {}", path.display()),
        )),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            let _ = std::fs::remove_file(path);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io::Error::new(
            e.kind(),
            format!(
                "refusing to replace {}: cannot tell whether a server is listening there ({e})",
                path.display()
            ),
        )),
    }
}

/// Bind a unix-domain socket at `path` the hardened way, for both kinds of
/// listener: a path that fits `sun_path`, a stale socket cleared and a live
/// one refused ([`clear_stale`]), and the socket file `0600` or no socket at
/// all. Blocking; the caller sets what it needs.
fn bind_socket(path: &Path) -> io::Result<UnixListener> {
    // A unix-domain socket path must fit in `sockaddr_un.sun_path`, which
    // holds fewer bytes on macOS/BSD (104, incl. the NUL) than on Linux
    // (108). macOS's per-user `$TMPDIR` (`/var/folders/…`) is long, so
    // guard explicitly and fail with an actionable message rather than a
    // cryptic OS error from deep inside `UnixListener::bind`.
    const SUN_PATH_MAX: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
        108
    } else {
        104
    };
    // `>=`: one byte of `sun_path` is reserved for the trailing NUL.
    if path.as_os_str().len() >= SUN_PATH_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "control-socket path is {} bytes, over the {}-byte \
                     unix-domain socket limit on this platform: {}",
                path.as_os_str().len(),
                SUN_PATH_MAX,
                path.display()
            ),
        ));
    }
    // A stale socket file from a crashed prior run would block the bind;
    // a live server's must stay where it is.
    clear_stale(path)?;
    let listener = UnixListener::bind(path)?;
    // Owner-only (0600) so the socket file itself is not connectable by
    // other users — defense in depth beneath the per-connection uid check.
    //
    // The result used to be discarded. A defense that silently does not
    // apply is worse than none, because everything above it assumes it
    // held: if the mode cannot be set, the socket is world-connectable and
    // atrium would have carried on serving on it. Refuse to bind instead,
    // and take the socket file with us so nothing is left listening.
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to serve on {}: could not restrict it to this user ({e})",
                    path.display()
                ),
            ));
        }
    }
    Ok(listener)
}

pub struct Listener {
    listener: UnixListener,
    path: PathBuf,
    /// `(dev, ino)` recorded immediately after bind.
    ident: Option<(u64, u64)>,
    /// Last time the endpoint identity was re-checked (at most ~1/s).
    checked: Instant,
    /// A pending endpoint-integrity alarm for the caller to surface.
    alarm: Option<String>,
    /// Whether the alarm has already been printed, so a permanent hijack
    /// does not spam the terminal once a second forever.
    alarm_reported: bool,
    /// Half-open clients: accepted, still assembling their request. Bounded,
    /// each with its own deadline. A single silent connection used to hold
    /// the whole channel for CLIENT_DEADLINE because `accept` was
    /// unreachable while one request was in flight — one connection per
    /// second was enough to lock out every pane and the operator.
    slots: VecDeque<Channel<Stream>>,
    /// The connection whose request was handed to the run loop.
    cur: Option<Channel<Stream>>,
    /// Peers turned away by the credential gate since the last report, and
    /// when that report went out. Counted rather than printed on the spot:
    /// an `eprint!` per refusal, inside the accept loop, is an unbounded
    /// terminal write whose rate is chosen by whoever is connecting.
    refused: usize,
    refusal_reported: Option<Instant>,
    /// How many door refusals (`Acceptor::busy`) the last report covered.
    busy_reported: usize,
    /// Replies still being handed to the kernel a buffer at a time. The flag
    /// marks a *refused* client, which atrium keeps draining until it hangs up
    /// so the refusal is not lost to a reset (see `Channel::drain_input`).
    outbox: VecDeque<(Channel<Stream>, Option<Instant>)>,
    /// Requests the caller took off the latch to answer later (`park`).
    held: Held<Channel<Stream>>,
    /// The accept thread, when bound with `bind_waking`; `None` means the run
    /// loop accepts for itself, non-blocking, once per poll.
    accept: Option<Acceptor>,
}

impl Listener {
    pub fn bind(addr: &str) -> io::Result<Listener> {
        Self::bind_with(addr, None)
    }

    pub fn bind_waking(addr: &str, wake: Wake) -> io::Result<Listener> {
        Self::bind_with(addr, Some(wake))
    }

    fn bind_with(addr: &str, wake: Option<Wake>) -> io::Result<Listener> {
        let path = PathBuf::from(addr);
        let listener = bind_socket(&path)?;
        listener.set_nonblocking(true)?;
        let ident = socket_ident(&path);
        // The accept thread, if asked for: it needs the socket blocking, and
        // a failure to start it is a failure to bind (the caller asked to be
        // woken; silently polling instead would be the lie this crate exists
        // to avoid).
        let accept = match wake {
            Some(wake) => match Acceptor::start(&listener, wake) {
                Ok(a) => Some(a),
                Err(e) => {
                    let _ = std::fs::remove_file(&path);
                    return Err(e);
                }
            },
            None => None,
        };
        Ok(Listener {
            listener,
            path,
            ident,
            checked: Instant::now(),
            alarm: None,
            alarm_reported: false,
            slots: VecDeque::new(),
            cur: None,
            refused: 0,
            refusal_reported: None,
            busy_reported: 0,
            outbox: VecDeque::new(),
            held: Held::new(),
            accept,
        })
    }

    /// How many requests are held for a later answer. Tests and diagnostics.
    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    /// Take the request the last `poll` returned off the latch, to answer it
    /// later with [`respond_parked`](Listener::respond_parked). `None` when
    /// nothing is outstanding, or when the hold pool is full — in which case
    /// the client has already been refused with [`HOLD_FULL_REPLY`] and will
    /// ask again.
    pub fn park(&mut self) -> Option<Ticket> {
        let now = Instant::now();
        let mut ch = self.cur.take()?;
        if self.held.is_full() {
            ch.queue(HOLD_FULL_REPLY, now);
            let _ = ch.pump_write(now);
            let _ = self.park_reply(ch, None, now);
            return None;
        }
        Some(self.held.park(ch, now))
    }

    /// Answer a held request through the same never-blocking path as
    /// `respond`. `NotFound` for a ticket that is no longer held: answered,
    /// timed out, or its client left.
    pub fn respond_parked(&mut self, ticket: Ticket, reply: &str) -> io::Result<()> {
        let Some(ch) = self.held.take(ticket) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no such held request: it was answered, timed out, or its client left",
            ));
        };
        // Borrow the latch for the write without disturbing a request the
        // caller may still owe an answer.
        let outstanding = self.cur.replace(ch);
        let r = self.respond(reply);
        self.cur = outstanding;
        r
    }

    /// Tickets whose hold is over since the last call; see `Held::take_expired`.
    pub fn take_expired(&mut self) -> Vec<Ticket> {
        self.held.take_expired()
    }

    /// Age the held requests: drop those whose client left, report the ones
    /// past the deadline, and refuse the ones reported last time that are still
    /// unanswered.
    fn service_held(&mut self, now: Instant) {
        if self.held.is_empty() {
            return;
        }
        let mut buf = [0u8; 256];
        // A held client sends nothing more (one request per connection), so a
        // readable byte is either EOF — it left — or noise to ignore.
        self.held.prune(|ch| {
            matches!(
                ch.pump_read(&mut buf, now),
                ReadOutcome::Closed | ReadOutcome::Oversize
            )
        });
        for mut ch in self.held.sweep(now) {
            ch.queue(HOLD_EXPIRED_REPLY, now);
            let _ = ch.pump_write(now);
            let _ = self.park_reply(ch, None, now);
        }
    }

    /// Re-`stat` the endpoint at most once a second and raise an alarm if the
    /// path no longer names the socket atrium bound.
    ///
    /// A same-uid process can `unlink()` the path and `bind()` its own socket
    /// there — the authority to do that comes from the 0700 TMPDIR, not from
    /// the socket's 0600 mode, so the mode is no defense. Everything after
    /// that point talks to the attacker: it receives the pane token in the
    /// request and answers with whatever it likes. Detection is the scope
    /// here; authenticating the server to its clients is a separate decision
    /// and must not be faked with a non-cryptographic keyed hash.
    fn check_endpoint(&mut self, now: Instant) {
        if now.saturating_duration_since(self.checked) < ENDPOINT_CHECK_EVERY {
            return;
        }
        self.checked = now;
        let Some(bound) = self.ident else { return };
        let msg = match socket_ident(&self.path) {
            Some(cur) if cur == bound => {
                self.alarm_reported = false;
                return;
            }
            Some(_) => format!(
                "ctl endpoint {} was replaced by another socket — \
                 a same-user process may be intercepting ctl traffic",
                self.path.display()
            ),
            None => format!(
                "ctl endpoint {} disappeared — clients cannot reach the server",
                self.path.display()
            ),
        };
        if !self.alarm_reported {
            self.alarm_reported = true;
            eprint!("[ipc] SECURITY: {msg}\r\n");
        }
        self.alarm = Some(msg);
    }

    pub fn take_security_event(&mut self) -> Option<String> {
        self.alarm.take()
    }

    /// How many replies are still draining. Tests only: the outbox depth is
    /// the thing a "did the oldest in-flight reply survive?" test has to see.
    pub fn outbox_len(&self) -> usize {
        self.outbox.len()
    }

    /// How many half-open clients are parked. Tests only.
    pub fn slots_len(&self) -> usize {
        self.slots.len()
    }

    /// Push every parked reply one buffer further; retire the finished and
    /// the hopeless.
    fn service_outbox(&mut self, now: Instant) {
        let mut buf = [0u8; 4096];
        let mut keep = VecDeque::with_capacity(self.outbox.len());
        while let Some((mut ch, linger)) = self.outbox.pop_front() {
            let mut done = false;
            if let Some(born) = linger {
                // A refused client is still pushing the tail of its oversize
                // body. Keep the receive queue empty so the close that
                // follows delivers the refusal rather than a reset.
                let (consumed, closed) = ch.drain_input(&mut buf);
                if consumed {
                    ch.touch(now);
                }
                if closed || expired(born, now, DRAIN_DEADLINE) {
                    done = true;
                }
            }
            match ch.pump_write(now) {
                // Done: dropping the stream closes it, which is what tells
                // the client the reply is complete.
                WriteOutcome::Flushed => match linger {
                    None => done = true,
                    // Quiet for the grace period: it has had its answer.
                    Some(_) => done |= expired(ch.since(), now, DRAIN_GRACE),
                },
                WriteOutcome::Failed => done = true,
                WriteOutcome::Pending => {
                    // The stall clock is anchored on the last accepted byte,
                    // so this only drops a client that stopped reading.
                    done |= ch.write_stalled(now);
                }
            }
            if !done {
                keep.push_back((ch, linger));
            }
        }
        self.outbox = keep;
    }

    /// Park a reply that the kernel would not take in one go. `false` means
    /// there was no room and `ch` was dropped — the caller must surface that,
    /// never swallow it.
    ///
    /// This used to be `outbox.pop_front()`: at the ninth concurrent parked
    /// reply the OLDEST in-flight one was discarded mid-stream, so a
    /// legitimate slow reader of a 120 KB `ctl audit` lost its answer and
    /// neither end saw an error — `respond` returned `Ok` and the client got
    /// EOF without a newline. That is the D1 failure moved one layer out, and
    /// it is the one thing this function must never do.
    ///
    /// Room is made only from connections that are already dead (no write
    /// progress for `WRITE_STALL`) or from *refusals*, which rank below real
    /// replies; refusals additionally get at most [`MAX_LINGER`] slots, so an
    /// attacker spraying oversize requests cannot crowd out real callers.
    /// When neither yields a slot the NEWEST reply is the one refused, and
    /// the caller is told.
    fn park_reply(&mut self, ch: Channel<Stream>, linger: Option<Instant>, now: Instant) -> bool {
        if linger.is_some() {
            let refusals = self.outbox.iter().filter(|(_, l)| l.is_some()).count();
            if refusals >= MAX_LINGER || self.outbox.len() >= MAX_OUTBOX {
                return false;
            }
            self.outbox.push_back((ch, linger));
            return true;
        }
        if self.outbox.len() >= MAX_OUTBOX {
            let victim = self
                .outbox
                .iter()
                .position(|(c, l)| c.write_stalled(now) || l.is_some());
            match victim {
                Some(i) => {
                    self.outbox.remove(i);
                }
                None => return false,
            }
        }
        self.outbox.push_back((ch, linger));
        true
    }

    /// Clients the accept thread turned away at the door (the hand-over was
    /// full) since bind. Diagnostics and tests.
    pub fn refused_at_door(&self) -> usize {
        self.accept
            .as_ref()
            .map_or(0, |a| a.busy.load(Ordering::Relaxed))
    }

    /// Report refused peers at most once per [`REFUSAL_REPORT_EVERY`]: those
    /// the credential gate turned away, and those the accept thread turned away
    /// at a full door, in one line.
    fn report_refusals(&mut self, now: Instant) {
        let busy = self
            .accept
            .as_ref()
            .map_or(0, |a| a.busy.load(Ordering::Relaxed));
        let reported_busy = self.busy_reported;
        if self.refused == 0 && busy == reported_busy {
            return;
        }
        let due = match self.refusal_reported {
            None => true,
            Some(t) => expired(t, now, REFUSAL_REPORT_EVERY),
        };
        if !due {
            return;
        }
        let n = std::mem::take(&mut self.refused);
        let turned_away = busy - reported_busy;
        self.busy_reported = busy;
        self.refusal_reported = Some(now);
        eprint!(
            "[ipc] refused {n} peer(s) the server could not vouch for, \
             {turned_away} at a full door\r\n"
        );
    }

    /// Accept whoever is waiting, up to a few per tick.
    ///
    /// The slot pool is bounded and evicts, in order of preference, a client
    /// that has already blown its deadline and otherwise the oldest one. That
    /// is the property that matters: a stalled client can never stop a
    /// healthy client from being *accepted*.
    fn accept_new(&mut self, now: Instant) -> io::Result<()> {
        for _ in 0..ACCEPT_PER_TICK {
            // Where the stream comes from is the only thing the accept thread
            // changes: everything below runs on the run loop either way.
            let accepted = match &self.accept {
                Some(a) => match a.rx.try_recv() {
                    Ok(stream) => Ok((stream, ())),
                    Err(TryRecvError::Empty) => return Ok(()),
                    // The thread is gone: nothing will ever arrive again and
                    // the endpoint is deaf. The host must hear that, every
                    // poll, rather than take silence for an idle channel.
                    Err(TryRecvError::Disconnected) => return Err(accept_thread_gone()),
                },
                None => self.listener.accept().map(|(s, _)| (s, ())),
            };
            match accepted {
                Ok((stream, _)) => {
                    // Peer-cred gate, FAILING CLOSED: `None` — the case where
                    // the OS could not vouch for the peer at all — is exactly
                    // when to refuse.
                    match peer_uid(stream.as_raw_fd()) {
                        // SAFETY: geteuid takes no arguments and cannot fail.
                        Some(peer) if peer == unsafe { geteuid() } => {}
                        _ => {
                            // Counted, not printed here: see `report_refusals`.
                            self.refused += 1;
                            continue; // stream dropped here
                        }
                    }
                    stream.set_nonblocking(true)?;
                    if self.slots.len() >= MAX_SLOTS {
                        let victim = self
                            .slots
                            .iter()
                            .position(|c| c.read_expired(now))
                            .unwrap_or(0);
                        self.slots.remove(victim);
                    }
                    self.slots.push_back(Channel::new(Stream(stream), now));
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn poll(&mut self) -> io::Result<Option<String>> {
        let now = Instant::now();
        // The contract says the caller responds before polling again. If it
        // did not — a `?` early-return, a panic caught upstream, a future
        // refactor of the large `apply_ctl` above this — let the un-answered
        // client GO rather than latching the channel shut. A latch only
        // `respond` can clear turns one missed reply into a control plane
        // that is dead for the life of the process, and this control plane
        // gates `board claim`/`release`, the fleet's mutual exclusion.
        if let Some(ch) = self.cur.take() {
            let _ = self.park_reply(ch, None, now);
        }
        self.check_endpoint(now);
        // Replies owed to earlier clients go out before new work comes in.
        self.service_outbox(now);
        self.service_held(now);
        self.accept_new(now)?;
        self.report_refusals(now);
        debug_assert!(self.cur.is_none(), "released above");

        // One request outstanding at a time: the loop below returns the
        // instant it sets `cur`, so a second request cannot be handed out
        // before the caller responds. The parked clients keep their slots
        // and their deadlines meanwhile.
        let mut buf = [0u8; 8192];
        let mut i = 0;
        while i < self.slots.len() {
            let outcome = self.slots[i].pump_read(&mut buf, now);
            match outcome {
                ReadOutcome::Ready(line) => {
                    let ch = self.slots.remove(i).expect("index in range");
                    self.cur = Some(ch);
                    return Ok(Some(line));
                }
                ReadOutcome::Oversize => {
                    let mut ch = self.slots.remove(i).expect("index in range");
                    // Say why. A rejected request used to get no reply at all,
                    // so an oversize `ctl` looked exactly like a crashed atrium.
                    ch.queue(OVERSIZE_REPLY, now);
                    let _ = ch.pump_write(now);
                    // Best effort: if the refusal lane is full the connection
                    // is dropped here, which is the right outcome for a
                    // client that is already over the wire limit.
                    let _ = self.park_reply(ch, Some(now), now);
                }
                ReadOutcome::Closed => {
                    self.slots.remove(i);
                }
                ReadOutcome::Pending => {
                    if self.slots[i].read_expired(now) {
                        self.slots.remove(i);
                    } else {
                        i += 1;
                    }
                }
            }
        }
        Ok(None)
    }

    pub fn respond(&mut self, reply: &str) -> io::Result<()> {
        let now = Instant::now();
        let Some(mut ch) = self.cur.take() else {
            return Ok(());
        };
        // The size limit is the SERVER's too. It used to be enforced only by
        // the client, so an answer past the cap reached the wire and came
        // back to the caller as `InvalidData` from the channel instead of as
        // a diagnosis from atrium.
        if reply.len() > MAX_REPLY {
            ch.queue(TOO_LARGE_REPLY, now);
            let _ = ch.pump_write(now);
            let _ = self.park_reply(ch, None, now);
            return Err(reply_too_large(reply.len()));
        }
        ch.queue(reply, now);
        match ch.pump_write(now) {
            // Everything the kernel would take is taken; dropping the stream
            // flushes and closes.
            WriteOutcome::Flushed => Ok(()),
            WriteOutcome::Pending => {
                // The remainder is parked, NOT truncated. `write_all` on a
                // non-blocking socket returned Err(WouldBlock) *after* a
                // partial write, so any reply over one send buffer (8 KiB on
                // macOS) was silently cut in half — `ctl audit` delivered
                // 8 192 of 120 631 bytes and the client printed broken JSON.
                if self.park_reply(ch, None, now) {
                    Ok(())
                } else {
                    // No slot, and none that could be taken without killing
                    // someone else's in-flight reply. Drop THIS one and say
                    // so: the client sees EOF before a newline, which its
                    // `read_reply` reports as an error rather than as a
                    // truncated success.
                    Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "ctl reply could not be queued: too many replies are still \
                         draining to slow readers",
                    ))
                }
            }
            WriteOutcome::Failed => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "ctl client went away before its reply was delivered",
            )),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The accept thread first, while the path still names our socket (its
        // wake-up is a connect to that path).
        if let Some(mut a) = self.accept.take() {
            a.stop(self.listener.as_raw_fd(), &self.path);
        }
        // Only unlink the path if it is still *our* socket: if it was
        // hijacked, the file belongs to someone else and is not ours to
        // remove.
        if self.ident.is_none() || socket_ident(&self.path) == self.ident {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub fn request(addr: &str, req: &str) -> io::Result<String> {
    request_with(addr, req, REPLY_STALL, REPLY_DEADLINE)
}

/// Does a server hold `addr` right now? The socket file exists and is a
/// socket (the listener unlinks it on drop). A stale file left by a crash
/// says yes; the first `request` then fails at once with a refused
/// connection, which a host treats the same way.
pub fn endpoint_exists(addr: &str) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(addr)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

/// Is a server accepting on `addr` right now? One connect that sends nothing
/// and closes: a stale socket file refuses it, a live listener takes it.
pub fn endpoint_live(addr: &str) -> bool {
    UnixStream::connect(addr).is_ok()
}

/// A request the server may hold for up to `hold` before answering: the
/// stall and total budgets are each extended by it, nothing else differs.
pub fn request_held(addr: &str, req: &str, hold: Duration) -> io::Result<String> {
    request_with(addr, req, hold + REPLY_STALL, hold + REPLY_DEADLINE)
}

fn request_with(addr: &str, req: &str, stall: Duration, hard: Duration) -> io::Result<String> {
    let mut stream = UnixStream::connect(addr)?;
    // Non-blocking under deadlines computed ONCE — deliberately NOT
    // `set_read_timeout`/`set_write_timeout`. Two independent reasons, both
    // measured:
    //
    // 1. A socket timeout re-arms on every read, so an endpoint that keeps
    //    dribbling bytes is never timed out at all. That is the hole the
    //    67 MB reply came through, and the size cap alone does not close it:
    //    a drip that stays under `MAX_REPLY` can still hold `atrium ctl` — and
    //    the pane that ran it — open indefinitely.
    //
    // 2. On macOS, `setsockopt(SO_RCVTIMEO/SO_SNDTIMEO)` on a unix-domain
    //    stream whose peer has ALREADY closed fails with EINVAL, while the
    //    bytes that peer wrote sit in the receive buffer perfectly readable.
    //    Setting the timeout with `?` right after `connect` therefore turned
    //    "the server answered and hung up" into `InvalidInput: Invalid
    //    argument` and threw away a COMPLETE reply. `fcntl(F_SETFL,
    //    O_NONBLOCK)` has no such failure mode.
    stream.set_nonblocking(true)?;
    exchange(&mut stream, req, stall, hard)
}

/// One request/reply exchange on an already non-blocking stream.
///
/// The budgets are parameters so the deadline behaviour is testable in
/// seconds rather than in `REPLY_DEADLINE`s; `request` passes the shipping
/// values from `wire`.
pub(super) fn exchange(
    stream: &mut UnixStream,
    req: &str,
    stall: Duration,
    hard: Duration,
) -> io::Result<String> {
    let start = Instant::now();
    let mut line = req.to_string();
    if !line.ends_with('\n') {
        line.push('\n');
    }
    write_request(stream, line.as_bytes(), start, stall, hard)?;
    read_reply(stream, start, stall, hard)
}

fn silent_endpoint() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "no reply from the control channel")
}

fn unfinished_reply() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the control channel never finished its reply",
    )
}

/// Push the request out without blocking, under the same two budgets as the
/// reply. A server that accepts nothing must not hang the client either.
fn write_request(
    stream: &mut UnixStream,
    bytes: &[u8],
    start: Instant,
    stall: Duration,
    hard: Duration,
) -> io::Result<()> {
    let mut off = 0usize;
    let mut progress = start;
    while off < bytes.len() {
        match stream.write(&bytes[off..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "the control channel accepted no bytes",
                ))
            }
            Ok(n) => {
                off += n;
                progress = Instant::now();
                continue;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
            }
            Err(e) => return Err(e),
        }
        let now = Instant::now();
        if expired(progress, now, stall) {
            return Err(silent_endpoint());
        }
        if expired(start, now, hard) {
            return Err(unfinished_reply());
        }
        std::thread::sleep(CLIENT_POLL);
    }
    Ok(())
}

/// Read one reply line.
///
/// Waiting is fine here in a way it never is on atrium's event loop — this
/// runs in a short-lived `atrium ctl` whose only job is to wait for this
/// answer — *as long as it is bounded*, which is exactly what a hostile
/// endpoint planted at the socket path would otherwise exploit. Three rules
/// the old version got wrong:
///
/// * **Bounded in size.** Nothing capped the buffer: a hostile server
///   returned `Ok` with a 67 MB `String` in 250 ms.
/// * **Bounded in time, in total.** The socket timeout re-armed on every
///   read, so a server that kept sending was never timed out.
/// * **EOF without a newline is an error.** It used to `break` and return
///   the partial as success, handing the caller truncated JSON with no
///   indication anything was wrong.
fn read_reply(
    stream: &mut UnixStream,
    start: Instant,
    stall: Duration,
    hard: Duration,
) -> io::Result<String> {
    let mut out: Vec<u8> = Vec::with_capacity(256);
    let mut buf = [0u8; 8192];
    let mut progress = start;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the control channel closed before a complete reply",
                ))
            }
            Ok(n) => {
                if let Some(pos) = buf[..n].iter().position(|b| *b == b'\n') {
                    out.extend_from_slice(&buf[..pos]);
                    return Ok(String::from_utf8_lossy(&out)
                        .trim_end_matches('\r')
                        .to_string());
                }
                out.extend_from_slice(&buf[..n]);
                if out.len() > MAX_REPLY {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the control channel sent an oversize reply",
                    ));
                }
                progress = Instant::now();
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e)
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut =>
            {
                std::thread::sleep(CLIENT_POLL);
            }
            Err(e) => return Err(e),
        }
        let now = Instant::now();
        if expired(progress, now, stall) {
            return Err(silent_endpoint());
        }
        if expired(start, now, hard) {
            return Err(unfinished_reply());
        }
    }
}

/// A listener for a byte stream rather than a request line: what a session
/// hands a terminal it is attached to (atrium's `attach`). The socket is bound
/// exactly as [`Listener`]'s is (see [`bind_socket`]: `0600`, a live address
/// refused, a stale one cleared), and [`StreamListener::accept`] hands out only
/// connections whose peer is this user; anything else is closed unread. What
/// flows over an accepted stream, and who may use it, is the caller's: the
/// same-user non-goal of the crate docs holds here too.
pub struct StreamListener {
    listener: UnixListener,
    path: PathBuf,
    ident: Option<(u64, u64)>,
}

impl StreamListener {
    /// Bind `addr` (a socket path).
    pub fn bind(addr: &str) -> io::Result<StreamListener> {
        let path = PathBuf::from(addr);
        let listener = bind_socket(&path)?;
        let ident = socket_ident(&path);
        Ok(StreamListener {
            listener,
            path,
            ident,
        })
    }

    /// The path bound.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Wait for the next connection from this user. Peers of another uid, or
    /// whose uid cannot be read, are closed and the wait goes on. An error is
    /// the listening socket's own. A connection handed out may close having
    /// sent nothing: a client that gave up, or another binder's probe (see
    /// [`clear_stale`]); the caller reads it like any other.
    pub fn accept(&self) -> io::Result<UnixStream> {
        loop {
            let (stream, _) = match self.listener.accept() {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            // SAFETY: geteuid takes no arguments and cannot fail.
            if peer_uid(stream.as_raw_fd()) == Some(unsafe { geteuid() }) {
                return Ok(stream);
            }
        }
    }

    /// Stop a thread parked in [`accept`](Self::accept): one connect from
    /// here, which `accept` returns like any other (the caller then sees its
    /// own stop flag).
    pub fn wake(&self) {
        let _ = UnixStream::connect(&self.path);
    }
}

impl Drop for StreamListener {
    fn drop(&mut self) {
        // As for `Listener`: only a path that still names our socket.
        if self.ident.is_none() || socket_ident(&self.path) == self.ident {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// The client of a [`StreamListener`]: connect to `addr`.
pub fn connect_stream(addr: &str) -> io::Result<UnixStream> {
    UnixStream::connect(addr)
}
