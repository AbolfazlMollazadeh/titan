//! The only module that contains `unsafe`. Each block is a single libc call,
//! mostly on a file descriptor borrowed for the duration of the call (or a reactor
//! registration of an owned descriptor), with correctly sized arguments.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;
use tokio::io::unix::AsyncFd;

fn setsockopt<T: Copy>(fd: &impl AsFd, level: i32, name: i32, value: &T) -> io::Result<()> {
    // SAFETY: `value` is a live, initialised `T`; the length passed is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_fd().as_raw_fd(),
            level,
            name,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Set DF and ignore the cached path MTU, for active path MTU probing.
pub fn set_pmtu_probe(fd: &impl AsFd, v6: bool) -> io::Result<()> {
    if v6 {
        setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, &libc::IPV6_PMTUDISC_PROBE)
    } else {
        setsockopt(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_PROBE)
    }
}

/// Allow the kernel to fragment oversized datagrams (forwarded user UDP).
/// Best effort: a dual-stack socket needs both options, a v4 socket only one.
pub fn allow_fragmentation(fd: &impl AsFd) {
    let _ = setsockopt(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, &libc::IP_PMTUDISC_DONT);
    let _ = setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, &libc::IPV6_PMTUDISC_DONT);
    // Without this, a large datagram over IPv6 is refused with "message too long".
    let _ = setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, &0i32);
}

/// Ask the kernel to deliver only the given ICMP type to a raw ICMP socket.
pub fn icmp_accept_only(fd: &impl AsFd, v6: bool, ty: u8) -> io::Result<()> {
    if v6 {
        const ICMP6_FILTER: i32 = 1;
        let mut mask = [u32::MAX; 8]; // bit set = blocked
        mask[usize::from(ty >> 5)] &= !(1u32 << (ty & 31));
        setsockopt(fd, libc::IPPROTO_ICMPV6, ICMP6_FILTER, &mask)
    } else {
        const ICMP_FILTER: i32 = 1;
        let mask: u32 = !(1u32 << (ty & 31));
        setsockopt(fd, libc::SOL_RAW, ICMP_FILTER, &mask)
    }
}

/// Raise per-socket buffers. FORCE needs CAP_NET_ADMIN and bypasses
/// net.core.{r,w}mem_max for this socket only, so no global sysctl is touched.
pub fn grow_buffers(fd: &impl AsFd, bytes: i32) {
    for (force, plain) in [(libc::SO_RCVBUFFORCE, libc::SO_RCVBUF), (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF)] {
        if setsockopt(fd, libc::SOL_SOCKET, force, &bytes).is_err() {
            let _ = setsockopt(fd, libc::SOL_SOCKET, plain, &bytes);
        }
    }
}

fn buffer(fd: &impl AsFd, force: i32, plain: i32, bytes: i32) {
    if setsockopt(fd, libc::SOL_SOCKET, force, &bytes).is_err() {
        let _ = setsockopt(fd, libc::SOL_SOCKET, plain, &bytes);
    }
}
pub fn receive_buffer(fd: &impl AsFd, bytes: i32) {
    buffer(fd, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF, bytes);
}
pub fn send_buffer(fd: &impl AsFd, bytes: i32) {
    buffer(fd, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF, bytes);
}
/// What the kernel really gave a socket: (receive, send) bytes as it reports
/// them, which is twice what was asked for. `None` = it would not say.
pub fn buffer_sizes(fd: &impl AsFd) -> Option<(i32, i32)> {
    let one = |name| {
        let mut b = [0u8; 4];
        getsockopt_bytes(fd, libc::SOL_SOCKET, name, &mut b).ok().map(|_| i32::from_ne_bytes(b))
    };
    Some((one(libc::SO_RCVBUF)?, one(libc::SO_SNDBUF)?))
}
/// Largest receive window this TCP socket may offer.
pub fn window_clamp(fd: &impl AsFd, bytes: i32) {
    let _ = setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, &bytes);
}
/// On a bad path the last packets of a connection must not wait ever longer between
/// retries: linear retries for thin streams, and at most one second in between where
/// the kernel knows that option (6.15). Best effort.
pub fn steady_retries(fd: &impl AsFd) {
    const TCP_THIN_LINEAR_TIMEOUTS: i32 = 16;
    const TCP_RTO_MAX_MS: i32 = 44;
    let _ = setsockopt(fd, libc::IPPROTO_TCP, TCP_THIN_LINEAR_TIMEOUTS, &1i32);
    let _ = setsockopt(fd, libc::IPPROTO_TCP, TCP_RTO_MAX_MS, &1000i32);
}
/// Rate in bytes per second at which the kernel paces this TCP socket; 0 = unknown.
pub fn pacing_rate(fd: &impl AsFd) -> u64 {
    let mut b = [0u8; 256];
    match getsockopt_bytes(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut b) {
        Ok(n) if n >= 112 => match u64::from_ne_bytes(std::array::from_fn(|i| b[104 + i])) {
            u64::MAX => 0,
            r => r,
        },
        _ => 0,
    }
}
/// (all, free, available to users) bytes of the file system that holds `path`.
pub fn statvfs(path: &str) -> Option<(u64, u64, u64)> {
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: a plain struct for which all-zero is valid; the kernel fills it in.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid C string and `s` outlives the call.
    let ok = unsafe { libc::statvfs(c.as_ptr(), &raw mut s) } == 0;
    let n = s.f_frsize as u64;
    ok.then(|| (s.f_blocks as u64 * n, s.f_bfree as u64 * n, s.f_bavail as u64 * n))
}
/// Physical memory in bytes.
pub fn memory() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let (pages, size) = unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES), libc::sysconf(libc::_SC_PAGESIZE)) };
    u64::try_from(pages).unwrap_or(0) * u64::try_from(size).unwrap_or(0)
}

/// Let a TCP socket accept only this much data beyond what it can send now.
pub fn limit_unsent(fd: &impl AsFd, bytes: u32) {
    let _ = setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, &bytes);
}

/// Create a non-persistent TUN (L3) or TAP (L2) device. It disappears when the
/// returned file is closed.
pub fn open_tun(name: &str, tap: bool) -> io::Result<File> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is a plain C struct for which all-zeroes is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    let kind = if tap { libc::IFF_TAP } else { libc::IFF_TUN };
    // IFF_TUN_EXCL: fail instead of attaching to a device somebody else owns.
    req.ifr_ifru.ifru_flags = (kind | libc::IFF_NO_PI | 0x8000) as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes one ifreq, which outlives the call.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut req) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(file) }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// Close the open file behind `fd` while its owners keep a valid descriptor
/// (now /dev/null, on which socket calls fail). The caller must hold shared
/// ownership of `fd`, so that the number cannot have been reused.
pub fn replace_with_null(fd: std::os::fd::RawFd) {
    if let Ok(null) = File::open("/dev/null") {
        // SAFETY: dup3 takes plain integers; `fd` is open per the contract above.
        unsafe { libc::dup3(null.as_raw_fd(), fd, libc::O_CLOEXEC) };
    }
}

/// Let a closed pipe (`titan logs | head`) end the CLI quietly. Rust ignores
/// SIGPIPE by default, which turns it into a print panic.
pub fn default_sigpipe() {
    // SAFETY: installs the default disposition; no handler code is involved.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
}

/// Register an owned file with the reactor.
pub fn watch_file(f: File) -> io::Result<AsyncFd<File>> {
    // SAFETY: `File` owns its descriptor and always returns the same one; the
    // AsyncFd takes ownership, so it stays open for the AsyncFd's lifetime.
    unsafe { AsyncFd::register(f) }.map_err(Into::into)
}
/// Register an owned socket with the reactor.
pub fn watch_socket(s: socket2::Socket) -> io::Result<AsyncFd<socket2::Socket>> {
    // SAFETY: as in `watch_file`; `Socket` is an owning wrapper.
    unsafe { AsyncFd::register(s) }.map_err(Into::into)
}

fn getsockopt_bytes(fd: &impl AsFd, level: i32, name: i32, buf: &mut [u8]) -> io::Result<usize> {
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into the live buffer.
    let rc = unsafe { libc::getsockopt(fd.as_fd().as_raw_fd(), level, name, buf.as_mut_ptr().cast(), &mut len) };
    if rc == 0 { Ok(len as usize) } else { Err(io::Error::last_os_error()) }
}

/// The parts of the kernel's `struct tcp_info` used for traffic accounting.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpInfo {
    pub unacked: u64,
    pub notsent: u64,
    pub segs_out: u64,
    pub segs_in: u64,
    /// Payload including retransmissions.
    pub bytes_sent: u64,
    pub bytes_retrans: u64,
    pub min_rtt_us: u64,
    /// Segments with payload that arrived, in order or not.
    pub data_segs_in: u64,
    pub rcv_mss: u64,
}
pub fn tcp_info(fd: &impl AsFd) -> io::Result<TcpInfo> {
    let mut b = [0u8; 256];
    let n = getsockopt_bytes(fd, libc::IPPROTO_TCP, libc::TCP_INFO, &mut b)?;
    // Offsets are kernel ABI; bytes_retrans ends at 216 since Linux 4.19.
    if n < 216 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "this kernel does not report TCP byte counters"));
    }
    let u4 = |o: usize| u64::from(u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]));
    let u8_ = |o: usize| u64::from_ne_bytes(std::array::from_fn(|i| b[o + i]));
    Ok(TcpInfo {
        unacked: u4(24),
        segs_out: u4(136),
        segs_in: u4(140),
        notsent: u4(144),
        min_rtt_us: u4(148),
        data_segs_in: u4(152),
        rcv_mss: u4(20),
        bytes_sent: u8_(200),
        bytes_retrans: u8_(208),
    })
}
/// Datagrams dropped because this socket's receive buffer was full.
pub fn socket_drops(fd: &impl AsFd) -> io::Result<u64> {
    let mut b = [0u8; 64];
    let n = getsockopt_bytes(fd, libc::SOL_SOCKET, libc::SO_MEMINFO, &mut b)?;
    // SK_MEMINFO_DROPS is the ninth 32-bit value.
    if n < 36 {
        Err(io::ErrorKind::Unsupported.into())
    } else {
        Ok(u32::from_ne_bytes([b[32], b[33], b[34], b[35]]).into())
    }
}
pub fn congestion_control(fd: &impl AsFd) -> io::Result<String> {
    let mut b = [0u8; 16];
    let n = getsockopt_bytes(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, &mut b)?;
    Ok(String::from_utf8_lossy(&b[..n]).trim_end_matches('\0').to_string())
}
/// For this socket only; the system default is not touched.
pub fn set_congestion_control(fd: &impl AsFd, name: &str) -> io::Result<()> {
    let mut b = [0u8; 16];
    if name.is_empty() || name.len() >= b.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    b[..name.len()].copy_from_slice(name.as_bytes());
    setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, &b)
}
/// Return freed memory to the system. glibc does that by itself only at the end of each heap,
/// and one small block in use there keeps everything below it.
pub fn release_memory() {
    #[cfg(target_env = "gnu")]
    // SAFETY: takes no pointers; glibc locks its own structures.
    unsafe {
        libc::malloc_trim(0);
    }
}
/// Closing the socket discards unsent data and sends a reset.
pub fn reset_on_close(fd: &impl AsFd) -> io::Result<()> {
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, &libc::linger { l_onoff: 1, l_linger: 0 })
}

/// One read-only `SIOCETHTOOL` request. `buf` starts with the command; the kernel
/// writes at most as much as the callers below reserve for each command.
fn ethtool(name: &str, buf: &mut [u32]) -> io::Result<()> {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").or_else(|_| std::net::UdpSocket::bind("[::1]:0"))?;
    // SAFETY: an all-zero `ifreq` is valid.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= ifr.ifr_name.len() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (d, s) in ifr.ifr_name.iter_mut().zip(name.bytes()) {
        *d = s as libc::c_char;
    }
    ifr.ifr_ifru.ifru_data = buf.as_mut_ptr().cast();
    // SAFETY: both pointers are live for the call; for the size of `buf` see above.
    let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCETHTOOL as _, &mut ifr) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
/// Commands with a small fixed answer (at most 196 bytes): driver, rings, channels.
pub fn ethtool_fixed(name: &str, cmd: u32) -> io::Result<[u32; 64]> {
    if ![0x03, 0x10, 0x3c].contains(&cmd) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut b = [0; 64];
    b[0] = cmd;
    ethtool(name, &mut b)?;
    Ok(b)
}
/// Names in a string set: 1 = driver statistics, 4 = features. Drivers may change
/// the number between two calls, so twice the space is reserved.
fn ethtool_names(name: &str, set: u32) -> io::Result<Vec<String>> {
    let mut b = [0u32; 8];
    (b[0], b[2]) = (0x37, 1 << set); // GSSET_INFO: command, reserved, 64-bit mask, count
    ethtool(name, &mut b)?;
    let n = if b[2] == 0 { 0 } else { b[4] as usize };
    if n == 0 || n > 65536 {
        return Ok(vec![]);
    }
    let mut b = vec![0u32; 3 + (2 * n + 256) * 8];
    (b[0], b[1], b[2]) = (0x1b, set, n as u32);
    ethtool(name, &mut b)?;
    let text = |w: &[u32]| {
        let raw: Vec<u8> = w.iter().flat_map(|x| x.to_ne_bytes()).take_while(|c| *c != 0).collect();
        String::from_utf8_lossy(&raw).trim().to_string()
    };
    Ok(b[3..].chunks_exact(8).take((b[2] as usize).min(n)).map(text).collect())
}
/// Offload features by name, and whether each is active.
pub fn ethtool_features(name: &str) -> io::Result<Vec<(String, bool)>> {
    let names = ethtool_names(name, 4)?;
    let blocks = names.len().div_ceil(32);
    // The kernel copies as many blocks as it has, but never more than requested.
    let mut b = vec![0u32; 2 + blocks * 4];
    (b[0], b[1]) = (0x3a, blocks as u32);
    ethtool(name, &mut b)?;
    let on = |i: usize| b.get(2 + i / 32 * 4 + 2).is_some_and(|w| w >> (i % 32) & 1 == 1);
    Ok(names.into_iter().enumerate().map(|(i, n)| (n, on(i))).collect())
}
/// Counters of the network driver.
pub fn ethtool_stats(name: &str) -> io::Result<Vec<(String, u64)>> {
    let names = ethtool_names(name, 1)?;
    if names.is_empty() {
        return Ok(vec![]);
    }
    let mut b = vec![0u32; 2 + (2 * names.len() + 256) * 2];
    (b[0], b[1]) = (0x1d, names.len() as u32);
    ethtool(name, &mut b)?;
    let value = |w: &[u32]| {
        let [a, b, c, d] = w[0].to_ne_bytes();
        let [e, f, g, h] = w[1].to_ne_bytes();
        u64::from_ne_bytes([a, b, c, d, e, f, g, h])
    };
    Ok(names.into_iter().zip(b[2..].chunks_exact(2).map(value)).collect())
}

/// Can programs of this server use this TCP congestion control? The kernel loads the
/// module for a privileged caller, as it would for a tunnel.
pub fn congestion_controls_loadable(name: &str) -> bool {
    let known = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control").unwrap_or_default();
    known.split_whitespace().any(|c| c == name)
        || std::fs::read_to_string("/proc/modules").unwrap_or_default().contains(&format!("tcp_{name} "))
        || std::fs::read_to_string("/proc/sys/kernel/osrelease").is_ok_and(|r| {
            let f = |n| format!("/lib/modules/{}/kernel/net/ipv4/tcp_{name}.ko{n}", r.trim());
            ["", ".zst", ".xz", ".gz"].iter().any(|n| std::path::Path::new(&f(n)).exists())
        })
}

/// One queue of a TUN device that this process owns.
pub struct Queue {
    pub file: File,
    /// Reads and writes start with a virtio header.
    pub vnet: bool,
    /// Large TCP packets are exchanged: (IPv4, IPv6).
    pub large: (bool, bool),
}
fn tun_ioctl(file: &File, request: u32, value: libc::c_ulong) -> io::Result<()> {
    // SAFETY: for the requests used below the argument is a plain number.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), request as _, value) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}
/// Create a TUN device with one queue (`first`), or add a queue to the device this process
/// has just created. A failure closes only the new queue: the device stays.
pub fn tun_queue(name: &str, first: bool, multi: bool, offload: bool) -> io::Result<Queue> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")?;
    // SAFETY: ifreq is a plain C struct for which all-zeroes is valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *dst = src as libc::c_char;
    }
    let mut flags = libc::IFF_TUN | libc::IFF_NO_PI;
    flags |= if first { 0x8000 } else { 0 }; // IFF_TUN_EXCL, see `open_tun`
    flags |= if multi { libc::IFF_MULTI_QUEUE } else { 0 };
    flags |= if offload { libc::IFF_VNET_HDR } else { 0 };
    req.ifr_ifru.ifru_flags = flags as libc::c_short;
    // SAFETY: TUNSETIFF reads and writes one ifreq, which outlives the call.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF as _, &mut req) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut large = (false, false);
    if offload {
        const TUNSETOFFLOAD: u32 = 0x4004_54d0;
        const CSUM: libc::c_ulong = 1;
        for (bits, got) in [(CSUM | 2 | 4, (true, true)), (CSUM | 2, (true, false)), (CSUM, (false, false))] {
            if tun_ioctl(&file, TUNSETOFFLOAD, bits).is_ok() {
                large = got;
                break;
            }
        }
    }
    Ok(Queue { file, vnet: offload, large })
}
/// Wait until one of two descriptors has something to read, or the time is over.
/// Says whether the second one has.
pub fn wait_either(a: &impl AsFd, b: &impl AsFd, write: bool, ms: i32) -> bool {
    let one = |fd: i32, events| libc::pollfd { fd, events, revents: 0 };
    let first = if write { libc::POLLOUT } else { libc::POLLIN };
    let mut p = [one(a.as_fd().as_raw_fd(), first), one(b.as_fd().as_raw_fd(), libc::POLLIN)];
    // SAFETY: the array holds two live entries.
    unsafe { libc::poll(p.as_mut_ptr(), 2, ms) };
    p[1].revents != 0
}
/// Wait until one of several descriptors or `stop` has something to read, or the time is over.
/// Says whether `stop` has.
pub fn wait_any<'a>(all: impl Iterator<Item = BorrowedFd<'a>>, stop: &impl AsFd, ms: i32) -> bool {
    let one = |fd: BorrowedFd<'_>| libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    let mut p: Vec<_> = std::iter::once(one(stop.as_fd())).chain(all.map(one)).collect();
    // SAFETY: the vector holds that many live entries.
    unsafe { libc::poll(p.as_mut_ptr(), p.len() as libc::nfds_t, ms) };
    p[0].revents != 0
}
/// Until something can be written, or the time is over.
pub fn wait_write(fd: &impl AsFd, ms: i32) {
    let mut p = libc::pollfd { fd: fd.as_fd().as_raw_fd(), events: libc::POLLOUT, revents: 0 };
    // SAFETY: one live entry.
    unsafe { libc::poll(&mut p, 1, ms) };
}
/// A connection that carries packets: little of it waits unsent, a dead peer is noticed, and
/// BBR where the kernel has it. For this socket only.
pub fn stream(fd: &impl AsFd, unsent: i32, dead: std::time::Duration) {
    let tcp = |k, v: i32| drop(setsockopt(fd, libc::IPPROTO_TCP, k, &v));
    tcp(libc::TCP_NOTSENT_LOWAT, unsent);
    tcp(libc::TCP_USER_TIMEOUT, dead.as_millis() as i32);
    tcp(libc::TCP_KEEPIDLE, 10);
    tcp(libc::TCP_KEEPINTVL, 3);
    tcp(libc::TCP_KEEPCNT, 3);
    let _ = setsockopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &1i32);
    let _ = set_congestion_control(fd, "bbr");
}
/// Let the driver be asked for packets instead of waiting for its interrupt.
pub fn busy_poll(fd: &impl AsFd, us: u32) -> io::Result<()> {
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_BUSY_POLL, &(us as i32))
}
/// Place in this server's own output queues; nothing of it is seen on the network.
pub fn priority(fd: &impl AsFd, p: i32) {
    let _ = setsockopt(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, &p);
}
/// Datagrams for a port that several sockets share go to the socket whose number is in
/// their second byte, whose highest bit says something else.
pub fn steer_by_second_byte(fd: &impl AsFd) -> io::Result<()> {
    let op = |code: u32, k| libc::sock_filter { code: code as u16, jt: 0, jf: 0, k };
    let program = [
        op(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 1),
        op(libc::BPF_ALU | libc::BPF_AND | libc::BPF_K, 0x7f),
        op(libc::BPF_RET | libc::BPF_A, 0),
    ];
    let prog = libc::sock_fprog { len: program.len() as u16, filter: program.as_ptr().cast_mut() };
    // The kernel copies the program during the call.
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_REUSEPORT_CBPF, &prog)
}

/// A classic packet filter for one socket. The kernel checks and copies it during the call.
pub fn attach_filter(fd: &impl AsFd, program: &[(u16, u8, u8, u32)]) -> io::Result<()> {
    let p: Vec<_> = program.iter().map(|&(code, jt, jf, k)| libc::sock_filter { code, jt, jf, k }).collect();
    let prog = libc::sock_fprog { len: p.len() as u16, filter: p.as_ptr().cast_mut() };
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &prog)
}

/// Most packets of one call below.
pub const MANY: usize = 64;

/// Send packets that lie one behind the other in `buf` to one IPv4 address. Says how many the
/// kernel took; an error is about the first one.
pub fn send_many(fd: &impl AsFd, to: std::net::Ipv4Addr, buf: &[u8], sizes: &[usize]) -> io::Result<usize> {
    let mut name = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: u32::from(to).to_be() },
        sin_zero: [0; 8],
    };
    let n = sizes.len().min(MANY);
    let mut io = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; MANY];
    let mut rest = buf;
    for (v, size) in io.iter_mut().zip(&sizes[..n]) {
        let Some((one, next)) = rest.split_at_checked(*size) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        *v = libc::iovec { iov_base: one.as_ptr().cast_mut().cast(), iov_len: *size };
        rest = next;
    }
    // SAFETY: mmsghdr is a plain C struct for which all-zeroes is valid.
    let mut m: [libc::mmsghdr; MANY] = unsafe { std::mem::zeroed() };
    for (m, v) in m.iter_mut().zip(io.iter_mut()).take(n) {
        m.msg_hdr.msg_name = (&raw mut name).cast();
        m.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in>() as u32;
        m.msg_hdr.msg_iov = v;
        m.msg_hdr.msg_iovlen = 1;
    }
    // SAFETY: `n` entries are set up; all they point to is alive and only read.
    let r = unsafe { libc::sendmmsg(fd.as_fd().as_raw_fd(), m.as_mut_ptr(), n as u32, libc::MSG_DONTWAIT as _) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r as usize) }
}

/// Receive up to one packet for each slot of `slot` bytes; their lengths go to `sizes`.
pub fn receive_many(fd: &impl AsFd, buf: &mut [u8], slot: usize, sizes: &mut [usize]) -> io::Result<usize> {
    let n = sizes.len().min(MANY).min(buf.len() / slot);
    let mut io = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; MANY];
    for (v, b) in io.iter_mut().zip(buf.chunks_exact_mut(slot)).take(n) {
        *v = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: slot };
    }
    // SAFETY: mmsghdr is a plain C struct for which all-zeroes is valid.
    let mut m: [libc::mmsghdr; MANY] = unsafe { std::mem::zeroed() };
    for (m, v) in m.iter_mut().zip(io.iter_mut()).take(n) {
        m.msg_hdr.msg_iov = v;
        m.msg_hdr.msg_iovlen = 1;
    }
    let none = std::ptr::null_mut();
    // SAFETY: `n` entries are set up, and each writes at most `slot` bytes to its own part of `buf`.
    let r = unsafe { libc::recvmmsg(fd.as_fd().as_raw_fd(), m.as_mut_ptr(), n as u32, libc::MSG_DONTWAIT as _, none) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    for (s, m) in sizes.iter_mut().zip(&m).take(r as usize) {
        *s = m.msg_len as usize;
    }
    Ok(r as usize)
}
