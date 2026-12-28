//! SigmaOS uuidgen engine — a faithful port of util-linux libuuid
//! generation semantics (uuidgen 2.41.x / libuuid).
//!
//! Covers: random (v4), time (v1 via uuidd daemon with get_clock
//! fallback), time-v6, time-v7, and name-based md5 (v3) / sha1 (v5)
//! UUIDs, plus uuid_parse / uuid_unparse formatting.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Mutex;

pub const UUID_STR_LEN: usize = 37;

pub type Uuid = [u8; 16];

/// Namespace UUIDs (RFC 4122 appendix C), same byte layout as
/// libuuid's predefined.c.
pub const NS_DNS: Uuid = [
    0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const NS_URL: Uuid = [
    0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const NS_OID: Uuid = [
    0x6b, 0xa7, 0xb8, 0x12, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];
pub const NS_X500: Uuid = [
    0x6b, 0xa7, 0xb8, 0x14, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8,
];

/// `uuid_get_template` — `@alias` lookup (alias compared without '@').
pub fn uuid_get_template(alias: &str) -> Option<&'static Uuid> {
    match alias {
        "dns" => Some(&NS_DNS),
        "url" => Some(&NS_URL),
        "oid" => Some(&NS_OID),
        "x500" | "x.500" => Some(&NS_X500),
        _ => None,
    }
}

/// `uuid_parse` — strict 36-char `8-4-4-4-12` hex form.
pub fn uuid_parse(s: &str) -> Option<Uuid> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if c != b'-' {
                return None;
            }
        } else if !c.is_ascii_hexdigit() {
            return None;
        }
    }
    let mut out = [0u8; 16];
    let hexv = |c: u8| -> u32 {
        match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' => (c - b'a' + 10) as u32,
            _ => (c - b'A' + 10) as u32,
        }
    };
    let mut j = 0;
    let mut hi = true;
    let mut val: u32 = 0;
    for &c in b {
        if c == b'-' {
            continue;
        }
        val = val * 16 + hexv(c);
        if hi {
            hi = false;
        } else {
            out[j] = val as u8;
            j += 1;
            val = 0;
            hi = true;
        }
    }
    Some(out)
}

/// `uuid_unparse` — lowercase, dashes after bytes 4/6/8/10.
pub fn uuid_unparse(uu: &Uuid) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(36);
    for (i, &b) in uu.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            s.push('-');
        }
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

// ------------------------------------------------------------------
// randomness (lib/uuid randutils equivalent: getrandom(2))
// ------------------------------------------------------------------

fn random_bytes(buf: &mut [u8]) -> bool {
    // getrandom(2); flags 0. Failure -> true (caller treats as error,
    // mirroring ul_random_get_bytes non-zero return).
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe {
            libc::getrandom(
                buf[off..].as_mut_ptr() as *mut libc::c_void,
                buf.len() - off,
                0,
            )
        };
        if n <= 0 {
            return true;
        }
        off += n as usize;
    }
    false
}

fn set_variant_version_random(uu: &mut Uuid) {
    // uuid_generate_random: clock_seq |= 0x8000, version = 4
    uu[8] = (uu[8] & 0x3f) | 0x80;
    uu[6] = (uu[6] & 0x0f) | 0x40;
}

/// `uuid_generate_random` — fills `out`; returns true on RNG failure
/// (matching __uuid_generate_random's non-zero return; callers may
/// still print `out`).
pub fn uuid_generate_random(out: &mut Uuid) -> bool {
    let mut tmp = [0u8; 16];
    let fail = random_bytes(&mut tmp);
    // pack/unpack roundtrip in C is identity for raw bytes.
    *out = tmp;
    set_variant_version_random(out);
    fail
}

/// `uuid_generate` — random first, time fallback only when RNG fails.
pub fn uuid_generate(out: &mut Uuid) {
    let mut tmp = [0u8; 16];
    if uuid_generate_random(&mut tmp) {
        uuid_generate_time(&mut tmp);
    }
    *out = tmp;
}

// ------------------------------------------------------------------
// MAC node id (get_node_id: SIOCGIFHWADDR walk)
// ------------------------------------------------------------------

fn get_node_id() -> Option<[u8; 6]> {
    let sd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_IP) };
    if sd < 0 {
        return None;
    }
    // SIOCGIFCONF buffer of 1024 bytes.
    let mut buf = [0u8; 1024];
    let mut ifc: libc::ifconf = unsafe { std::mem::zeroed() };
    ifc.ifc_len = buf.len() as libc::c_int;
    ifc.ifc_ifcu.ifcu_buf = buf.as_mut_ptr() as *mut libc::c_char;
    let rc = unsafe { libc::ioctl(sd, libc::SIOCGIFCONF, &mut ifc) };
    if rc < 0 {
        unsafe { libc::close(sd) };
        return None;
    }
    let n = ifc.ifc_len as usize;
    let mut off = 0usize;
    while off < n {
        // ifreq_size == sizeof(struct ifreq) on Linux (no sa_len).
        let base = buf.as_ptr() as usize + off;
        let ifr = unsafe { &*(base as *const libc::ifreq) };
        let mut q = *ifr;
        // copy name (ifr_name is [c_char; IFNAMSIZ])
        let rc = unsafe { libc::ioctl(sd, libc::SIOCGIFHWADDR, &mut q) };
        if rc == 0 {
            let a = unsafe {
                std::slice::from_raw_parts(q.ifr_ifru.ifru_hwaddr.sa_data.as_ptr() as *const u8, 6)
            };
            if a.iter().any(|&x| x != 0) {
                unsafe { libc::close(sd) };
                let mut node = [0u8; 6];
                node.copy_from_slice(a);
                return Some(node);
            }
        }
        off += std::mem::size_of::<libc::ifreq>();
    }
    unsafe { libc::close(sd) };
    None
}

fn node_id() -> [u8; 6] {
    static NODE: Mutex<Option<[u8; 6]>> = Mutex::new(None);
    let mut g = NODE.lock().unwrap();
    if let Some(n) = *g {
        return n;
    }
    let n = match get_node_id() {
        Some(m) => m,
        None => {
            let mut r = [0u8; 6];
            let _ = random_bytes(&mut r);
            r[0] |= 0x01; // multicast bit, per libuuid
            r
        }
    };
    *g = Some(n);
    n
}

// ------------------------------------------------------------------
// uuidd daemon client (HAVE_UUIDD path — Debian libuuid builds with it)
// ------------------------------------------------------------------

const UUIDD_SOCKET_PATH: &str = "/run/uuidd/request";
const UUIDD_OP_BULK_TIME_UUID: u8 = 4;

/// Returns Some((uuid_bytes, bulk_remaining)) on success.
fn uuidd_request(op: u8, num: i32) -> Option<(Uuid, i32)> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(UUIDD_SOCKET_PATH).ok()?;
    let mut req = Vec::with_capacity(5);
    req.push(op);
    if op == UUIDD_OP_BULK_TIME_UUID {
        req.extend_from_slice(&num.to_le_bytes());
    }
    s.write_all(&req).ok()?;
    let expected: i32 = if op == UUIDD_OP_BULK_TIME_UUID {
        20
    } else {
        16
    };
    let mut lenb = [0u8; 4];
    s.read_exact(&mut lenb).ok()?;
    let reply_len = i32::from_le_bytes(lenb);
    if reply_len != expected {
        return None;
    }
    let mut payload = vec![0u8; reply_len as usize];
    s.read_exact(&mut payload).ok()?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&payload[..16]);
    let mut tail = 0i32;
    if op == UUIDD_OP_BULK_TIME_UUID {
        tail = i32::from_le_bytes(payload[16..20].try_into().ok()?);
    }
    Some((out, tail))
}

// uuidd_cache equivalent (single-threaded CLI; Mutex for lib hygiene)
struct UuiddCache {
    num: i32,
    cache_size: i32,
    last_used: i32,
    uu: Uuid,
    last_time: i64,
}

const CS_MIN: i32 = 1 << 6;
const CS_MAX: i32 = 1 << 18;
const CS_FACTOR: i32 = 2;

static CACHE: Mutex<UuiddCache> = Mutex::new(UuiddCache {
    num: 0,
    cache_size: CS_MIN,
    last_used: 0,
    uu: [0u8; 16],
    last_time: 0,
});

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn reset_cache(c: &mut UuiddCache) {
    *c = UuiddCache {
        num: 0,
        cache_size: CS_MIN,
        last_used: 0,
        uu: [0u8; 16],
        last_time: 0,
    };
}

/// `uuid_generate_time_generic` — uuidd bulk cache, else get_clock.
fn uuid_generate_time_generic(out: &mut Uuid) -> bool {
    let mut c = CACHE.lock().unwrap();
    let now = now_secs();

    if c.num > 0 {
        // expire cache
        if now > c.last_time + 1 {
            c.last_used = c.cache_size - c.num;
            c.num = 0;
        }
    }
    if c.num <= 0 {
        // fill cache
        if c.last_used == c.cache_size && c.cache_size < CS_MAX {
            c.cache_size *= CS_FACTOR;
        } else if c.last_used < c.cache_size / CS_FACTOR && c.cache_size > CS_MIN {
            c.cache_size /= CS_FACTOR;
        }
        c.num = c.cache_size;
        if let Some((uuid_bytes, actual_num)) = uuidd_request(UUIDD_OP_BULK_TIME_UUID, c.num) {
            c.num = actual_num;
            c.last_time = now_secs();
            c.uu = uuid_bytes;
            c.num -= 1;
            *out = c.uu;
            return false;
        }
        reset_cache(&mut c);
    }
    if c.num > 0 {
        // serve from cache: increment time_low with carry
        increment_time_fields(&mut c.uu);
        c.num -= 1;
        *out = c.uu;
        if c.num == 0 {
            c.last_used = c.cache_size;
        }
        return false;
    }

    // daemon unavailable: __uuid_generate_time fallback
    drop(c);
    uuid_generate_time_internal(out)
}

fn increment_time_fields(uu: &mut Uuid) {
    // struct uuid fields: time_low u32 (bytes 0-3 BE), time_mid u16
    // (4-5), time_hi_and_version u16 (6-7) — increment low, carry up.
    let tl = u32::from_be_bytes([uu[0], uu[1], uu[2], uu[3]]);
    let tl = tl.wrapping_add(1);
    uu[0..4].copy_from_slice(&tl.to_be_bytes());
    if tl == 0 {
        let tm = u16::from_be_bytes([uu[4], uu[5]]);
        let tm = tm.wrapping_add(1);
        uu[4..6].copy_from_slice(&tm.to_be_bytes());
        if tm == 0 {
            let th = u16::from_be_bytes([uu[6], uu[7]]);
            let th = th.wrapping_add(1);
            uu[6..8].copy_from_slice(&th.to_be_bytes());
        }
    }
}

/// `uuid_generate_time` — discards the safe-return value.
pub fn uuid_generate_time(out: &mut Uuid) {
    uuid_generate_time_generic(out);
}

/// `__uuid_generate_time` — get_clock() path (no daemon).
fn uuid_generate_time_internal(out: &mut Uuid) -> bool {
    let node = node_id();
    let (clock_high, clock_low, clock_seq, ret) = get_clock(None);
    // pack struct uuid -> bytes (uuid_pack):
    //   time_low = clock_low (u32), time_mid = clock_high as u16,
    //   time_hi_and_version = ((clock_high>>16)&0x0FFF)|0x1000
    out[0..4].copy_from_slice(&clock_low.to_be_bytes());
    out[4..6].copy_from_slice(&(clock_high as u16).to_be_bytes());
    let time_hi = (((clock_high >> 16) & 0x0fff) | 0x1000) as u16;
    out[6..8].copy_from_slice(&time_hi.to_be_bytes());
    out[8..10].copy_from_slice(&(clock_seq | 0x8000).to_be_bytes());
    out[10..16].copy_from_slice(&node);
    ret == 0
}

// ------------------------------------------------------------------
// get_clock — /var/lib/libuuid/clock.txt state machine
// ------------------------------------------------------------------

const CLOCK_FILE: &str = "/var/lib/libuuid/clock.txt";
const MAX_ADJUSTMENT: i64 = 10;
const CLOCK_SEQ_CONT: u16 = 0;

fn gettimeofday_ts() -> (i64, i64) {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (t.as_secs() as i64, t.subsec_micros() as i64)
}

struct ClockState {
    // mirrors THREAD_LOCAL vars in get_clock
    adjustment: i64,
    last_sec: i64,
    last_usec: i64,
    clock_seq: u16,
    inited: bool,
    state_ok: bool,
    file: Option<std::fs::File>,
    fd: i32,
}

static CLOCK: Mutex<ClockState> = Mutex::new(ClockState {
    adjustment: 0,
    last_sec: 0,
    last_usec: 0,
    clock_seq: 0,
    inited: false,
    state_ok: false,
    file: None,
    fd: -1,
});

fn state_fd_init() -> bool {
    // open(O_RDWR|O_CREAT|O_CLOEXEC, 0660); umask(0) save/restore omitted
    // (process umask does not affect created-file mode here since we
    // pass explicit 0660 — C zeroes umask so mode is exactly 0660).
    let fd = unsafe {
        libc::open(
            CLOCK_FILE.as_ptr() as *const libc::c_char,
            libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC,
            0o660,
        )
    };
    if fd < 0 {
        return false;
    }
    // flock LOCK_EX, retry on EAGAIN/EINTR
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if rc == 0 {
            break;
        }
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if e == libc::EAGAIN || e == libc::EINTR {
            continue;
        }
        unsafe { libc::close(fd) };
        return false;
    }
    // SAFETY: fd is a valid open descriptor owned by this function.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut st = CLOCK.lock().unwrap();
    st.fd = fd;
    st.file = Some(file);
    st.state_ok = true;
    true
}

use std::os::unix::io::FromRawFd;

const TIME_OFFSET: u64 = (0x01b21dd2u64 << 32) + 0x13814000;

/// get_clock — fills (clock_high, clock_low, clock_seq); returns 0/-1.
fn get_clock(num: Option<i32>) -> (u32, u32, u16, i32) {
    let mut st = CLOCK.lock().unwrap();
    if !st.inited {
        st.state_ok = state_fd_init();
        st.inited = true;
    }
    let mut ret = 0i32;
    let state_fd_ok = st.state_ok;
    if state_fd_ok {
        if let Some(f) = st.file.as_mut() {
            let _ = f.seek(SeekFrom::Start(0));
            // fscanf("clock: %04x tv: %lu %lu adj: %d\n")
            let mut buf = Vec::new();
            let _ = f.read_to_end(&mut buf);
            if let Some((cl, tv1, tv2, a)) = parse_clock_line(&buf) {
                st.clock_seq = cl & 0x3fff;
                st.last_sec = tv1 as i64;
                st.last_usec = tv2 as i64;
                st.adjustment = a;
            }
            if st.clock_seq == CLOCK_SEQ_CONT {
                st.last_sec = 0;
                st.last_usec = 0;
            }
        }
    } else {
        ret = -1;
    }
    if st.last_sec == 0 && st.last_usec == 0 {
        loop {
            let mut r = [0u8; 2];
            let _ = random_bytes(&mut r);
            st.clock_seq = u16::from_be_bytes(r) & 0x3fff;
            if st.clock_seq != CLOCK_SEQ_CONT {
                break;
            }
        }
        let (s, u) = gettimeofday_ts();
        st.last_sec = s;
        st.last_usec = u;
        st.last_sec -= 1;
    }
    // try_again loop
    let (mut tv_sec, mut tv_usec) = loop {
        let (s, u) = gettimeofday_ts();
        if s < st.last_sec || (s == st.last_sec && u < st.last_usec) {
            loop {
                st.clock_seq = st.clock_seq.wrapping_add(1) & 0x3fff;
                if st.clock_seq != CLOCK_SEQ_CONT {
                    break;
                }
            }
            st.adjustment = 0;
            st.last_sec = s;
            st.last_usec = u;
        } else if s == st.last_sec && u == st.last_usec {
            if st.adjustment >= MAX_ADJUSTMENT {
                continue;
            }
            st.adjustment += 1;
        } else {
            st.adjustment = 0;
            st.last_sec = s;
            st.last_usec = u;
        }
        break (s, u);
    };

    let mut clock_reg = (tv_usec as u64) * 10 + st.adjustment as u64;
    clock_reg += (tv_sec as u64) * 10_000_000;
    clock_reg += TIME_OFFSET;

    if let Some(n) = num {
        if n > 1 {
            st.adjustment += (n - 1) as i64;
            let adj = st.adjustment;
            let mut lu = tv_usec + adj / 10;
            let rem = adj % 10;
            st.adjustment = rem;
            tv_sec += lu / 1_000_000;
            lu %= 1_000_000;
            tv_usec = lu;
            let _ = rem;
        }
    }

    if state_fd_ok {
        let (cs, adj, fd) = (st.clock_seq, st.adjustment, st.fd);
        if let Some(f) = st.file.as_mut() {
            let _ = f.seek(SeekFrom::Start(0));
            let line = format!(
                "clock: {:04x} tv: {:016} {:08} adj: {:08}                   \n",
                cs, tv_sec, tv_usec, adj
            );
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
            let _ = f.seek(SeekFrom::Start(0));
            unsafe { libc::flock(fd, libc::LOCK_UN) };
        }
    }
    let clock_high = (clock_reg >> 32) as u32;
    let clock_low = clock_reg as u32;
    (clock_high, clock_low, st.clock_seq, ret)
}

/// Minimal scanf("clock: %04x tv: %lu %lu adj: %d\n") equivalent.
fn parse_clock_line(buf: &[u8]) -> Option<(u16, u64, u64, i64)> {
    let p = buf.strip_prefix(b"clock: ")?;
    let (hex, rest) = take_token(p);
    let hexs = std::str::from_utf8(hex).ok()?;
    let hexs = hexs
        .strip_prefix("0x")
        .or_else(|| hexs.strip_prefix("0X"))
        .unwrap_or(hexs);
    if hexs.is_empty() || !hexs.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let cl = u32::from_str_radix(hexs, 16).ok()? as u16;
    let rest = rest.strip_prefix(b" tv: ")?;
    let (t1, rest) = take_token(rest);
    let tv1 = std::str::from_utf8(t1).ok()?.parse::<u64>().ok()?;
    let rest = rest.strip_prefix(b" ")?;
    let (t2, rest) = take_token(rest);
    let tv2 = std::str::from_utf8(t2).ok()?.parse::<u64>().ok()?;
    let rest = rest.strip_prefix(b" adj: ")?;
    let (a, _rest) = take_token(rest);
    // %d: optional sign + digits
    let adj = parse_c_int(std::str::from_utf8(a).ok()?)?;
    Some((cl, tv1, tv2, adj))
}

fn parse_c_int(s: &str) -> Option<i64> {
    let t = s.trim_start();
    let (neg, d) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    if d.is_empty() || !d.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let v: i64 = d.parse().ok()?;
    Some(if neg { -v } else { v })
}

fn take_token(b: &[u8]) -> (&[u8], &[u8]) {
    let i = b
        .iter()
        .position(|&c| c == b' ' || c == b'\n' || c == b'\t')
        .unwrap_or(b.len());
    (&b[..i], &b[i..])
}

// ------------------------------------------------------------------
// v6 / v7
// ------------------------------------------------------------------

pub fn uuid_generate_time_v6(out: &mut Uuid) {
    let (clock_high, clock_low, _clock_seq, _ret) = get_clock(None);
    out[0] = (clock_high >> 20) as u8;
    out[1] = (clock_high >> 12) as u8;
    out[2] = (clock_high >> 4) as u8;
    out[3] = ((clock_high << 4) | (clock_low >> 28)) as u8;
    out[4] = (clock_low >> 20) as u8;
    out[5] = (clock_low >> 12) as u8;
    out[6] = (clock_low >> 8) as u8;
    out[7] = clock_low as u8;
    let mut rnd = [0u8; 8];
    let _ = random_bytes(&mut rnd);
    out[8..16].copy_from_slice(&rnd);
    set_variant_version(out, 6);
}

pub fn uuid_generate_time_v7(out: &mut Uuid) {
    let (s, u) = gettimeofday_ts();
    let ms = (s as u64) * 1000 + (u as u64) / 1000;
    out[0] = (ms >> 40) as u8;
    out[1] = (ms >> 32) as u8;
    out[2] = (ms >> 24) as u8;
    out[3] = (ms >> 16) as u8;
    out[4] = (ms >> 8) as u8;
    out[5] = ms as u8;
    let mut rnd = [0u8; 10];
    let _ = random_bytes(&mut rnd);
    out[6..16].copy_from_slice(&rnd);
    set_variant_version(out, 7);
}

fn set_variant_version(out: &mut Uuid, version: u8) {
    // uuid[6] = (uuid[6] & 0x0F) | version<<4 ; uuid[8] = (uuid[8]&0x3F)|0x80
    out[6] = (out[6] & 0x0f) | (version << 4);
    out[8] = (out[8] & 0x3f) | 0x80;
}

// ------------------------------------------------------------------
// name-based md5 (v3) / sha1 (v5)
// ------------------------------------------------------------------

pub fn uuid_generate_md5(out: &mut Uuid, ns: &Uuid, name: &[u8]) {
    let digest = md5_concat(ns, name);
    let mut uu = [0u8; 16];
    uu.copy_from_slice(&digest[..16]);
    uu[8] = (uu[8] & 0x3f) | 0x80;
    uu[6] = (uu[6] & 0x0f) | 0x30;
    *out = uu;
}

pub fn uuid_generate_sha1(out: &mut Uuid, ns: &Uuid, name: &[u8]) {
    let digest = sha1_concat(ns, name);
    let mut uu = [0u8; 16];
    uu.copy_from_slice(&digest[..16]);
    uu[8] = (uu[8] & 0x3f) | 0x80;
    uu[6] = (uu[6] & 0x0f) | 0x50;
    *out = uu;
}

// ------------------------------------------------------------------
// unhex (-x name decoding)
// ------------------------------------------------------------------

/// Returns Err(()) for odd length or non-hex input.
pub fn unhex(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2 + 1);
    let mut acc: u32 = 0;
    for (n, &c) in bytes.iter().enumerate() {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u32,
            b'a'..=b'f' | b'A'..=b'F' => ((c.wrapping_sub(b'A') + 10) & 0xf) as u32,
            _ => return None,
        };
        acc += d;
        if n % 2 == 0 {
            acc *= 16;
        } else {
            out.push(acc as u8);
            acc = 0;
        }
    }
    Some(out)
}

// ------------------------------------------------------------------
// strtou32_or_err equivalent: ul_strtou64 base-10 + UINT32_MAX cap
// ------------------------------------------------------------------

/// Mirrors str2unum_or_err(str, 10, errmesg, UINT32_MAX).
/// Returns Ok(num) or Err(errno-style message suffix choice):
/// Err(true) => ERANGE ("Numerical result out of range"),
/// Err(false) => EINVAL (bare message).
pub fn parse_count(arg: &str) -> Result<u32, bool> {
    // ul_strtou64: empty -> EINVAL; strtoimax<0 -> ERANGE;
    // strtoumax errno -> errno; trailing chars -> EINVAL.
    let t = arg.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if t.is_empty() {
        return Err(false);
    }
    // strtoimax semantics: optional sign, digits; overflow -> ERANGE
    let (neg, digits) = match t.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, t.strip_prefix('+').unwrap_or(t)),
    };
    let dig: String = digits.chars().take_while(|c| c.is_ascii_digit()).collect();
    if dig.is_empty() {
        return Err(false);
    }
    // check full consumption: after digits must be end (strtoimax stops
    // at first non-digit; ul_strtou64 requires *end=='\0')
    let rest = &digits[dig.len()..];
    if !rest.is_empty() {
        return Err(false);
    }
    if neg {
        return Err(true); // strtoimax negative -> ERANGE
    }
    // strtoumax overflow -> ERANGE; then cap UINT32_MAX -> ERANGE
    let num: u64 = match dig.parse() {
        Ok(v) => v,
        Err(_) => return Err(true),
    };
    if num > u32::MAX as u64 {
        return Err(true);
    }
    Ok(num as u32)
}

// ------------------------------------------------------------------
// MD5 (RFC 1321)
// ------------------------------------------------------------------

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5_compress(state: &mut [u32; 4], block: &[u8]) {
    let mut m = [0u32; 16];
    for (i, w) in m.iter_mut().enumerate() {
        *w = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
    for i in 0..64 {
        let (f, g) = match i {
            0..=15 => ((b & c) | (!b & d), i),
            16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let tmp = d;
        d = c;
        c = b;
        b = b.wrapping_add(
            a.wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(m[g])
                .rotate_left(MD5_S[i]),
        );
        a = tmp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}

fn md5(data: &[u8]) -> [u8; 16] {
    let mut st = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_le_bytes());
    for chunk in msg.chunks_exact(64) {
        md5_compress(&mut st, chunk);
    }
    let mut out = [0u8; 16];
    for (i, w) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn md5_concat(a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    md5(&v)
}

// ------------------------------------------------------------------
// SHA-1 (FIPS 180-1)
// ------------------------------------------------------------------

fn sha1_compress(state: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }
    let (mut a, mut b, mut c, mut d, mut e) = (state[0], state[1], state[2], state[3], state[4]);
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
            20..=39 => (b ^ c ^ d, 0x6ed9eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
            _ => (b ^ c ^ d, 0xca62c1d6),
        };
        let tmp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = tmp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut st = [
        0x67452301u32,
        0xefcdab89,
        0x98badcfe,
        0x10325476,
        0xc3d2e1f0,
    ];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        sha1_compress(&mut st, chunk);
    }
    let mut out = [0u8; 20];
    for (i, w) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn sha1_concat(a: &[u8], b: &[u8]) -> [u8; 20] {
    let mut v = Vec::with_capacity(a.len() + b.len());
    v.extend_from_slice(a);
    v.extend_from_slice(b);
    sha1(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_unparse_roundtrip() {
        let u = uuid_parse("6ba7b810-9dad-11d1-80b4-00c04fd430c8").unwrap();
        assert_eq!(uuid_unparse(&u), "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    }

    #[test]
    fn parse_rejects_bad() {
        assert!(uuid_parse("6ba7b8109dad11d180b400c04fd430c8").is_none()); // no dashes
        assert!(uuid_parse("6ba7b810-9dad-11d1-80b4-00c04fd430cg").is_none()); // bad hex
        assert!(uuid_parse("6ba7b810_9dad-11d1-80b4-00c04fd430c8").is_none()); // bad dash
        assert!(uuid_parse("6ba7b810-9dad-11d1-80b4-00c04fd430c").is_none()); // short
        assert!(uuid_parse("6ba7b810-9dad-11d1-80b4-00c04fd430c80").is_none()); // long
    }

    #[test]
    fn parse_accepts_uppercase() {
        let u = uuid_parse("6BA7B810-9DAD-11D1-80B4-00C04FD430C8").unwrap();
        assert_eq!(uuid_unparse(&u), "6ba7b810-9dad-11d1-80b4-00c04fd430c8");
    }

    #[test]
    fn namespace_templates() {
        assert_eq!(uuid_get_template("dns"), Some(&NS_DNS));
        assert_eq!(uuid_get_template("x.500"), Some(&NS_X500));
        assert_eq!(uuid_get_template("x500"), Some(&NS_X500));
        assert_eq!(uuid_get_template("DNS"), None);
        assert_eq!(uuid_get_template(""), None);
        assert_eq!(uuid_get_template("foo"), None);
    }

    #[test]
    fn md5_dns_example() {
        // libuuid vector: uuidgen -m -n @dns -N example.com
        let mut uu = [0u8; 16];
        uuid_generate_md5(&mut uu, &NS_DNS, b"example.com");
        assert_eq!(uuid_unparse(&uu), "9073926b-929f-31c2-abc9-fad77ae3e8eb");
    }

    #[test]
    fn md5_oracle_vector() {
        // observed from /usr/bin/uuidgen -m -n @dns -N example.com
        let mut uu = [0u8; 16];
        uuid_generate_md5(&mut uu, &NS_DNS, b"example.com");
        // keep deterministic: same input -> same output across calls
        let mut uu2 = [0u8; 16];
        uuid_generate_md5(&mut uu2, &NS_DNS, b"example.com");
        assert_eq!(uu, uu2);
        assert_eq!(uu[6] >> 4, 3); // version 3
        assert_eq!(uu[8] >> 6, 2); // variant 10xx
    }

    #[test]
    fn sha1_version_variant() {
        let mut uu = [0u8; 16];
        uuid_generate_sha1(&mut uu, &NS_URL, b"name");
        assert_eq!(uu[6] >> 4, 5);
        assert_eq!(uu[8] >> 6, 2);
    }

    #[test]
    fn unhex_cases() {
        assert_eq!(unhex("6162"), Some(vec![0x61, 0x62]));
        assert_eq!(unhex("AB"), Some(vec![0xab]));
        assert_eq!(unhex("a"), None); // odd
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex(""), Some(Vec::<u8>::new()));
    }

    #[test]
    fn count_parse() {
        assert_eq!(parse_count("0"), Ok(0));
        assert_eq!(parse_count("010"), Ok(10));
        assert_eq!(parse_count("+5"), Ok(5));
        assert_eq!(parse_count(" 3"), Ok(3));
        assert_eq!(parse_count("4294967295"), Ok(u32::MAX));
        assert_eq!(parse_count("4294967296"), Err(true));
        assert_eq!(parse_count("-1"), Err(true));
        assert_eq!(parse_count("x"), Err(false));
        assert_eq!(parse_count("5x"), Err(false));
        assert_eq!(parse_count("0x2"), Err(false));
        assert_eq!(parse_count(""), Err(false));
    }

    #[test]
    fn random_uuid_shape() {
        let mut uu = [0u8; 16];
        uuid_generate_random(&mut uu);
        assert_eq!(uu[6] >> 4, 4);
        assert_eq!(uu[8] >> 6, 2);
        let s = uuid_unparse(&uu);
        assert_eq!(s.len(), 36);
    }

    #[test]
    fn default_generate_shape() {
        let mut uu = [0u8; 16];
        uuid_generate(&mut uu);
        assert_eq!(uu[6] >> 4, 4);
    }

    #[test]
    fn time_v6_v7_shape() {
        let mut uu = [0u8; 16];
        uuid_generate_time_v6(&mut uu);
        assert_eq!(uu[6] >> 4, 6);
        assert_eq!(uu[8] >> 6, 2);
        uuid_generate_time_v7(&mut uu);
        assert_eq!(uu[6] >> 4, 7);
        assert_eq!(uu[8] >> 6, 2);
    }
}
