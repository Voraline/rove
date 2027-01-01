//! envdeep: trace "deep" keeps its stream on disk. The engine hands over full chunks of whole
//! records (vm_envlog_recon.h `recon_handoff`, about 4 MiB each); `on_chunk` copies one into a
//! channel and a writer thread zstd-compresses it to `<dir>/recon-<run>.zst` as frames of
//! `[u32 compressed bytes][u32 words][zstd]`. The reader gives the chunks back in order. On unix
//! the file is unlinked as soon as it is made (only this process holds it: it is never served,
//! and a worker killed mid-run leaves nothing behind). The disk's free space is checked before
//! each write: under RESERVE (the run's own log needs the room) or on a write error, the rest of
//! the frames stay in memory (at most MEM_BYTES); past that the trace's tail is lost, and the
//! report says why. Without a directory of the run (the desktop app), the system's temp dir.
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};

/// Words per chunk (4 MiB).
pub(crate) const CHUNK_WORDS: u64 = 1 << 19;
/// Compressed bytes a run may write (past it the trace's tail is lost, and the note says so).
pub(crate) const MAX_BYTES: u64 = 1 << 30;
/// Free bytes the disk keeps for everything else (the run's log first): below it, no more
/// records go to disk.
pub(crate) const RESERVE: u64 = 1 << 30;
/// Compressed bytes kept in memory once the disk is not used (about a deep run's whole trace).
pub(crate) const MEM_BYTES: u64 = 160 << 20;

#[derive(Default)]
pub(crate) struct Stats {
    pub chunks: u64,
    pub words: u64,
    pub bytes: u64,
    /// Of them, kept in memory (the disk was nearly full, or a write failed).
    pub mem_bytes: u64,
    pub lost: bool,
    /// Why records went to memory or were lost ("the disk had 0.4 GB free", a write error).
    pub error: Option<String>,
}

/// Where frames go: the file while the disk has room, then memory (a file's frames come first).
struct Sink {
    /// (unbuffered: a frame is one write, so a failed one leaves only a torn last frame)
    file: Option<File>,
    /// The disk's free space was checked at (bytes written then): again every 64 MiB.
    checked_at: u64,
    #[allow(dead_code)]
    mem: Vec<u8>,
}

/// Free bytes on the file system of `p` (None: not known).
#[cfg(unix)]
fn free_bytes(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}
#[cfg(not(unix))]
fn free_bytes(_p: &Path) -> Option<u64> {
    None
}

/// What the reader needs before it builds anything, collected by the writer thread while the
/// script runs (so the reconstruction reads the records once): the strings and protos (STR,
/// PROTO records as they are), each frame's (serial, parent), the regions taken back, the windows.
#[derive(Default)]
pub(crate) struct Side {
    pub dict: Vec<u64>,
    pub enters: Vec<(u32, u32)>,
    pub rolled: Vec<u32>,
    pub windows: u32,
    /// RCUT records: (root proto, why, ops), for the notes without building every window.
    pub rcuts: Vec<(u32, u8, u64)>,
    /// envdeep2: the newest region while it can still be taken back (its root's serial and the
    /// stream position of its ENTER): records from there on are not final yet.
    open_root: Option<(u32, u64)>,
}

impl Side {
    /// Scans whole records; `base`: the stream position (words) of `w[0]`.
    fn scan(&mut self, w: &[u64], base: u64) {
        let mut i = 0usize;
        while i < w.len() {
            let Some(n) = rec_len(w, i) else { break };
            let end = (i + n).min(w.len());
            match (w[i] & 0xff) as u8 {
                4 | 8 => self.dict.extend_from_slice(&w[i..end]),
                1 if i + 1 < w.len() => {
                    let (serial, parent) = ((w[i + 1] & 0xffff_ffff) as u32, (w[i + 1] >> 32) as u32);
                    self.enters.push((serial, parent));
                    if parent == 0 {
                        // A new region: the one before can no longer be taken back.
                        self.open_root = Some((serial, base + i as u64));
                    }
                }
                11 if i + 1 < w.len() => {
                    if self.open_root.is_some_and(|(s, _)| s == (w[i + 1] & 0xffff_ffff) as u32) {
                        self.open_root = None; // its root returned
                    }
                }
                14 if i + 3 < w.len() => {
                    if (w[i] >> 16) & 1 != 0 {
                        self.rolled.push(w[i + 1] as u32);
                    }
                    if self.open_root.is_some_and(|(s, _)| s == w[i + 1] as u32) {
                        self.open_root = None; // cut: it records nothing more
                    }
                    self.rcuts.push((w[i + 3] as u32, ((w[i] >> 8) & 0xff) as u8, w[i + 2]));
                }
                17 => self.windows += 1,
                _ => {}
            }
            i = end;
        }
    }
}

/// envdeep2: where a frame is (the file, or memory once the disk is not used).
pub(crate) enum At {
    File(u64, u32),
    Mem(Arc<Vec<u8>>),
}

pub(crate) struct Frame {
    pub at: At,
    pub words: u32,
    /// The stream position (words) of its first word.
    pub start: u64,
}

/// envdeep2: the frames written so far and what the writer read in them, for a reader that
/// rebuilds while the script runs.
#[derive(Default)]
pub(crate) struct LiveState {
    pub frames: Vec<Frame>,
    pub side: Side,
    /// Words in the frames.
    pub words: u64,
    /// Records before this stream position are final (no region that can still be taken back).
    pub safe: u64,
    /// The writer is done: every frame is final.
    pub ended: bool,
}

#[derive(Default)]
pub(crate) struct Live {
    pub st: Mutex<LiveState>,
    pub cv: Condvar,
}

impl Live {
    fn publish(&self, f: impl FnOnce(&mut LiveState)) {
        let mut st = self.st.lock().unwrap();
        f(&mut st);
        drop(st);
        self.cv.notify_all();
    }
}

/// A chunk of the stream in the engine's own buffer (C malloc; freed with C free). envdeep2: the
/// engine hands its buffer over and takes an empty one back, no copy on the Lua thread.
pub(crate) struct Chunk {
    p: *mut u64,
    n: usize,
    cap: usize,
}

// (owned: only one thread holds it at a time)
unsafe impl Send for Chunk {}

impl Chunk {
    fn alloc(cap: usize) -> Option<Chunk> {
        let p = unsafe { libc::malloc(cap.max(1) * 8) } as *mut u64;
        (!p.is_null()).then_some(Chunk { p, n: 0, cap })
    }
    fn words(&self) -> &[u64] {
        if self.p.is_null() { &[] } else { unsafe { std::slice::from_raw_parts(self.p, self.n) } }
    }
    fn len(&self) -> usize {
        self.n
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        if !self.p.is_null() {
            unsafe { libc::free(self.p as *mut libc::c_void) };
        }
    }
}

/// Chunk buffers handed back by the writer (the copy on the Lua thread reuses resident memory:
/// a fresh 4 MiB buffer a chunk cost a page fault every 4 KiB, about a second on the OB test).
const POOL: usize = 4;

pub(crate) struct DeepSpill {
    tx: Option<SyncSender<Chunk>>,
    th: Option<std::thread::JoinHandle<Sink>>,
    /// The file's name while it is in the directory (not unix: removed at the end).
    pub path: Option<PathBuf>,
    pub stats: Arc<Mutex<Stats>>,
    /// The file handle for reading (from the start; the writer's handle may be dropped when the disk fills).
    file: Option<Arc<File>>,
    pub live: Arc<Live>,
    pool: Arc<Mutex<Vec<Chunk>>>,
}

impl DeepSpill {
    pub(crate) fn open(dir: Option<PathBuf>, run: &str) -> Option<Box<DeepSpill>> {
        let mut note: Option<String> = None;
        let (file, path, dirp) = match dir {
            Some(d) => {
                let safe: String = run.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(64).collect();
                let p = d.join(format!("recon-{}-{safe}.zst", std::process::id()));
                let free = free_bytes(&d);
                if free.is_some_and(|f| f < RESERVE) {
                    note = Some(format!("the disk had {} MB free, under the {} MB kept for the log", free.unwrap_or(0) >> 20, RESERVE >> 20));
                    (None, None, None)
                } else {
                    match std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&p) {
                        Ok(f) => {
                            // (unix: gone from the directory at once; the handle keeps it)
                            #[cfg(unix)]
                            let kept = std::fs::remove_file(&p).is_err();
                            #[cfg(not(unix))]
                            let kept = true;
                            (Some(f), kept.then_some(p), Some(d))
                        }
                        Err(e) => {
                            note = Some(format!("the records file could not be made ({e})"));
                            (None, None, None)
                        }
                    }
                }
            }
            None => (None, None, None),
        };
        let rfile = file.as_ref().and_then(|f| f.try_clone().ok());
        let file = if rfile.is_some() { file } else { None };
        let sink = Sink { file, checked_at: 0, mem: Vec::new() };
        let stats = Arc::new(Mutex::new(Stats { error: note, ..Stats::default() }));
        let st = stats.clone();
        let live = Arc::new(Live::default());
        let lv = live.clone();
        let pool: Arc<Mutex<Vec<Chunk>>> = Arc::new(Mutex::new(Vec::new()));
        let pl = pool.clone();
        // Two chunks may wait (the backpressure: the script waits rather than the memory grows).
        let (tx, rx): (SyncSender<Chunk>, Receiver<Chunk>) = sync_channel(2);
        let th = std::thread::Builder::new()
            .name("envrecon-spill".into())
            .spawn(move || {
                let mut sink = sink;
                let dirp = dirp;
                let mut zc = zstd::bulk::Compressor::new(1).ok();
                let mut at = 0u64; // the stream position of the next chunk
                for w in rx {
                    let done = |w: Chunk| {
                        let mut p = pl.lock().unwrap();
                        if p.len() < POOL {
                            p.push(w);
                        }
                    };
                    if st.lock().unwrap().lost {
                        done(w);
                        continue;
                    }
                    let bytes = unsafe { std::slice::from_raw_parts(w.words().as_ptr() as *const u8, w.len() * 8) };
                    let z = match zc.as_mut().map(|c| c.compress(bytes)) {
                        Some(Ok(z)) => z,
                        other => {
                            let mut s = st.lock().unwrap();
                            s.lost = true;
                            s.error.get_or_insert(match other {
                                Some(Err(e)) => e.to_string(),
                                _ => "the compressor could not be made".into(),
                            });
                            drop(s);
                            done(w);
                            continue;
                        }
                    };
                    let n = z.len() as u64 + 8;
                    let mut s = st.lock().unwrap();
                    if s.bytes + n > MAX_BYTES {
                        s.lost = true;
                        s.error.get_or_insert(format!("past {} MB of compressed records", MAX_BYTES >> 20));
                        drop(s);
                        done(w);
                        continue;
                    }
                    let file_bytes = s.bytes - s.mem_bytes;
                    drop(s);
                    let mut head = [0u8; 8];
                    head[..4].copy_from_slice(&(z.len() as u32).to_le_bytes());
                    head[4..].copy_from_slice(&(w.len() as u32).to_le_bytes());
                    // The disk keeps its reserve (checked every 64 MiB written and at the first write).
                    if sink.file.is_some() && (file_bytes == 0 || file_bytes >= sink.checked_at + (64 << 20)) {
                        sink.checked_at = file_bytes;
                        if let Some(free) = dirp.as_deref().and_then(free_bytes) {
                            if free < RESERVE + (64 << 20) {
                                sink.file = None; // (its frames so far stay readable through the reader's handle)
                                st.lock().unwrap().error.get_or_insert(format!("the disk had {} MB free, under the {} MB kept for the log", free >> 20, RESERVE >> 20));
                            }
                        }
                    }
                    let mut to_mem = sink.file.is_none();
                    let mut loc: Option<At> = None;
                    if let Some(f) = sink.file.as_mut() {
                        let mut fr = Vec::with_capacity(z.len() + 8);
                        fr.extend_from_slice(&head);
                        fr.extend_from_slice(&z);
                        if let Err(e) = f.write_all(&fr) {
                            // A failed write leaves a torn frame: the file is read up to its
                            // last whole frame, and the rest goes to memory.
                            sink.file = None;
                            st.lock().unwrap().error.get_or_insert(format!("writing the records failed ({e})"));
                            to_mem = true;
                        } else {
                            loc = Some(At::File(file_bytes + 8, z.len() as u32));
                        }
                    }
                    let mut s = st.lock().unwrap();
                    if to_mem {
                        if s.mem_bytes + n > MEM_BYTES {
                            s.lost = true;
                            drop(s);
                            done(w);
                            continue;
                        }
                        s.mem_bytes += n;
                        loc = Some(At::Mem(Arc::new(z)));
                    }
                    s.chunks += 1;
                    s.words += w.len() as u64;
                    s.bytes += n;
                    drop(s);
                    if let Some(loc) = loc {
                        let words = w.len() as u32;
                        lv.publish(|l| {
                            l.side.scan(w.words(), at);
                            l.frames.push(Frame { at: loc, words, start: at });
                            l.words = at + words as u64;
                            l.safe = l.side.open_root.map_or(l.words, |(_, p)| p);
                        });
                        at += words as u64;
                    }
                    done(w);
                }
                lv.publish(|l| {
                    l.ended = true;
                    l.safe = l.words;
                });
                sink
            })
            .ok()?;
        Some(Box::new(DeepSpill { tx: Some(tx), th: Some(th), path, stats, file: rfile.map(Arc::new), live, pool }))
    }

    /// Waits for every chunk handed over to be written.
    pub(crate) fn finish(&mut self) {
        drop(self.tx.take());
        if let Some(t) = self.th.take() {
            if let Ok(sink) = t.join() {
                drop(sink.file);
            }
        }
        // (a writer that never ran: the reader must not wait for it)
        self.live.publish(|l| {
            l.ended = true;
            l.safe = l.words;
        });
        // the spare chunk buffers (4 MiB each) are not needed any more
        if let Ok(mut p) = self.pool.lock() {
            p.clear();
        }
    }

    /// A reader of the frames, live (it waits for frames the writer has not written yet).
    pub(crate) fn live_reader(&self) -> LiveReader {
        LiveReader { live: self.live.clone(), file: self.file.clone(), dec: zstd::bulk::Decompressor::new().ok(), stats: self.stats.clone() }
    }

    /// The chunks, in order (after `finish`).
    #[cfg(test)]
    pub(crate) fn reader(&mut self) -> Option<impl Iterator<Item = Vec<u64>>> {
        let mut rd = self.live_reader();
        let mut i = 0usize;
        Some(std::iter::from_fn(move || {
            let w = rd.frame(i)?;
            i += 1;
            Some(w)
        }))
    }

    /// The records are no longer needed: the file goes (its handle, and its name if it has one).
    pub(crate) fn remove(&mut self) {
        self.file = None;
        if let Some(p) = self.path.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for DeepSpill {
    fn drop(&mut self) {
        self.finish();
        self.remove();
    }
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, off)
}
#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut off: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_read(buf, off)?;
        if n == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        buf = &mut buf[n..];
        off += n as u64;
    }
    Ok(())
}
#[cfg(not(any(unix, windows)))]
fn read_at(_f: &File, _buf: &mut [u8], _off: u64) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// envdeep2: reads frames by index from the file or memory (positioned reads: the writer
/// appends through its own handle meanwhile).
pub(crate) struct LiveReader {
    pub live: Arc<Live>,
    file: Option<Arc<File>>,
    dec: Option<zstd::bulk::Decompressor<'static>>,
    stats: Arc<Mutex<Stats>>,
}

impl LiveReader {
    /// (lost, compressed bytes, words, of the bytes in memory, why records went to memory or were lost)
    pub(crate) fn stats(&self) -> (bool, u64, u64, u64, Option<String>) {
        let s = self.stats.lock().unwrap();
        (s.lost, s.bytes, s.words, s.mem_bytes, s.error.clone())
    }

    /// Frame `i` decompressed (None: not written, or unreadable).
    pub(crate) fn frame(&mut self, i: usize) -> Option<Vec<u64>> {
        let (z, words): (Vec<u8>, usize) = {
            let st = self.live.st.lock().unwrap();
            let f = st.frames.get(i)?;
            match &f.at {
                At::Mem(m) => (m.as_ref().clone(), f.words as usize),
                At::File(off, n) => {
                    let (off, n, words) = (*off, *n as usize, f.words as usize);
                    drop(st);
                    let mut z = vec![0u8; n];
                    read_at(self.file.as_deref()?, &mut z, off).ok()?;
                    (z, words)
                }
            }
        };
        let mut w = vec![0u64; words];
        let out = unsafe { std::slice::from_raw_parts_mut(w.as_mut_ptr() as *mut u8, words * 8) };
        let n = match self.dec.as_mut() {
            Some(d) => d.decompress_to_buffer(&z, out).ok()?,
            None => {
                let b = zstd::bulk::decompress(&z, words * 8).ok()?;
                let k = b.len().min(out.len());
                out[..k].copy_from_slice(&b[..k]);
                b.len()
            }
        };
        (n == words * 8).then_some(w)
    }

    /// Waits until frame `i` is written and its records up to its end are final, or the
    /// writer is done. Some((frame's start, its words, the final position)); None: no such frame
    /// will come.
    pub(crate) fn wait(&self, i: usize, cancel: &dyn Fn() -> bool) -> Option<(u64, u32, u64)> {
        let mut st = self.live.st.lock().unwrap();
        loop {
            if let Some(f) = st.frames.get(i) {
                // (a frame is taken as soon as some of it is final: the reader stops at `safe`)
                if st.ended || st.safe > f.start {
                    return Some((f.start, f.words, st.safe));
                }
            } else if st.ended {
                return None;
            }
            if cancel() {
                return st.frames.get(i).map(|f| (f.start, f.words, st.safe));
            }
            st = self.live.cv.wait_timeout(st, std::time::Duration::from_millis(100)).unwrap().0;
        }
    }

    /// The final position now (without waiting), and whether the writer is done.
    pub(crate) fn safe(&self) -> (u64, bool) {
        let st = self.live.st.lock().unwrap();
        (st.safe, st.ended)
    }
}

/// The engine's chunk callback (on the Lua thread: takes the buffer, sends it, hands back an
/// empty one from the pool; no Lua, no copy).
pub(crate) unsafe extern "C" fn on_chunk(ctx: *mut std::ffi::c_void, w: *mut u64, n: usize, cap: usize, new_cap: *mut usize) -> *mut u64 {
    let keep = |p: *mut u64, c: usize| {
        if !new_cap.is_null() {
            unsafe { *new_cap = c };
        }
        p
    };
    if ctx.is_null() || w.is_null() || n == 0 {
        return keep(w, cap);
    }
    let sp = unsafe { &*(ctx as *const DeepSpill) };
    let Some(tx) = &sp.tx else { return keep(w, cap) };
    // the replacement first: without one the engine keeps its buffer (the chunk is dropped:
    // counted lost, like a full disk)
    let fresh = sp.pool.lock().ok().and_then(|mut p| p.pop()).filter(|c| c.cap >= cap).or_else(|| Chunk::alloc(cap));
    let Some(mut fresh) = fresh else {
        sp.stats.lock().unwrap().lost = true;
        return keep(w, cap);
    };
    let _ = tx.send(Chunk { p: w, n, cap });
    let (p, c) = (fresh.p, fresh.cap);
    fresh.p = std::ptr::null_mut();
    keep(p, c)
}

/// Hands a copy of `w` over as the engine would (tests).
#[cfg(test)]
pub(crate) unsafe fn on_chunk_copy(ctx: *mut std::ffi::c_void, w: &[u64]) {
    let mut c = Chunk::alloc(w.len()).unwrap();
    unsafe { std::ptr::copy_nonoverlapping(w.as_ptr(), c.p, w.len()) };
    c.n = w.len();
    let (p, cap) = (c.p, c.cap);
    c.p = std::ptr::null_mut();
    let mut nc = 0usize;
    let back = unsafe { on_chunk(ctx, p, w.len(), cap, &mut nc) };
    drop(Chunk { p: back, n: 0, cap: nc });
}

/// Words of the record at `i` (kinds of vm_envlog_recon.h), or None (not a record).
pub(crate) fn rec_len(w: &[u64], i: usize) -> Option<usize> {
    let w0 = *w.get(i)?;
    let kind = (w0 & 0xff) as u8;
    let nv = ((w0 >> 8) & 0xff) as usize;
    Some(match kind {
        1 => 6 + 2 * nv,
        2 => 3 + 2 * nv,
        3 => 2 + 2 * nv,
        4 => {
            let stored = (*w.get(i + 1)? >> 32) as usize;
            2 + stored.div_ceil(8)
        }
        5 => 3,
        6 => {
            let n = (w0 >> 32) as u32;
            3 + if n != u32::MAX { 4 * n as usize } else { 0 }
        }
        7 => 2,
        8 => {
            let w1 = *w.get(i + 1)?;
            let w2 = *w.get(i + 2)?;
            let sizecode = (w2 & 0xffff_ffff) as usize;
            let nloc = (w2 >> 32) as usize;
            let nups = ((w1 >> 48) & 0xff) as usize;
            4 + sizecode.div_ceil(2) + 2 * nloc + nups
        }
        9 => 3,
        10 => 1,
        11 => 2,
        12 => 3,
        13 => 4,
        14 => 4,
        15 => 2,
        16 => 4 + nv,
        17 => 1,
        _ => return None,
    })
}

/// The frame serial a record belongs to (the records a region taken back leaves in the stream).
pub(crate) fn rec_serial(w: &[u64], i: usize) -> Option<u32> {
    let kind = (w[i] & 0xff) as u8;
    match kind {
        1 | 2 | 3 | 11 | 12 | 15 | 16 => w.get(i + 1).map(|x| (*x & 0xffff_ffff) as u32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(n: u64) -> Vec<u64> {
        // whole records: FREE (kind 7, 2 words) each
        (0..n).flat_map(|i| [7u64, i]).collect()
    }

    #[test]
    fn spill_reads_back_and_leaves_no_file() {
        let dir = std::env::temp_dir().join(format!("envdeep-spill-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut sp = DeepSpill::open(Some(dir.clone()), "t").unwrap();
        let ctx = &*sp as *const DeepSpill as *mut std::ffi::c_void;
        let a = chunk(1000);
        let b = chunk(3000);
        unsafe {
            on_chunk_copy(ctx, &a);
            on_chunk_copy(ctx, &b);
        }
        sp.finish();
        // (unix: unlinked at once; whatever the disk had free, nothing is left in the directory)
        #[cfg(unix)]
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "the records file is not in the run's directory");
        let got: Vec<Vec<u64>> = sp.reader().unwrap().collect();
        assert_eq!(got, vec![a, b]);
        let st = sp.stats.lock().unwrap();
        assert_eq!(st.chunks, 2);
        assert!(!st.lost);
        drop(st);
        sp.remove();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_without_a_dir_keeps_frames_in_memory() {
        let mut sp = DeepSpill::open(None, "t").unwrap();
        let ctx = &*sp as *const DeepSpill as *mut std::ffi::c_void;
        let a = chunk(500);
        unsafe { on_chunk_copy(ctx, &a) };
        sp.finish();
        let (mem, all) = {
            let st = sp.stats.lock().unwrap();
            (st.mem_bytes, st.bytes)
        };
        assert!(all > 0 && mem == all, "no file: every frame in memory ({mem} of {all} bytes)");
        let got: Vec<Vec<u64>> = sp.reader().unwrap().collect();
        assert_eq!(got, vec![a]);
    }
}
