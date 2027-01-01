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
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex};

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
}

impl Side {
    fn scan(&mut self, w: &[u64]) {
        let mut i = 0usize;
        while i < w.len() {
            let Some(n) = rec_len(w, i) else { break };
            let end = (i + n).min(w.len());
            match (w[i] & 0xff) as u8 {
                4 | 8 => self.dict.extend_from_slice(&w[i..end]),
                1 if i + 1 < w.len() => self.enters.push(((w[i + 1] & 0xffff_ffff) as u32, (w[i + 1] >> 32) as u32)),
                14 if i + 3 < w.len() => {
                    if (w[i] >> 16) & 1 != 0 {
                        self.rolled.push(w[i + 1] as u32);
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

pub(crate) struct DeepSpill {
    tx: Option<SyncSender<Vec<u64>>>,
    th: Option<std::thread::JoinHandle<(Sink, Side)>>,
    /// The file's name while it is in the directory (not unix: removed at the end).
    pub path: Option<PathBuf>,
    pub stats: Arc<Mutex<Stats>>,
    /// The file handle (from the start; the writer's handle may be dropped when the disk fills).
    file: Option<File>,
    mem: Option<Vec<u8>>,
    pub side: Side,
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
        // Two chunks may wait (the backpressure: the script waits rather than the memory grows).
        let (tx, rx): (SyncSender<Vec<u64>>, Receiver<Vec<u64>>) = sync_channel(2);
        let th = std::thread::Builder::new()
            .name("envrecon-spill".into())
            .spawn(move || {
                let mut sink = sink;
                let dirp = dirp;
                let mut side = Side::default();
                for w in rx {
                    side.scan(&w);
                    let bytes = unsafe { std::slice::from_raw_parts(w.as_ptr() as *const u8, w.len() * 8) };
                    let mut s = st.lock().unwrap();
                    if s.lost {
                        continue;
                    }
                    drop(s);
                    let z = match zstd::bulk::compress(bytes, 1) {
                        Ok(z) => z,
                        Err(e) => {
                            let mut s = st.lock().unwrap();
                            s.lost = true;
                            s.error.get_or_insert(e.to_string());
                            continue;
                        }
                    };
                    let n = z.len() as u64 + 8;
                    s = st.lock().unwrap();
                    if s.bytes + n > MAX_BYTES {
                        s.lost = true;
                        s.error.get_or_insert(format!("past {} MB of compressed records", MAX_BYTES >> 20));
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
                        }
                    }
                    let mut s = st.lock().unwrap();
                    if to_mem {
                        if s.mem_bytes + n > MEM_BYTES {
                            s.lost = true;
                            continue;
                        }
                        sink.mem.extend_from_slice(&head);
                        sink.mem.extend_from_slice(&z);
                        s.mem_bytes += n;
                    }
                    s.chunks += 1;
                    s.words += w.len() as u64;
                    s.bytes += n;
                }
                (sink, side)
            })
            .ok()?;
        Some(Box::new(DeepSpill { tx: Some(tx), th: Some(th), path, stats, file: rfile, mem: None, side: Side::default() }))
    }

    /// Waits for every chunk handed over to be written.
    pub(crate) fn finish(&mut self) {
        drop(self.tx.take());
        if let Some(t) = self.th.take() {
            if let Ok((sink, side)) = t.join() {
                drop(sink.file);
                self.mem = Some(sink.mem);
                self.side = side;
            }
        }
    }

    /// The chunks, in order (after `finish`).
    pub(crate) fn reader(&mut self) -> Option<Chunks> {
        let file = self.file.take().and_then(|mut f| f.seek(SeekFrom::Start(0)).ok().map(|_| BufReader::with_capacity(1 << 20, f)));
        let mem = self.mem.take().unwrap_or_default();
        Some(Chunks { file, mem: Src(mem, 0) })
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

struct Src(Vec<u8>, usize);

/// The frames of the file (up to its last whole one), then those kept in memory.
pub(crate) struct Chunks {
    file: Option<BufReader<File>>,
    mem: Src,
}

impl Chunks {
    fn file_frame(f: &mut BufReader<File>, head: &mut [u8; 8]) -> Option<Vec<u8>> {
        f.read_exact(head).ok()?;
        let n = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
        if n > (64 << 20) {
            return None;
        }
        let mut z = vec![0u8; n];
        f.read_exact(&mut z).ok()?;
        Some(z)
    }
}

impl Iterator for Chunks {
    type Item = Vec<u64>;
    fn next(&mut self) -> Option<Vec<u64>> {
        let mut head = [0u8; 8];
        let from_file = self.file.as_mut().and_then(|f| Self::file_frame(f, &mut head));
        let z: Vec<u8> = match from_file {
            Some(z) => z,
            None => {
                self.file = None;
                let Src(m, at) = &mut self.mem;
                if *at + 8 > m.len() {
                    return None;
                }
                head.copy_from_slice(&m[*at..*at + 8]);
                let n = u32::from_le_bytes(head[..4].try_into().ok()?) as usize;
                if *at + 8 + n > m.len() {
                    return None;
                }
                let z = m[*at + 8..*at + 8 + n].to_vec();
                *at += 8 + n;
                z
            }
        };
        let words = u32::from_le_bytes(head[4..].try_into().ok()?) as usize;
        let b = zstd::bulk::decompress(&z, words * 8).ok()?;
        if b.len() != words * 8 {
            return None;
        }
        let mut w = vec![0u64; words];
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), w.as_mut_ptr() as *mut u8, words * 8) };
        Some(w)
    }
}

/// The engine's chunk callback (on the Lua thread: copies, sends, no Lua).
pub(crate) unsafe extern "C" fn on_chunk(ctx: *mut std::ffi::c_void, w: *const u64, n: usize) {
    if ctx.is_null() || w.is_null() || n == 0 {
        return;
    }
    let sp = unsafe { &*(ctx as *const DeepSpill) };
    let v = unsafe { std::slice::from_raw_parts(w, n) }.to_vec();
    if let Some(tx) = &sp.tx {
        let _ = tx.send(v);
    }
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
            on_chunk(ctx, a.as_ptr(), a.len());
            on_chunk(ctx, b.as_ptr(), b.len());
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
        unsafe { on_chunk(ctx, a.as_ptr(), a.len()) };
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
