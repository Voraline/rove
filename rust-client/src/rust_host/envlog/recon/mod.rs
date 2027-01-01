//! envrecon: rebuilds the algorithms a script ran from the VM's dataflow
//! (rust-runtime-sys `vm_envlog_recon.h`), as runnable Lua, and checks each
//! by replaying the recorded calls in a VM of its own.
//!
//! - `graph`: the stream replayed into nodes linked by the op that made each value.
//! - `lift`: one invocation as straight-line statements over its parameters.
//! - `roll`: loops from repetition, operands generalised across iterations.
//! - `emit`: the Lua text.
//! - `structure`: names (Feistel, RC4, TEA, LCG, ...).
//! - `verify`: the replay in a fresh VM.
//!
//! Option `recon` of the run: "on" (default for sandbox runs of scripts up
//! to 1 MB), "off", "deep" (8x the budgets).
pub(crate) mod emit;
pub(crate) mod graph;
pub(crate) mod join;
pub(crate) mod lift;
pub(crate) mod roll;
pub(crate) mod spill;
pub(crate) mod stats;
pub(crate) mod structure;
pub(crate) mod verify;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use mlua::Lua;

use self::emit::{table_literal, val_text, Names};
use self::graph::{Graph, Val, NONE, T_TABLE};
use self::lift::{lift, Index, Lifted, TabOrigin};
use crate::envlog::crypto::ReconAlg;

#[repr(C)]
struct ReconOut {
    w: *const u64,
    n: usize,
    /// traced
    ops: u64,
    cut: u8,
    /// ops that reached the hook (untraced frames: only those it still follows)
    #[allow(dead_code)]
    seen: u64,
    regions: u32,
    rcut: u32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct DeepOut {
    skipped: u64,
    skips: u32,
    retraced: u32,
    windows: u32,
    spilled: u64,
    rolled: u64,
}

type SpillFn = unsafe extern "C" fn(*mut std::ffi::c_void, *const u64, usize);

unsafe extern "C-unwind" {
    fn rove_envlog_recon_deep(state: *mut mlua::ffi::lua_State, spill: SpillFn, ctx: *mut std::ffi::c_void, chunk_words: u64, skip_after: u64, window_ops: u64);
    fn rove_envlog_recon_deep_stats(state: *mut mlua::ffi::lua_State, out: *mut DeepOut);
    fn rove_envlog_recon_config(state: *mut mlua::ffi::lua_State, max_ops: u64, max_words: u64, max_snap: u64, max_str: u64, region_ops: u64);
    fn rove_envlog_recon_take(state: *mut mlua::ffi::lua_State, out: *mut ReconOut);
    fn rove_envlog_recon_free(state: *mut mlua::ffi::lua_State);
}

/// Budgets (normal; deep is 8x, its stream words 4x: they are the memory).
/// OPS / WORDS are the run's (traced ops; a cut stops the trace), REGION one
/// region's (an invocation and what it calls; a cut ends only that region).
const OPS: u64 = 2_000_000;
const WORDS: u64 = 16_000_000;
const REGION: u64 = 1_000_000;
const SNAP: u64 = 1_000_000;
const STR: u64 = 8 << 20;
/// Region-starting invocations traced per closure (C side K_CLOSURE) and the
/// plumbing test's length (PLUMB_OPS): for the notes.
const K_CLOSURE: u32 = 16;
const PLUMB_OPS: u64 = 1 << 16;
const MAX_ALGS: usize = 6;

pub(crate) fn wanted(mode: &str, recon: &str, source_len: usize) -> Option<u64> {
    match recon {
        "off" | "none" | "false" => None,
        "deep" => Some(8),
        _ if mode == "client" => None,
        _ if source_len > 1 << 20 => None,
        _ => Some(1),
    }
}

/// envdeep: trace "deep" with its stream on disk (recon/spill.rs): the run's budgets are disk,
/// not memory (24M traced ops, 2 GiB of raw records, about a tenth of that written), one call
/// still 8M; loops that repeat are skipped in calls past 1M recorded ops (the engine's LSKIP),
/// and the graph is built a window of 3M traced ops at a time (the memory of one window).
const DEEP_OPS: u64 = 12_000_000;
/// Deep's per-call budget when spilled: a window's graph holds its longest call whole (about 90
/// bytes a node, 1-1.5 nodes an op), so this bounds the rebuild's memory (~300 MB).
const DEEP_REGION: u64 = 2_500_000;
/// Deep's rebuild time when spilled (windows past it are counted, not rebuilt).
const DEEP_MS: u64 = 6_000;
const DEEP_WORDS: u64 = 256_000_000;
const DEEP_SKIP_AFTER: u64 = 1_000_000;
const DEEP_WINDOW: u64 = 1_500_000;

thread_local! {
    static DEEP: std::cell::RefCell<Option<Box<spill::DeepSpill>>> = const { std::cell::RefCell::new(None) };
}

/// Starts the trace (after rove_envlog_begin). `dir`: the run's spill directory (deep writes
/// its records there; else the system's temp dir).
pub(crate) fn start(lua: &Lua, mult: u64, dir: Option<std::path::PathBuf>, run: &str) {
    MULT.with(|m| m.set(mult));
    DEEP.with(|d| *d.borrow_mut() = None);
    let sp = if mult > 1 && std::env::var("ROVE_RECON_CLASSIC").is_err() { spill::DeepSpill::open(Some(dir.unwrap_or_else(std::env::temp_dir)), run) } else { None };
    SPILLED.with(|s| s.set(sp.is_some()));
    let (ops, words, region) = budgets(mult);
    unsafe {
        let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_config(state, ops, words, SNAP * mult, STR * mult, region));
    }
    if let Some(sp) = sp {
        let ctx = &*sp as *const spill::DeepSpill as *mut std::ffi::c_void;
        let (skip, win) = deep_knobs();
        unsafe {
            let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_deep(state, spill::on_chunk, ctx, spill::CHUNK_WORDS, skip, win));
        }
        DEEP.with(|d| *d.borrow_mut() = Some(sp));
    }
}

/// (skip after, window ops); ROVE_RECON_DEEP="skip,window" overrides (measurement; 0 = off).
fn deep_knobs() -> (u64, u64) {
    let mut k = (DEEP_SKIP_AFTER, DEEP_WINDOW);
    if let Ok(v) = std::env::var("ROVE_RECON_DEEP") {
        let x: Vec<u64> = v.split(',').filter_map(|s| s.trim().parse().ok()).collect();
        if x.len() == 2 {
            k = (x[0], x[1]);
        }
    }
    k
}

/// (run ops, run words, region ops) for a multiplier; ROVE_RECON_BUDGET="ops,words,region" overrides (measurement).
fn budgets(mult: u64) -> (u64, u64, u64) {
    let wm = if mult > 1 { mult / 2 } else { 1 };
    let mut b = (OPS * mult, WORDS * wm, REGION * mult);
    if mult > 1 && SPILLED.with(|s| s.get()) {
        b = (DEEP_OPS, DEEP_WORDS, DEEP_REGION);
    }
    if let Ok(v) = std::env::var("ROVE_RECON_BUDGET") {
        let x: Vec<u64> = v.split(',').filter_map(|s| s.trim().parse().ok()).collect();
        if x.len() == 3 {
            b = (x[0], x[1], x[2]);
        }
    }
    b
}

/// What the notes need of a graph's cut regions: (function, why, ops).
type Cuts = Vec<(String, u8, u64)>;

fn cut_labels(g: &Graph) -> Cuts {
    g.rcuts.iter().map(|(_f, proto, why, ops)| (proto_label(g, *proto), *why, *ops)).collect()
}

/// The run ends: rebuilds what it can. `names`: closure address -> name.
/// `left`: what is left of the run's time limit; the reconstruction fits in it (at least
/// `MIN_MS`), so a run never ends much past its limit.
/// (algorithms, the note, deep's report lines, a hint: "deep" when a normal trace was cut where deep goes on)
pub(crate) type Finished = (Vec<ReconAlg>, Option<String>, Vec<String>, Option<String>);

pub(crate) fn finish(lua: &Lua, names: &HashMap<usize, String>, secret: &dyn Fn(&[u8]) -> bool, left: Duration) -> Finished {
    let mut out = ReconOut { w: std::ptr::null(), n: 0, ops: 0, cut: 0, seen: 0, regions: 0, rcut: 0 };
    unsafe {
        let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_take(state, &mut out));
    }
    let cnames: HashMap<u64, String> = names.iter().map(|(k, v)| (*k as u64, v.clone())).collect();
    let mult = MULT.with(|m| m.get()).max(1);
    if let Some(sp) = DEEP.with(|d| d.borrow_mut().take()) {
        let mut ds = DeepOut::default();
        unsafe {
            let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_deep_stats(state, &mut ds));
            let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_free(state));
        }
        return finish_spilled(sp, &out, ds, cnames, secret, mult, left);
    }
    if out.w.is_null() || out.n == 0 {
        unsafe {
            let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_free(state));
        }
        return (Vec::new(), None, Vec::new(), None);
    }
    let t0 = Instant::now();
    set_deadline(mult, left);
    let mut g = Graph::new(cnames);
    {
        // Read in place (a copy of the stream doubled the peak memory); freed right after.
        let words: &[u64] = unsafe { std::slice::from_raw_parts(out.w, out.n) };
        stats::dump(words, out.ops, out.cut);
        g.build(words);
    }
    unsafe {
        let _ = lua.exec_raw::<()>((), |state| rove_envlog_recon_free(state));
    }
    stats::graph("built", &g, t0.elapsed().as_millis());
    DROPPED.with(|d| d.set(0));
    LARGE.with(|d| d.borrow_mut().clear());
    let mut algs = reconstruct(&g, secret);
    stats::graph("done", &g, t0.elapsed().as_millis());
    let late = over();
    DEADLINE.with(|d| d.set(None));
    let cuts = cut_labels(&g);
    algs.truncate(MAX_ALGS);
    let note = build_note(&cuts, &out, late, t0, mult);
    // A normal trace cut where deep goes on (a call past its ops, the memory, the run's budget).
    let hint = (mult == 1 && (out.cut != 0 || cuts.iter().any(|c| c.1 != 2))).then(|| "deep".to_string());
    (algs, note, Vec::new(), hint)
}

/// Trace "deep" (envdeep): the stream comes back from disk in chunks. A first pass reads its
/// strings, protos, the regions taken back (their records are dropped) and the windows; then each
/// window is built as a graph of its own, rebuilt, and dropped before the next (the memory of one
/// window, whatever the run traced).
fn finish_spilled(mut sp: Box<spill::DeepSpill>, out: &ReconOut, ds: DeepOut, cnames: HashMap<u64, String>, secret: &dyn Fn(&[u8]) -> bool, mult: u64, left: Duration) -> Finished {
    let t0 = Instant::now();
    sp.finish();
    let (lost, bytes, words, mem_bytes, why_mem) = {
        let s = sp.stats.lock().unwrap();
        (s.lost, s.bytes, s.words, s.mem_bytes, s.error.clone())
    };
    set_deadline(mult, left);
    DROPPED.with(|d| d.set(0));
    LARGE.with(|d| d.borrow_mut().clear());
    CROSS.with(|c| *c.borrow_mut() = Some(Cross::default()));
    // Pass 1, from what the writer thread collected while the script ran.
    let mut g0 = Graph::new(HashMap::new());
    let mut side = std::mem::take(&mut sp.side);
    g0.prepass(&side.dict);
    // serial -> its records are dropped (its region was taken back). By index, not hashed: it is
    // read for every record of the trace (tens of millions), and SipHash there cost seconds.
    let rolled: HashSet<u32> = side.rolled.iter().copied().collect();
    let mut drop_serial: Vec<bool> = Vec::new();
    if !rolled.is_empty() {
        let max = side.enters.iter().map(|(s, _)| *s as usize).max().unwrap_or(0);
        let mut root_of: Vec<u32> = vec![0; max + 1];
        drop_serial = vec![false; max + 1];
        for (serial, parent) in &side.enters {
            let p = *parent as usize;
            let root = if *parent == 0 { *serial } else { root_of.get(p).copied().filter(|r| *r != 0).unwrap_or(*parent) };
            root_of[*serial as usize] = root;
            drop_serial[*serial as usize] = rolled.contains(&root);
        }
    }
    let nwin = side.windows + 1;
    let side_cuts = std::mem::take(&mut side.rcuts);
    drop(side);
    if std::env::var("ROVE_RECON_DEBUG").is_ok() {
        eprintln!("recon: deep pass 1 {} ms: {} words, {} regions taken back, {nwin} windows", t0.elapsed().as_millis(), words, rolled.len());
    }
    // Pass 2, a window at a time.
    let mut algs: Vec<ReconAlg> = Vec::new();
    let mut cuts: Cuts = Vec::new();
    let mut built = 0u32;
    let mut peak_nodes = 0usize;
    let mut late_windows = 0u32;
    let mut g = Graph::new(cnames.clone());
    g.strs = std::mem::take(&mut g0.strs);
    g.protos = std::mem::take(&mut g0.protos);
    // (the cuts of every window, from the writer thread's scan: windows past the time are not read)
    cuts.extend(side_cuts.iter().map(|(proto, why, ops)| (proto_label(&g, *proto), *why, *ops)));
    let mut seen_windows = 0u32;
    let mut run_window = |g: &mut Graph, algs: &mut Vec<ReconAlg>, _cuts: &mut Cuts| {
        peak_nodes = peak_nodes.max(g.nodes.len());
        if g.frames.is_empty() {
            return;
        }
        if over() {
            late_windows += 1;
            return;
        }
        built += 1;
        let tw = Instant::now();
        let got = reconstruct(g, secret);
        slow(&format!("deep window {built} ({} nodes)", g.nodes.len()), tw);
        for a in got {
            match algs.iter_mut().find(|x| x.name == a.name) {
                Some(x) => {
                    if x.status != "verified" && a.status == "verified" {
                        *x = a;
                    }
                }
                None => algs.push(a),
            }
        }
    };
    let mut buf: Vec<u64> = Vec::new();
    // ROVE_RECON_DUMP=<file>: the raw stream as read back (measurement, as stats.rs for a normal trace).
    let mut dump = std::env::var("ROVE_RECON_DUMP").ok().and_then(|p| std::fs::File::create(p).ok());
    if let Some(rd) = sp.reader() {
        for ch in rd {
            if let Some(f) = dump.as_mut() {
                use std::io::Write;
                let b = unsafe { std::slice::from_raw_parts(ch.as_ptr() as *const u8, ch.len() * 8) };
                let _ = f.write_all(b);
            }
            if over() {
                break; // (the windows not read yet are counted below)
            }
            // The records of the regions taken back out (logical rollback) are dropped.
            let ch = if rolled.is_empty() {
                ch
            } else {
                buf.clear();
                let mut i = 0usize;
                while i < ch.len() {
                    let Some(n) = spill::rec_len(&ch, i) else { break };
                    let drop = spill::rec_serial(&ch, i).is_some_and(|s| drop_serial.get(s as usize).copied().unwrap_or(false));
                    if !drop {
                        buf.extend_from_slice(&ch[i..(i + n).min(ch.len())]);
                    }
                    i += n;
                }
                std::mem::take(&mut buf)
            };
            let mut start = 0usize;
            let mut i = 0usize;
            while i < ch.len() {
                let Some(n) = spill::rec_len(&ch, i) else { break };
                if (ch[i] & 0xff) as u8 == 17 {
                    g.feed(&ch[start..i]);
                    seen_windows += 1;
                    run_window(&mut g, &mut algs, &mut cuts);
                    let mut ng = Graph::new(cnames.clone());
                    ng.strs = std::mem::take(&mut g.strs);
                    ng.protos = std::mem::take(&mut g.protos);
                    g = ng;
                    start = i + n;
                }
                i += n;
            }
            if start < ch.len() {
                g.feed(&ch[start..]);
            }
            buf = ch;
        }
    }
    seen_windows += 1;
    run_window(&mut g, &mut algs, &mut cuts);
    late_windows += nwin.saturating_sub(seen_windows);
    let late = over() || late_windows > 0;
    DEADLINE.with(|d| d.set(None));
    CROSS.with(|c| *c.borrow_mut() = None);
    sp.remove();
    drop(sp);
    // Verified first, then in the order found.
    algs.sort_by_key(|a| if a.status == "verified" { 0 } else { 1 });
    algs.truncate(MAX_ALGS);
    let mut rep: Vec<String> = Vec::new();
    let folded = if ds.skips > 0 { format!(", plus {} ops run in {} loop(s) that repeated themselves (followed, not recorded: folded)", thousands(ds.skipped), thousands(ds.skips as u64)) } else { String::new() };
    let hwm = peak_rss_mb().map(|m| format!(" The worker's peak memory so far: {m} MB.")).unwrap_or_default();
    rep.push(format!("Reconstruction (trace deep): {} ops recorded in {} call(s){folded}.{hwm}", thousands(out.ops), thousands(out.regions as u64)));
    rep.push(format!(
        "  records: {} MB {} ({} MB before compression), rebuilt as {} window(s) of at most {} nodes in {:.1} s{}",
        (bytes + (1 << 19)) >> 20,
        if mem_bytes == 0 { "on disk" } else if mem_bytes >= bytes { "compressed, in memory" } else { "compressed, on disk and in memory" },
        (words * 8 + (1 << 19)) >> 20,
        nwin,
        thousands(peak_nodes as u64),
        t0.elapsed().as_secs_f64(),
        if late_windows > 0 { format!("; {late_windows} window(s) not rebuilt: the reconstruction's time ran out") } else { String::new() }
    ));
    let verified: Vec<String> = algs.iter().filter(|a| a.status == "verified").map(|a| a.name.clone()).collect();
    let partial: Vec<String> = algs.iter().filter(|a| a.status != "verified").map(|a| a.name.clone()).collect();
    rep.push(format!(
        "  rebuilt: {}",
        match (verified.is_empty(), partial.is_empty()) {
            (true, true) => "nothing".to_string(),
            (false, true) => format!("{} (verified)", verified.join(", ")),
            (true, false) => format!("{} (partial)", partial.join(", ")),
            (false, false) => format!("{} (verified); {} (partial)", verified.join(", "), partial.join(", ")),
        }
    ));
    let mut why: Vec<String> = Vec::new();
    let big = cuts.iter().filter(|c| c.1 == 1).count();
    if big > 0 {
        why.push(format!("{big} call(s) ran past the {} ops one call may record", thousands(budgets(mult).2)));
    }
    let fold = cuts.iter().filter(|c| c.1 == 5).count();
    if fold > 0 {
        why.push(format!("{fold} call(s) stopped in a loop that ran on for millions of ops after it was folded"));
    }
    let plumb = cuts.iter().filter(|c| c.1 == 2).count();
    if plumb > 0 {
        why.push(format!("{plumb} call(s) did no arithmetic (plumbing)"));
    }
    let large = LARGE.with(|l| l.borrow().len());
    if large > 0 {
        why.push(format!("{large} function(s) too large to write out"));
    }
    let dropped = DROPPED.with(|d| d.get());
    if dropped > 0 {
        why.push(format!("{dropped} function(s) named no algorithm and did not reproduce"));
    }
    if !why.is_empty() {
        rep.push(format!("  not rebuilt: {} (details below)", why.join("; ")));
    }
    if ds.retraced > 0 {
        rep.push(format!("  traced again: {} later call(s) of functions whose first call was cut", ds.retraced));
    }
    let why_mem = why_mem.unwrap_or_else(|| "the disk was not used".into());
    if lost {
        rep.push(format!("  the end of the trace is missing: records past {} MB (compressed) were not kept ({why_mem})", bytes >> 20));
    } else if mem_bytes > 0 {
        rep.push(format!("  {} MB of the records were kept in memory, not on disk ({why_mem})", (mem_bytes + (1 << 19)) >> 20));
    }
    let note = build_note(&cuts, out, late, t0, mult);
    (algs, note, rep, None)
}

/// The process's peak resident memory (VmHWM), in MB (Linux).
fn peak_rss_mb() -> Option<u64> {
    let st = std::fs::read_to_string("/proc/self/status").ok()?;
    let l = st.lines().find(|l| l.starts_with("VmHWM:"))?;
    Some(l.split_whitespace().nth(1)?.parse::<u64>().ok()? >> 10)
}

/// The note under the section: what was not rebuilt and why (and deep's report first).
fn build_note(cuts: &Cuts, out: &ReconOut, late: bool, t0: Instant, mult: u64) -> Option<String> {
    let dropped = DROPPED.with(|d| d.get());
    let (run_ops, run_words, region_ops) = budgets(mult);
    let spilled = mult > 1 && SPILLED.with(|s| s.get());
    let deep = if mult > 1 { String::new() } else { " (rerun with trace \"deep\": 2.5x per call, loops folded, cut calls traced again)".to_string() };
    let mut parts: Vec<String> = Vec::new();
    let squeezed = SQUEEZED.with(|q| q.get());
    if late {
        parts.push(format!(
            "its time ran out ({} ms{}; the run's other logging is complete): what is shown was rebuilt in time",
            t0.elapsed().as_millis(),
            if squeezed { ", what was left of the run's time limit" } else { "" }
        ));
    }
    // Functions whose own trace stopped (the rest of the run was still traced).
    let mut big: Vec<(String, u32, u64)> = Vec::new(); // (name, calls, most ops)
    let mut full: Vec<(String, u32, u64)> = Vec::new();
    let mut half: Vec<(String, u32, u64)> = Vec::new();
    let mut plumb = 0u32;
    let mut folded: Vec<(String, u32, u64)> = Vec::new();
    for (n, why, ops) in cuts {
        if *why == 2 {
            plumb += 1;
            continue;
        }
        let list = match *why {
            3 => &mut full,
            4 => &mut half,
            5 => &mut folded,
            _ => &mut big,
        };
        match list.iter_mut().find(|b| b.0 == *n) {
            Some(b) => {
                b.1 += 1;
                b.2 = b.2.max(*ops);
            }
            None => list.push((n.clone(), 1, *ops)),
        }
    }
    let again = if spilled { "; a function cut is traced again on its 2nd, 4th, 8th and 16th later call" } else { "" };
    if !big.is_empty() {
        let shown: Vec<String> = big
            .iter()
            .take(6)
            .map(|(n, c, _)| if *c > 1 { format!("{n} ({c} calls)") } else { n.clone() })
            .collect();
        let more = if big.len() > 6 { format!(" and {} more", big.len() - 6) } else { String::new() };
        parts.push(format!(
            "not rebuilt in full, a call ran past the {} ops one call may trace{deep}: {}{more}; what they called after that was traced on its own{again}",
            thousands(region_ops),
            shown.join(", ")
        ));
    }
    if !folded.is_empty() {
        let shown: Vec<String> = folded.iter().take(6).map(|(n, c, _)| if *c > 1 { format!("{n} ({c} calls)") } else { n.clone() }).collect();
        let more = if folded.len() > 6 { format!(" and {} more", folded.len() - 6) } else { String::new() };
        parts.push(format!(
            "not rebuilt in full, a loop that repeated itself ran on for millions of ops after it was folded (followed, not recorded), so its call was stopped: {}{more}; what they called after that was traced on its own{again}",
            shown.join(", ")
        ));
    }
    let mem = if spilled { format!("the trace's records ({} MB before compression, on disk)", run_words * 8 >> 20) } else { format!("the trace's memory ({} MB)", run_words * 8 >> 20) };
    if !half.is_empty() {
        let shown: Vec<String> = half.iter().take(6).map(|(n, _, o)| format!("{n} (at {} ops)", thousands(*o))).collect();
        let more = if half.len() > 6 { format!(" and {} more", half.len() - 6) } else { String::new() };
        let what = if spilled { "the trace's records" } else { "the trace's free memory" };
        parts.push(format!(
            "not rebuilt in full, a call was stopped because the trace's records (its own and those of calls that ran beside it) grew by a quarter of {what} ({} MB in all) while it was open{deep}: {}{more}; what ran after it was traced on its own",
            run_words * 8 >> 20,
            shown.join(", ")
        ));
    }
    if !full.is_empty() {
        let shown: Vec<String> = full.iter().take(6).map(|(n, _, o)| format!("{n} (at {} ops)", thousands(*o))).collect();
        let more = if full.len() > 6 { format!(" and {} more", full.len() - 6) } else { String::new() };
        parts.push(format!("not rebuilt, {mem} was full while they ran{deep}: {}{more}", shown.join(", ")));
    }
    if plumb > 0 {
        parts.push(format!("{plumb} call(s) not traced past their first {} ops: no arithmetic there (tables, UI, plumbing)", thousands(PLUMB_OPS)));
    }
    LARGE.with(|l| {
        let l = l.borrow();
        if !l.is_empty() {
            let shown: Vec<String> = l.iter().take(6).map(|(n, s)| format!("{n} ({} statements)", thousands(*s as u64))).collect();
            parts.push(format!("not rebuilt, too large to write out (over {} statements: an interpreter or a recursion written out): {}", thousands(MAX_STMTS as u64), shown.join(", ")));
        }
    });
    if out.cut != 0 {
        let what = if spilled { format!("{} ops, {} MB of records", thousands(run_ops), run_words * 8 >> 20) } else { format!("its memory: {} ops, {} MB of records", thousands(run_ops), run_words * 8 >> 20) };
        parts.push(format!("the run's trace budget ({what}) ran out after {} traced ops{deep}: functions first called later were not traced", thousands(out.ops)));
    }
    let mut note = if parts.is_empty() {
        None
    } else {
        Some(format!("reconstruction ({} ms; {} ops traced in {} call(s), the first {K_CLOSURE} of each function and what they called): {}", t0.elapsed().as_millis(), thousands(out.ops), thousands(out.regions as u64), parts.join("; ")))
    };
    if dropped > 0 {
        let more = format!("{dropped} more function(s) computed on their inputs but are not shown: no known algorithm, and branches the trace saw only one way (or no recorded call reproduced)");
        note = Some(match note {
            Some(n) => format!("{n}; {more}"),
            None => format!("reconstruction: {more}"),
        });
    }
    note
}

/// Lifted statements past which a function is not rebuilt (see rebuild).
const MAX_STMTS: usize = 12_000;
/// A root whose scoring lift (helpers inline) is this many times MAX_STMTS is not rebuilt: calls
/// to helpers shorten a body, but not by this much (the corpus' largest cipher: about 4,000
/// statements inline).
const SCORED_SLACK: usize = 4;

/// "12,345"
fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}

/// A frame's function as the notes name it.
fn frame_label(g: &Graph, f: u32) -> String {
    proto_label(g, g.frames.get(f as usize).map(|x| x.proto).unwrap_or(0))
}

/// (proto 1 is the first one the trace saw: the script's main chunk)
fn proto_label(g: &Graph, proto: u32) -> String {
    let p = g.protos.get(&proto);
    match (p.and_then(|p| p.name.clone()), p.map(|p| p.line)) {
        (None, _) if proto == 1 => "the script's main chunk".to_string(),
        (Some(n), Some(l)) if l > 0 => format!("{n} (L{l})"),
        (Some(n), _) => n,
        (None, Some(l)) if l > 0 => format!("the function at L{l}"),
        _ => "a function".to_string(),
    }
}

thread_local! {
    /// Candidates not rebuilt for their size: (name, statements).
    static LARGE: std::cell::RefCell<Vec<(String, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
    static DROPPED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static MULT: std::cell::Cell<u64> = const { std::cell::Cell::new(1) };
    static SPILLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DEADLINE: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
}

/// The reconstruction's time is up (ROVE_RECON_MS, default 2500 ms of wall time for all of it; deep 8x).
pub(crate) fn over() -> bool {
    DEADLINE.with(|d| d.get().is_some_and(|t| Instant::now() > t))
}

/// Time left for the reconstruction (a check gets at least 100 ms, at most 1.5 s).
fn remaining() -> Duration {
    DEADLINE.with(|d| d.get().map(|t| t.saturating_duration_since(Instant::now())).unwrap_or(Duration::from_millis(1500)))
        .clamp(Duration::from_millis(100), Duration::from_millis(1500))
}

/// The least time the reconstruction gets when the run's limit is (nearly) used up.
const MIN_MS: u64 = 300;

/// Sets the deadline: ROVE_RECON_MS or the mode's default, within `left` of the run's time (at
/// least MIN_MS). True when `left` made it shorter (the note says so: SQUEEZED).
pub(super) fn set_deadline(mult: u64, left: Duration) -> bool {
    let dflt = if mult > 1 && SPILLED.with(|s| s.get()) { DEEP_MS } else { 2500 * mult };
    let want: u64 = std::env::var("ROVE_RECON_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(dflt);
    let cap = (left.as_millis() as u64).max(MIN_MS);
    let ms = want.min(cap);
    DEADLINE.with(|d| d.set(Some(Instant::now() + Duration::from_millis(ms))));
    SQUEEZED.with(|q| q.set(ms < want));
    ms < want
}

thread_local! {
    /// The last deadline was cut to what was left of the run's time limit.
    static SQUEEZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct Cand {
    frame: u32,
    score: u32,
    size: u32,
    /// Statements of its scoring lift (no helpers: their bodies written inline).
    stmts: u32,
}

/// ROVE_RECON_DEBUG: a step that took 20 ms or more (where the reconstruction's time goes).
fn slow(what: &str, t: Instant) {
    let ms = t.elapsed().as_millis();
    if ms >= 20 && std::env::var("ROVE_RECON_DEBUG").is_ok() {
        eprintln!("recon: {what} took {ms} ms");
    }
}

/// Records a candidate not rebuilt for its size (named in the log's note).
fn too_large(g: &Graph, root: u32, stmts: usize) {
    let n = frame_label(g, root);
    LARGE.with(|l| {
        let mut l = l.borrow_mut();
        if !l.iter().any(|x| x.0 == n) {
            l.push((n, stmts));
        }
    });
}

/// envdeep: what the windows of a deep trace share (proto ids are the run's): scoring lifts per
/// function, functions already rebuilt verified, and the too-large memo.
#[derive(Default)]
struct Cross {
    /// By closure address (an interpreter VM's virtual functions are closures of one proto).
    scored: HashMap<u64, u32>,
    verified: HashSet<u64>,
    large: HashMap<u32, u32>,
}

thread_local! {
    static CROSS: std::cell::RefCell<Option<Cross>> = const { std::cell::RefCell::new(None) };
}

/// Scoring lifts of one function in all of a deep trace's windows.
const CROSS_SCORED: u32 = 16;

/// envdeep: the reconstruction's deep-only work (descend-on-reject, the too-large memo, the
/// vmflow retry): trace "deep" only, so a normal trace's reconstruction costs what it did (on the
/// owner's OB test they took its 1.0 s to the full 2.5 s).
fn deep_rebuild() -> bool {
    MULT.with(|m| m.get()) > 1
}

/// Scoring state shared by the first pass and the descents (envdeep).
struct Scoring {
    per_closure: HashMap<u32, u32>,
    /// Frames scored already (a descent does not lift them again).
    seen: HashSet<u32>,
    /// proto -> the smallest size (nodes) at which a frame of it scored too large to write out:
    /// its other frames of at least half that size are not lifted for their score (memo).
    large: HashMap<u32, u32>,
    work: u64,
}

/// Lifts frames for their score; the candidates. `inside`: skip a frame below one that already
/// qualified (the first pass: roots are the outermost candidates). A frame whose scoring lift is
/// far past the limit (too large to write out even with helpers) is no candidate and does not
/// hide the frames inside it: they are scored on their own (descend-on-reject: an interpreter's
/// outermost frame is too large, the virtual functions it ran are not).
fn score_frames(g: &Graph, ix: &Index, frames: &mut dyn Iterator<Item = u32>, inside: bool, sc: &mut Scoring, none: &HashMap<u32, u32>) -> Vec<Cand> {
    let dbg = std::env::var("ROVE_RECON_DEBUG").is_ok();
    let mut cands: Vec<Cand> = Vec::new();
    let mut qual: HashSet<u32> = HashSet::new();
    for fi in frames {
        if over() {
            break;
        }
        let f = &g.frames[fi as usize];
        if f.params.is_empty() && f.varargs.is_empty() {
            continue;
        }
        if f.first == NONE || f.last == NONE || f.last - f.first < 8 || f.rets.is_none() {
            if dbg {
                eprintln!("recon: frame {fi} {:?} skipped: first {} last {} rets {}", fn_name(g, fi), f.first, f.last, f.rets.is_some());
            }
            continue;
        }
        // Inside a frame that already qualified: it can only be covered by that root (the
        // roots are the outermost candidates), so it is not lifted for its score (a
        // recursive loader lifted its whole subtree once per level).
        if inside {
            let mut p = f.parent;
            let mut d = 0;
            let mut hidden = false;
            while p != NONE && d < 256 {
                if qual.contains(&p) {
                    hidden = true;
                    break;
                }
                p = g.frames[p as usize].parent;
                d += 1;
            }
            if hidden {
                continue;
            }
        }
        if !sc.seen.insert(fi) {
            continue;
        }
        // A deep trace's later windows: a function rebuilt and checked already, or scored often
        // enough, is not lifted again.
        let skip = CROSS.with(|c| {
            let mut c = c.borrow_mut();
            let Some(c) = c.as_mut() else { return false };
            let Some(cl) = g.obj_ptr(f.closure) else { return false };
            if c.verified.contains(&cl) {
                return true;
            }
            let n = c.scored.entry(cl).or_insert(0);
            *n += 1;
            *n > CROSS_SCORED
        });
        if skip {
            continue;
        }
        let size = f.last - f.first;
        if let Some(&s) = sc.large.get(&f.proto) {
            if size >= s / 2 {
                if dbg {
                    eprintln!("recon: frame {fi} size {size}: its function scored too large at {s}, not lifted again");
                }
                continue;
            }
        }
        let k = sc.per_closure.entry(f.closure).or_insert(0);
        if *k >= 8 {
            continue;
        }
        *k += 1;
        sc.work += size as u64;
        if sc.work > 40_000_000 {
            break;
        }
        let tl = Instant::now();
        let lfo = lift(g, ix, fi, none, 4_000_000);
        if dbg {
            eprintln!("recon: lift frame {fi} took {} ms", tl.elapsed().as_millis());
        }
        let Some(lf) = lfo else {
            if dbg {
                eprintln!("recon: frame {fi} {:?} size {size}: no lift", fn_name(g, fi));
            }
            continue;
        };
        let useful = lf.outputs.iter().any(|o| !matches!(o, lift::Ex::Lit(_))) || !lf.inplace.is_empty() || !lf.states.is_empty();
        if dbg {
            eprintln!("recon: frame {fi} {:?} size {size}: score {} useful {useful} stmts {} outputs {:?} opaque {:?}", fn_name(g, fi), lf.score, lf.stmts.len(), lf.outputs, lf.opaque);
        }
        if lf.score >= 8 && useful {
            if lf.stmts.len() > MAX_STMTS * SCORED_SLACK && deep_rebuild() {
                // Hopeless as one function: named in the note, and what ran inside it is scored.
                too_large(g, fi, lf.stmts.len());
                let e = sc.large.entry(f.proto).or_insert(u32::MAX);
                *e = (*e).min(size);
                continue;
            }
            cands.push(Cand { frame: fi, score: lf.score, size, stmts: lf.stmts.len() as u32 });
            qual.insert(fi);
        }
    }
    cands
}

/// The outermost candidates, one entry per closure (its invocations in order), best first.
fn pick_roots(g: &Graph, ix: &Index, cands: &mut [Cand]) -> Vec<(u32, Vec<u32>, u32)> {
    cands.sort_by(|a, b| b.size.cmp(&a.size).then(a.frame.cmp(&b.frame)));
    let mut roots: Vec<u32> = Vec::new();
    let mut root_set: HashSet<u32> = HashSet::new();
    let mut covered: HashSet<u32> = HashSet::new();
    let mut by_closure: Vec<(u32, Vec<u32>, u32)> = Vec::new();
    for c in cands.iter() {
        if covered.contains(&c.frame) {
            continue;
        }
        // Inside an accepted root?
        let mut p = g.frames[c.frame as usize].parent;
        let mut inside = false;
        while p != NONE {
            if covered.contains(&p) && root_set.contains(&p) {
                inside = true;
                break;
            }
            p = g.frames[p as usize].parent;
        }
        if inside {
            continue;
        }
        roots.push(c.frame);
        root_set.insert(c.frame);
        // Mark its subtree.
        let mut stack = vec![c.frame];
        while let Some(f) = stack.pop() {
            covered.insert(f);
            stack.extend(ix.children[f as usize].iter().copied());
        }
        let cl = g.frames[c.frame as usize].closure;
        match by_closure.iter_mut().find(|x| x.0 == cl) {
            Some(e) => {
                e.1.push(c.frame);
                e.2 = e.2.max(c.score);
            }
            None => by_closure.push((cl, vec![c.frame], c.score)),
        }
    }
    for e in by_closure.iter_mut() {
        e.1.sort();
    }
    by_closure.sort_by(|a, b| b.2.cmp(&a.2));
    by_closure
}

/// Every algorithm root in the graph, rebuilt and checked.
pub(crate) fn reconstruct(g: &Graph, secret: &dyn Fn(&[u8]) -> bool) -> Vec<ReconAlg> {
    let t0 = Instant::now();
    let ix = Index::new(g);
    slow("index", t0);
    let t0 = Instant::now();
    let none: HashMap<u32, u32> = HashMap::new();
    let dbg = std::env::var("ROVE_RECON_DEBUG").is_ok();
    // Candidates: frames with parameters whose data feeds crypto-ish ops.
    let large = CROSS.with(|c| c.borrow().as_ref().map(|c| c.large.clone()).unwrap_or_default());
    let mut sc = Scoring { per_closure: HashMap::new(), seen: HashSet::new(), large, work: 0 };
    let mut cands = score_frames(g, &ix, &mut (0..g.frames.len() as u32), true, &mut sc, &none);
    slow("scoring", t0);
    let by_closure = pick_roots(g, &ix, &mut cands);
    let mut algs = Vec::new();
    // (closure, first frame) tried: a descent may bring the same closure again with other frames
    // (a recursive interpreter: each level is a frame of the same function).
    let mut done: HashSet<(u32, u32)> = HashSet::new();
    // The scoring lift's size per root frame: a root far past the limit is not rebuilt at all
    // (its helper search and twelve more lifts took seconds, past the time limit, on Luraph's
    // and Prometheus' loaders, only for the result to be rejected as too large).
    let mut scored: HashMap<u32, u32> = cands.iter().map(|c| (c.frame, c.stmts)).collect();
    let mut queue: std::collections::VecDeque<(u32, Vec<u32>)> = by_closure.iter().take(MAX_ALGS).map(|(c, f, _)| (*c, f.clone())).collect();
    // Roots still waiting past the first MAX_ALGS (a descent may free their places).
    let mut spare: std::collections::VecDeque<(u32, Vec<u32>)> = by_closure.iter().skip(MAX_ALGS).map(|(c, f, _)| (*c, f.clone())).collect();
    let mut descents = 0u32;
    // A root not kept: the frames inside its calls are scored on their own and their outermost
    // candidates queued (the "inside a frame that qualified" rule hid them).
    let mut descend = |frames: &[u32], queue: &mut std::collections::VecDeque<(u32, Vec<u32>)>, scored: &mut HashMap<u32, u32>, sc: &mut Scoring, done: &HashSet<(u32, u32)>| {
        if descents >= 64 || over() || !deep_rebuild() {
            return;
        }
        descents += 1;
        let mut inner: Vec<u32> = Vec::new();
        for f in frames.iter().take(8) {
            for x in subtree(&ix, *f) {
                if x != *f {
                    inner.push(x);
                }
            }
        }
        inner.sort();
        inner.dedup();
        let mut c2 = score_frames(g, &ix, &mut inner.into_iter(), true, sc, &none);
        for c in &c2 {
            scored.insert(c.frame, c.stmts);
        }
        let r2 = pick_roots(g, &ix, &mut c2);
        if dbg {
            eprintln!("recon: descent below frame {}: {} candidate root(s)", frames.first().copied().unwrap_or(0), r2.len());
        }
        for (c, f, _) in r2.into_iter().rev() {
            if !f.is_empty() && !done.contains(&(c, f[0])) {
                queue.push_front((c, f));
            }
        }
    };
    while algs.len() < MAX_ALGS && !over() {
        // (the roots past the first MAX_ALGS: deep only, a normal trace rebuilds what it did)
        let Some((cl, frames)) = queue.pop_front().or_else(|| if deep_rebuild() { spare.pop_front() } else { None }) else { break };
        // (a normal trace: once per closure, as before envdeep)
        if frames.is_empty() || !done.insert((cl, if deep_rebuild() { frames[0] } else { u32::MAX })) {
            continue;
        }
        // Memo: its function was too large to write out at a size this one nearly has (a
        // recursive interpreter, level after level): not rebuilt again, what ran inside it is.
        {
            let f0 = &g.frames[frames[0] as usize];
            let size = f0.last.saturating_sub(f0.first);
            if deep_rebuild() && sc.large.get(&f0.proto).is_some_and(|&s| size >= s / 2) {
                if dbg {
                    eprintln!("recon: frame {} of a function too large before: not rebuilt, descending", frames[0]);
                }
                descend(&frames, &mut queue, &mut scored, &mut sc, &done);
                continue;
            }
        }
        let large0 = LARGE.with(|l| l.borrow().len());
        if let Some(&n) = frames.first().and_then(|f| scored.get(f)) {
            if n as usize > MAX_STMTS * SCORED_SLACK {
                if dbg {
                    eprintln!("recon: frame {} scored at {n} statements, over {}: not rebuilt", frames[0], MAX_STMTS * SCORED_SLACK);
                }
                too_large(g, frames[0], n as usize);
                let f0 = &g.frames[frames[0] as usize];
                let e = sc.large.entry(f0.proto).or_insert(u32::MAX);
                *e = (*e).min(f0.last.saturating_sub(f0.first));
                descend(&frames, &mut queue, &mut scored, &mut sc, &done);
                continue;
            }
        }
        let tr = Instant::now();
        let mut rb = rebuild(g, &ix, cl, &frames, secret);
        slow(&format!("rebuild of frame {}", frames[0]), tr);
        // envdeep vmflow: partial on branches: once more with tables never written as constants
        // (lift.rs VMFLOW); kept only when that is checked, or names what the first did not.
        if let Some((a, _)) = &rb {
            if deep_rebuild() && a.status != "verified" && a.notes.iter().any(|n| n.contains("a branch on the data")) && !over() {
                lift::set_vmflow(true);
                let rb2 = rebuild(g, &ix, cl, &frames, secret);
                lift::set_vmflow(false);
                let named = |a: &ReconAlg| a.structure.iter().any(|x| !x.starts_with("no known algorithm") && !x.starts_with("loop:") && !x.starts_with("state:"));
                if let Some((a2, h2)) = rb2 {
                    if dbg {
                        eprintln!("recon: vmflow retry of frame {}: {} (was {})", frames[0], a2.status, a.status);
                    }
                    if a2.status == "verified" || (named(&a2) && !named(a)) {
                        rb = Some((a2, h2));
                    }
                }
            }
        }
        match rb {
            Some((a, helpers)) => {
                // Partial: its helpers, verified on their own, come next (TEA inside a padding wrapper).
                if a.status != "verified" {
                    for (hc, hf, score) in helpers {
                        if score >= 8 && !done.iter().any(|d| d.0 == hc) {
                            queue.push_front((hc, hf));
                        }
                    }
                }
                // Partial, named nothing, and nothing reproduced or several branches unseen: an
                // obfuscator's own machinery more likely than an algorithm; counted, not shown.
                // "state:" (a table changed in place, state kept between calls) names no algorithm: a
                // Prometheus VM's interpreter has it too, and came out as a 34,000-line unchecked block.
                let named = a.structure.iter().any(|x| !x.starts_with("no known algorithm") && !x.starts_with("loop:") && !x.starts_with("state:"));
                let branches = a.notes.iter().filter(|n| n.contains("a branch on the data")).count();
                if a.status != "verified" && !named && (a.matched == 0 || branches >= 2) {
                    DROPPED.with(|d| d.set(d.get() + 1));
                    descend(&frames, &mut queue, &mut scored, &mut sc, &done);
                    continue;
                }
                if a.status == "verified" {
                    if let Some(p) = g.obj_ptr(g.frames[frames[0] as usize].closure) {
                        CROSS.with(|c| {
                            if let Some(c) = c.borrow_mut().as_mut() {
                                c.verified.insert(p);
                            }
                        });
                    }
                }
                algs.push(a);
            }
            // Not rebuilt (too large with its helpers, no lift): what ran inside it may be.
            None => {
                if LARGE.with(|l| l.borrow().len()) > large0 || lift_too_large(g, frames[0]) {
                    let f0 = &g.frames[frames[0] as usize];
                    let e = sc.large.entry(f0.proto).or_insert(u32::MAX);
                    *e = (*e).min(f0.last.saturating_sub(f0.first));
                }
                descend(&frames, &mut queue, &mut scored, &mut sc, &done)
            }
        }
    }
    CROSS.with(|c| {
        if let Some(c) = c.borrow_mut().as_mut() {
            c.large = std::mem::take(&mut sc.large);
        }
    });
    algs
}

/// Was `frame` named too large to write out (LARGE holds its label)?
fn lift_too_large(g: &Graph, frame: u32) -> bool {
    let n = frame_label(g, frame);
    LARGE.with(|l| l.borrow().iter().any(|x| x.0 == n))
}

/// A function's name: its debug name, else what it is.
fn fn_name(g: &Graph, frame: u32) -> Option<String> {
    g.proto_of_frame(frame).and_then(|p| p.name.clone())
}

struct Helper {
    closure: u32,
    lf: Lifted,
    /// Calls that went other ways at its branches (`join`), `lf` first.
    variants: Vec<Lifted>,
    name: String,
    frames: Vec<u32>,
}

/// A function whose one-way branches `join` may put together: a few, none inside a while loop
/// (an interpreter's dispatch branches at every op; join only rebuilds top-level if/else).
fn joinable(lf: &Lifted) -> bool {
    let mut sites: Vec<(u32, u32)> = Vec::new();
    for s in &lf.stmts {
        if s.k == lift::SK::Guard && s.aux != 2 {
            if s.wloop {
                return false;
            }
            if !sites.contains(&(s.proto, s.pc)) {
                sites.push((s.proto, s.pc));
                if sites.len() > 4 {
                    return false;
                }
            }
        }
    }
    true
}

/// Calls (of `all`, not in `have`) that took one of the function's own branches a way none of
/// `have` did, up to `max`: the other arms for `join`.
fn other_ways(g: &Graph, all: &[u32], have: &[u32], max: usize) -> Vec<u32> {
    let own = |f: u32| -> Vec<(u32, u32)> {
        let fr = &g.frames[f as usize];
        if fr.first == NONE || fr.last == NONE || fr.unwound {
            return Vec::new();
        }
        (fr.first..=fr.last).filter_map(|n| g.nodes.get(n as usize)).filter(|nd| nd.kind == graph::K::Guard && nd.frame == f && nd.x != 2).map(|nd| (nd.pc, nd.x)).collect()
    };
    let mut seen: HashSet<(u32, u32)> = have.iter().flat_map(|f| own(*f)).collect();
    let pcs: HashSet<u32> = seen.iter().map(|x| x.0).collect();
    let mut out = Vec::new();
    let mut work = 0u64;
    for &f in all {
        if out.len() >= max || work > 4_000_000 {
            break;
        }
        if have.contains(&f) {
            continue;
        }
        let fr = &g.frames[f as usize];
        work += fr.last.saturating_sub(fr.first) as u64;
        let pairs = own(f);
        if pairs.iter().any(|p| pcs.contains(&p.0) && !seen.contains(p)) {
            seen.extend(pairs);
            out.push(f);
        }
    }
    out
}

/// Writes a function from the variants of its calls: one text (`join`) when they differ only
/// at top-level branches, else the first's (and false).
fn write_merged(g: &Graph, lfs: &[Lifted], nm: &mut Names, name: &str) -> (emit::FnText, roll::Rolled, Lifted, bool) {
    let nm0 = nm.clone();
    let (t0, rl0, lf0) = write_fn(g, &lfs[0], nm, name);
    if lfs.len() < 2 || t0.guards.is_empty() {
        return (t0, rl0, lf0, lfs.len() < 2);
    }
    let mut texts = vec![t0.clone()];
    let mut all = nm.clone();
    // One call per way through its branches (the same ways give the same text, or a text join cannot fix).
    let ways = |l: &Lifted| -> Vec<(u32, u32, u32)> {
        let mut v: Vec<(u32, u32, u32)> = l.stmts.iter().filter(|s| s.k == lift::SK::Guard && s.aux != 2).map(|s| (s.proto, s.pc, s.aux)).collect();
        v.sort();
        v.dedup();
        v
    };
    let mut seen = vec![ways(&lfs[0])];
    for lf in &lfs[1..] {
        let w = ways(lf);
        if seen.contains(&w) || seen.len() >= 8 || over() {
            continue;
        }
        seen.push(w);
        let mut ni = nm0.clone();
        let (t, _, _) = write_fn(g, lf, &mut ni, name);
        // What it named must agree with the first's.
        for (n, v) in &ni.consts {
            match all.consts.iter().find(|(m, _)| m == n) {
                Some((_, w)) if w == v => {}
                Some(_) => return (t0, rl0, lf0, false),
                None if all.used.contains(n) && !nm0.used.contains(n) => return (t0, rl0, lf0, false),
                None => all.consts.push((n.clone(), v.clone())),
            }
        }
        for (k, v) in &ni.tables {
            match all.tables.get(k) {
                Some(w) if w != v => return (t0, rl0, lf0, false),
                Some(_) => {}
                None => {
                    all.tables.insert(*k, v.clone());
                }
            }
        }
        for (k, v) in &ni.states {
            match all.states.get(k) {
                Some(w) if w != v => return (t0, rl0, lf0, false),
                Some(_) => {}
                None => {
                    all.states.insert(*k, v.clone());
                }
            }
        }
        all.used.extend(ni.used.iter().cloned());
        if !texts.iter().any(|x| x.lines == t.lines) {
            texts.push(t);
        }
    }
    match join::merge(&texts) {
        Some(m) => {
            *nm = all;
            (m, rl0, lf0, true)
        }
        None => (t0, rl0, lf0, false),
    }
}

fn subtree(ix: &Index, f: u32) -> Vec<u32> {
    let mut v = Vec::new();
    let mut stack = vec![f];
    while let Some(x) = stack.pop() {
        v.push(x);
        stack.extend(ix.children[x as usize].iter().copied());
    }
    v
}

fn param_names(lf: &Lifted, nm: &mut Names, used: &mut HashSet<String>) -> Vec<String> {
    let n = lf.params.len();
    (0..n)
        .map(|i| {
            let base = lf.pnames.get(i).cloned().flatten().unwrap_or_else(|| format!("a{}", i + 1));
            let mut b = emit::sanitize(&base);
            while used.contains(&b) {
                b.push('_');
            }
            used.insert(b.clone());
            // Locals made later do not shadow it.
            nm.used.insert(b.clone());
            b
        })
        .collect()
}

/// Lifts, rolls and writes one function; the text and what it used.
fn write_fn(g: &Graph, lf: &Lifted, nm: &mut Names, name: &str) -> (emit::FnText, roll::Rolled, Lifted) {
    let t0 = Instant::now();
    let mut lf = lf.clone();
    let mut rl = roll::roll(&lf);
    // A last iteration written out after its loop (what fed only the next one is missing
    // there): run it in the loop, if that still rolls.
    for _ in 0..3 {
        let Some((lf2, s0, c)) = extend_peeled(g, &lf, &rl) else { break };
        let rl2 = roll::roll(&lf2);
        if rl2.loops.iter().any(|l| l.s0 == s0 && l.c == c + 1) {
            lf = lf2;
            rl = rl2;
        } else {
            break;
        }
    }
    let lf = &lf;
    if std::env::var("ROVE_RECON_DEBUG").is_ok() {
        eprintln!("recon: roll {name} ({} stmts) took {} ms", lf.stmts.len(), t0.elapsed().as_millis());
    }
    let mut used = HashSet::new();
    // (its parameter names are reserved while it is written: no local shadows them)
    let before: HashSet<String> = nm.used.clone();
    let params = param_names(lf, nm, &mut used);
    let txt = emit::emit_fn(g, lf, &rl, nm, name, params.clone(), lf.hints.clone());
    for p in &params {
        if !before.contains(p) {
            nm.release(p);
        }
    }
    (txt, rl, lf.clone())
}

/// The statements with the missing end of a loop's last iteration put back (a copy of the
/// iteration before's, one iteration on), or None: (statements, loop start, its count).
fn extend_peeled(g: &Graph, lf: &Lifted, rl: &roll::Rolled) -> Option<(Lifted, u32, u32)> {
    use lift::{Ex, SK};
    for it in &rl.items {
        let roll::Item::L(lid, _) = it else { continue };
        let li = &rl.loops[*lid as usize];
        if li.while_guard || li.exit.is_some() || li.c < 2 {
            continue;
        }
        let (s0, p, c) = (li.s0, li.p, li.c);
        let j = structure::peeled_after(lf, li) as u32;
        if j == 0 || j >= p {
            continue;
        }
        let pure = (j..p).all(|k| match lf.stmts[(s0 + k) as usize].k {
            SK::Arith(_) | SK::Unm | SK::Not | SK::Len | SK::Concat | SK::TRead => true,
            // (a builtin that writes nothing: buffer.write*, table.insert are not)
            SK::Builtin => {
                let n = g.name(lf.stmts[(s0 + k) as usize].name);
                !(n.starts_with("buffer.write") || n.starts_with("table."))
            }
            _ => false,
        });
        if !pure {
            continue;
        }
        let end = s0 + p * c;
        let ins = end + j;
        let d = p - j;
        let shift = |x: u32| if x >= ins { x + d } else { x };
        let map_ex = |e: &Ex, f: &dyn Fn(u32) -> u32| -> Ex {
            match e {
                Ex::Ref(x, r) => Ex::Ref(f(*x), *r),
                o => o.clone(),
            }
        };
        let mut out = lf.clone();
        out.stmts.clear();
        for (i, st) in lf.stmts.iter().enumerate() {
            if i as u32 == ins {
                for k in j..p {
                    let q = s0 + p * (c - 1) + k;
                    let mut cl = lf.stmts[q as usize].clone();
                    cl.args = cl.args.iter().map(|a| map_ex(a, &|x| if x >= s0 && x < end { x + p } else { x })).collect();
                    out.stmts.push(cl);
                }
            }
            let mut st2 = st.clone();
            st2.args = st2.args.iter().map(|a| map_ex(a, &shift)).collect();
            out.stmts.push(st2);
        }
        if ins as usize >= lf.stmts.len() {
            for k in j..p {
                let q = s0 + p * (c - 1) + k;
                let mut cl = lf.stmts[q as usize].clone();
                cl.args = cl.args.iter().map(|a| map_ex(a, &|x| if x >= s0 && x < end { x + p } else { x })).collect();
                out.stmts.push(cl);
            }
        }
        out.outputs = lf.outputs.iter().map(|a| map_ex(a, &shift)).collect();
        for o in out.tables.values_mut() {
            if let lift::TabOrigin::Local(t) = o {
                *t = shift(*t);
            }
        }
        out.hints = HashMap::new();
        for (k, v) in &lf.hints {
            let (t, o) = (k >> 8, k & 0xff);
            out.hints.insert(shift(t) << 8 | o, v.clone());
            let q0 = s0 + p * (c - 1);
            if t >= q0 + j && t < q0 + p {
                out.hints.insert((ins + (t - q0 - j)) << 8 | o, v.clone());
            }
        }
        return Some((out, s0, c));
    }
    None
}

fn rebuild(g: &Graph, ix: &Index, closure: u32, frames: &[u32], secret: &dyn Fn(&[u8]) -> bool) -> Option<(ReconAlg, Vec<(u32, Vec<u32>, u32)>)> {
    let root = frames[0];
    // Helpers: script functions called inside whose every call lifts to the same code.
    let mut inner: Vec<u32> = Vec::new();
    for f in frames.iter().take(8) {
        for x in subtree(ix, *f) {
            if x != *f {
                inner.push(x);
            }
        }
    }
    let mut closures: Vec<(u32, u32)> = Vec::new(); // (closure, depth)
    for x in &inner {
        let fr = &g.frames[*x as usize];
        if fr.closure == closure || fr.call == NONE {
            continue;
        }
        let mut d = 0;
        let mut p = fr.parent;
        while p != NONE && d < 64 {
            d += 1;
            p = g.frames[p as usize].parent;
        }
        match closures.iter_mut().find(|c| c.0 == fr.closure) {
            Some(c) => c.1 = c.1.max(d),
            None => closures.push((fr.closure, d)),
        }
    }
    closures.sort_by(|a, b| b.1.cmp(&a.1));
    let mut helpers: HashMap<u32, u32> = HashMap::new();
    let mut hlist: Vec<Helper> = Vec::new();
    let th = Instant::now();
    for (hc, _) in closures.iter().take(24) {
        if over() {
            return None;
        }
        let all: Vec<u32> = inner.iter().copied().filter(|x| g.frames[*x as usize].closure == *hc && g.frames[*x as usize].rets.is_some()).collect();
        let mut hframes: Vec<u32> = all.iter().copied().take(12).collect();
        // (and calls that went another way at one of its branches)
        hframes.extend(other_ways(g, &all, &hframes, 6));
        if hframes.is_empty() {
            continue;
        }
        // Each call's text; calls that went other ways at a branch are joined (AES's xtime).
        let mut variants: Vec<(Lifted, emit::FnText)> = Vec::new();
        let mut ok = true;
        let (mut min_score, mut max_score, mut any_data) = (u32::MAX, 0u32, false);
        for hf in &hframes {
            let Some(lf) = lift(g, ix, *hf, &helpers, 2_000_000) else {
                ok = false;
                break;
            };
            if lf.stmts.len() > MAX_STMTS || lf.outputs.is_empty() || !lf.opaque.is_empty() {
                ok = false;
                break;
            }
            min_score = min_score.min(lf.score);
            max_score = max_score.max(lf.score);
            any_data |= !lf.outputs.iter().all(|o| matches!(o, lift::Ex::Lit(_)));
            let mut nm = Names::new();
            nm.helpers = hlist.iter().map(|h| h.name.clone()).collect();
            if over() {
                ok = false;
                break;
            }
            let (t, _, _) = write_fn(g, &lf, &mut nm, "f");
            // (a branch join cannot fix: no helper, as before, and the rest are not written)
            if !t.branches.is_empty() && !joinable(&lf) {
                ok = false;
                break;
            }
            if !variants.iter().any(|(_, u)| u.lines == t.lines) {
                variants.push((lf, t));
            }
        }
        if !ok || !any_data || variants.is_empty() {
            continue;
        }
        if variants.len() == 1 {
            if min_score < 3 || !variants[0].1.branches.is_empty() {
                continue;
            }
        } else {
            let texts: Vec<emit::FnText> = variants.iter().map(|v| v.1.clone()).collect();
            match join::merge(&texts) {
                Some(m) if m.branches.is_empty() && max_score >= 2 => {}
                _ => continue,
            }
        }
        let variants: Vec<Lifted> = variants.into_iter().map(|v| v.0).collect();
        let lf = variants[0].clone();
        let idx = hlist.len() as u32;
        helpers.insert(*hc, idx);
        let name = fn_name(g, hframes[0]).unwrap_or_else(|| format!("helper{}", idx + 1));
        hlist.push(Helper { closure: *hc, lf, variants, name, frames: hframes });
    }
    slow("helper search", th);
    // The root's invocations. The first one over the limit ends it (the other eleven were lifted
    // too before, each as large).
    let tl = Instant::now();
    let mut lifted: Vec<Lifted> = Vec::new();
    for f in frames.iter().take(12) {
        if over() {
            return None;
        }
        if let Some(lf) = lift(g, ix, *f, &helpers, 4_000_000) {
            if lifted.is_empty() && lf.stmts.len() > MAX_STMTS {
                if std::env::var("ROVE_RECON_DEBUG").is_ok() {
                    eprintln!("recon: {} statements, over {MAX_STMTS}: not rebuilt", lf.stmts.len());
                }
                too_large(g, root, lf.stmts.len());
                return None;
            }
            lifted.push(lf);
        }
    }
    slow("root lifts", tl);
    // A branch on the data: calls that went the other way, for `join` (kept only if it joins).
    let nrec = lifted.len();
    if lifted.first().is_some_and(|l| l.stmts.iter().any(|s| s.k == lift::SK::Guard && s.aux != 2) && joinable(l)) {
        let have: Vec<u32> = frames.iter().take(12).copied().collect();
        let all: Vec<u32> = (0..g.frames.len() as u32).filter(|f| g.frames[*f as usize].closure == closure && g.frames[*f as usize].rets.is_some()).collect();
        for f in other_ways(g, &all, &have, 6) {
            if over() {
                break;
            }
            // (as large as the recorded ones may be; a larger one is not written out)
            if let Some(lf) = lift(g, ix, f, &helpers, 4_000_000).filter(|lf| lf.stmts.len() <= MAX_STMTS) {
                lifted.push(lf);
            }
        }
    }
    // A captured table without a name whose values came from math.random: "keys".
    let entry0 = g.frames[root as usize].first;
    let mut lifted = lifted;
    {
        let mut name_for: HashMap<u32, String> = HashMap::new();
        for lf in lifted.iter().chain(hlist.iter().map(|h| &h.lf)) {
            for (tid, o) in &lf.tables {
                if *o == TabOrigin::Captured && !lf.table_names.contains_key(tid) && !name_for.contains_key(tid) {
                    if let Some(c) = ix.contents_at(g, *tid, entry0) {
                        if !random_source(g, &c, entry0).is_empty() {
                            name_for.insert(*tid, "keys".into());
                        }
                    }
                }
            }
        }
        for lf in lifted.iter_mut().chain(hlist.iter_mut().flat_map(|h| std::iter::once(&mut h.lf).chain(h.variants.iter_mut()))) {
            for (tid, n) in &name_for {
                lf.table_names.entry(*tid).or_insert_with(|| n.clone());
            }
        }
    }
    let lf0 = lifted.first()?.clone();
    // A body this long is a recursion or an interpreter written out, not a cipher (the largest
    // in the recon corpus is about 4,000): writing it out ignored the time limit (qa1's fib(20),
    // 54,726 statements, took 20 s past it).
    if lf0.stmts.len() > MAX_STMTS {
        too_large(g, root, lf0.stmts.len());
        return None;
    }
    let root_name = emit::sanitize(&fn_name(g, root).unwrap_or_else(|| match g.proto_of_frame(root) {
        Some(p) if p.line > 0 => format!("fn_L{}", p.line),
        _ => "encrypt".into(),
    }));
    // Names: helpers first (unique), then the root.
    let mut nm = Names::new();
    for h in hlist.iter_mut() {
        h.name = nm.fresh(&h.name);
    }
    nm.helpers = hlist.iter().map(|h| h.name.clone()).collect();
    nm.helper_pure = hlist.iter().map(|h| h.lf.states.is_empty() && h.lf.inplace.is_empty() && !h.lf.tables.values().any(|o| *o == TabOrigin::State)).collect();
    let root_fn = nm.fresh(&root_name);
    let mut fns: Vec<emit::FnText> = Vec::new();
    let mut rolled_loops: Vec<(String, Vec<(u32, String)>)> = Vec::new();
    let mut texts_lf: Vec<(String, Lifted, roll::Rolled)> = Vec::new();
    for h in &hlist {
        let (t, rl, lfx, _) = write_merged(g, &h.variants, &mut nm, &h.name.clone());
        rolled_loops.push((h.name.clone(), t.loops.clone()));
        fns.push(t);
        texts_lf.push((h.name.clone(), lfx, rl));
    }
    let tw = Instant::now();
    let (rt, rrl, lfx, joined) = if lifted.len() > 1 { write_merged(g, &lifted, &mut nm, &root_fn) } else { let (a, b, c) = write_fn(g, &lf0, &mut nm, &root_fn); (a, b, c, true) };
    if !joined {
        // (the calls that went another way stay out: the first's text replays the recorded ones)
        lifted.truncate(nrec);
    }
    slow("write_fn root", tw);
    rolled_loops.push((root_fn.clone(), rt.loops.clone()));
    texts_lf.push((root_fn.clone(), lfx, rrl));
    fns.push(rt);

    // Declarations: captured tables, state, constant tables.
    let mut decl: Vec<String> = Vec::new();
    let mut notes: Vec<String> = Vec::new();
    // envdeep: a loop the trace folded (followed, not recorded) inside a replayed call: what its
    // skipped iterations computed is not in the reconstruction, so it cannot be checked.
    {
        let (mut ops, mut iters, mut n) = (0u64, 0u64, 0u32);
        for f in frames.iter().take(12) {
            for x in subtree(ix, *f) {
                let fr = &g.frames[x as usize];
                if fr.skips > 0 {
                    ops += fr.holes;
                    iters += fr.hole_iters;
                    n += fr.skips;
                }
            }
        }
        if n > 0 {
            notes.push(format!("partial: {n} loop run(s) in its calls repeated themselves and were folded ({} iterations, {} ops followed but not recorded), so what they computed is not rebuilt", thousands(iters), thousands(ops)));
        }
    }
    let mut hidden = false;
    let entry = g.frames[root as usize].first;
    let mut table_ids: Vec<u32> = Vec::new();
    for f in &fns {
        for t in &f.tables {
            if !table_ids.contains(t) {
                table_ids.push(*t);
            }
        }
    }
    let mut captured_desc: Vec<String> = Vec::new();
    let mut captured_vals: Vec<(String, Vec<f64>)> = Vec::new();
    for t in &table_ids {
        let name = nm.tables.get(t).cloned().unwrap_or_else(|| "tbl".into());
        match ix.contents_at(g, *t, entry) {
            Some(c) => {
                if c.iter().any(|(k, v)| is_secret(g, *k, secret) || is_secret(g, *v, secret)) {
                    hidden = true;
                }
                match deep_literal(g, ix, *t, entry, 0) {
                    Some(lit) => {
                        let from = random_source(g, &c, entry);
                        decl.push(format!("local {name} = {lit} -- {}the script's table as the first recorded call found it ({} entries)", from, c.len()));
                        captured_desc.push(format!("{name} ({} entries)", c.len()));
                        let mut kv: Vec<(f64, f64)> = c.iter().filter_map(|(k, v)| Some((k.as_num()?, v.as_num()?))).collect();
                        kv.sort_by(|a, b| a.0.total_cmp(&b.0));
                        captured_vals.push((name.clone(), kv.into_iter().map(|x| x.1).collect()));
                    }
                    None => {
                        decl.push(format!("local {name} = {{}} -- holds values that are not constants (functions, tables): not rebuilt"));
                        notes.push(format!("partial: table {name} holds values that are not constants"));
                    }
                }
            }
            None => {
                decl.push(format!("local {name} = {{}} -- its contents were not recorded (too big)"));
                notes.push(format!("partial: the contents of table {name} were not recorded"));
            }
        }
    }
    let mut state_ids: Vec<u32> = Vec::new();
    for f in &fns {
        for s in &f.states {
            if !state_ids.contains(s) {
                state_ids.push(*s);
            }
        }
    }
    for s in &state_ids {
        let name = nm.states.get(s).cloned().unwrap_or_else(|| "state".into());
        // Its value when the first call read it.
        let v = lifted.iter().chain(hlist.iter().map(|h| &h.lf)).flat_map(|l| l.states.iter()).find(|(l, _)| l == s).map(|(_, v)| *v).unwrap_or(Val::NIL);
        decl.push(format!("local {name} = {} -- state kept between calls (an upvalue the function writes)", val_text(g, v).unwrap_or_else(|| "nil".into())));
    }
    for (n, vals) in nm.consts.clone() {
        let parts: Vec<String> = vals.iter().map(|v| val_text(g, *v).unwrap_or_else(|| "nil".into())).collect();
        decl.push(format!("local {n} = {{{}}} -- a constant per iteration (what each iteration used)", parts.join(", ")));
    }

    // The replays: every recorded call of the root, in order.
    let mut calls: Vec<(String, String, Vec<String>, Vec<(String, String)>)> = Vec::new(); // (setup, call, expected, in place)
    let mut call_texts: Vec<String> = Vec::new();
    let mut ok_inputs = true;
    for lf in &lifted {
        let fr = &g.frames[lf.frame as usize];
        let mut setup = Vec::new();
        let mut args = Vec::new();
        for (i, v) in lf.params.iter().enumerate() {
            if is_secret(g, *v, secret) {
                hidden = true;
            }
            if v.tt == T_TABLE {
                let lit = deep_literal(g, ix, v.bits as u32, fr.first, 0).unwrap_or_else(|| {
                    ok_inputs = false;
                    "{}".into()
                });
                setup.push(format!("local __a{} = {lit}", i + 1));
                args.push(format!("__a{}", i + 1));
            } else {
                match val_text(g, *v) {
                    Some(t) => args.push(t),
                    None => {
                        ok_inputs = false;
                        args.push("nil".into());
                    }
                }
            }
        }
        let rets: Vec<Val> = fr.rets.clone().unwrap_or_default().iter().map(|r| g.node(*r).val).collect();
        let mut exp = Vec::new();
        for v in &rets {
            if is_secret(g, *v, secret) {
                hidden = true;
            }
            if v.tt == T_TABLE {
                exp.push(deep_literal(g, ix, v.bits as u32, fr.last + 1, 0).unwrap_or_else(|| {
                    ok_inputs = false;
                    "{}".into()
                }));
            } else {
                exp.push(val_text(g, *v).unwrap_or_else(|| {
                    ok_inputs = false;
                    "nil".into()
                }));
            }
        }
        // In place: the parameter tables after the call.
        let mut inplace_checks = Vec::new();
        for t in &lf.inplace {
            if let Some(i) = lf.params.iter().position(|p| p.tt == T_TABLE && p.bits as u32 == *t) {
                let lit = deep_literal(g, ix, *t, fr.last + 1, 0).unwrap_or_else(|| {
                    ok_inputs = false;
                    "{}".into()
                });
                inplace_checks.push((format!("__a{}", i + 1), lit));
            }
        }
        let call = format!("{root_fn}({})", args.join(", "));
        call_texts.push(call.clone());
        calls.push((setup.join(" "), call, exp, inplace_checks));
    }
    if hidden {
        return Some((
            ReconAlg {
                name: root_fn,
                status: "partial".into(),
                detail: "its values hold a secret (a cookie or a token): the reconstruction is not shown".into(),
                ..Default::default()
            },
            Vec::new(),
        ));
    }
    // The program: declarations, functions, then the replays.
    let mut body: Vec<String> = Vec::new();
    body.extend(decl.iter().cloned());
    for f in fns.iter_mut() {
        many_locals(&mut f.lines);
        body.push(String::new());
        body.extend(f.lines.iter().cloned());
    }
    let check_lines = |verify: bool, results: &[(bool, String)], log_asserts: bool| -> Vec<String> {
        let mut v = Vec::new();
        for (i, (setup, call, exp, inplace)) in calls.iter().enumerate() {
            let expected = format!("{{n = {}, {}}}", exp.len(), exp.join(", "));
            let mut extra = String::new();
            for (a, e) in inplace {
                extra.push_str(&format!(" and __same({a}, {e})"));
            }
            if verify {
                v.push(format!(
                    "do local ok, r = pcall(function() {setup} local r = table.pack({call}) return {{__same(r, {expected}){extra}, __show(r[1])}} end) __R[{}] = ok and r or {{false, \"error: \" .. tostring(r)}} end",
                    i + 1
                ));
            } else {
                // The log: a verified one asserts its replays (silent); a partial one says what the check found.
                match results.get(i) {
                    Some((true, _)) if log_asserts => {
                        v.push(format!("do {setup} assert(__same(table.pack({call}), {expected}){extra}, \"replay {} differs\") end", i + 1));
                    }
                    Some((ok, got)) => {
                        v.push(format!("-- replay {}: {call} --> {} (recorded); the reconstruction gave {got}: {}", i + 1, exp.join(", "), if *ok { "the same" } else { "DIFFERENT" }));
                    }
                    None => v.push(format!("-- replay {}: {call} --> {} (recorded); not checked", i + 1, exp.join(", "))),
                }
            }
        }
        v
    };
    // A Feistel network runs backwards: its inverse, checked on the same calls.
    let inverse = fns.last().and_then(|f| feistel_inverse(&f.lines));
    let mut inv_checks: Vec<String> = Vec::new();
    if let Some((inv_lines, inv_name, chars)) = &inverse {
        body.push(String::new());
        body.extend(inv_lines.iter().cloned());
        for (setup, call, exp, _) in &calls {
            let ins = call.split_once('(').map(|x| x.1.trim_end_matches(')').to_string()).unwrap_or_default();
            if !setup.is_empty() || exp.is_empty() {
                continue;
            }
            let arg = if *chars { format!("string.byte({}, 1, -1)", exp[0]) } else { exp.join(", ") };
            inv_checks.push(format!("__same(table.pack({inv_name}({arg})), {{n = 2, {ins}}})"));
        }
    }
    let prelude: Vec<String> = verify::PRELUDE.lines().map(str::to_string).collect();
    let mut prog = prelude.clone();
    prog.extend(body.iter().cloned());
    prog.push("local __R = {}".into());
    prog.extend(check_lines(true, &[], false));
    for (i, c) in inv_checks.iter().enumerate() {
        prog.push(format!("do local ok, r = pcall(function() return {c} end) __R[{}] = {{ok and r == true, \"inverse\"}} end", calls.len() + i + 1));
    }
    prog.push("return __R".into());
    let program = prog.join("\n");
    let mut matched = 0u32;
    let mut detail_fail: Option<String> = None;
    let mut results: Vec<(bool, String)> = Vec::new();
    let mut inv_ok = false;
    let tv = Instant::now();
    let checked = if over() { Err("not checked: the reconstruction's time ran out".to_string()) } else { verify::run(&program, remaining()) };
    slow("verify", tv);
    match checked {
        Ok(res) => {
            let inv_res: Vec<bool> = res.iter().skip(calls.len()).map(|r| r.ok).collect();
            results = res.iter().take(calls.len()).map(|r| (r.ok, r.got.clone())).collect();
            if let Some((_, inv_name, _)) = &inverse {
                if !inv_res.is_empty() && inv_res.iter().all(|x| *x) {
                    inv_ok = true;
                    notes.push(format!("inverse: {inv_name} (the rounds run backwards) recovers the inputs of every recorded call (checked)"));
                } else {
                    notes.push(format!("inverse: {inv_name} (the rounds run backwards) did not recover the recorded inputs: kept as a sketch"));
                }
            }
            for (i, r) in res.iter().take(calls.len()).enumerate() {
                if r.ok {
                    matched += 1;
                } else if detail_fail.is_none() {
                    detail_fail = Some(format!("replay of {} gave {}", call_texts.get(i).cloned().unwrap_or_default(), r.got));
                }
            }
        }
        Err(e) if e.starts_with("not checked") => detail_fail = Some(e),
        Err(e) => detail_fail = Some(format!("the reconstruction failed to run: {e}")),
    }
    let ncalls = calls.len() as u32;
    let mut status_ok = matched == ncalls && ncalls > 0 && ok_inputs;
    let branches: Vec<(u32, String)> = fns.iter().flat_map(|f| f.branches.iter().cloned()).collect();
    let opaque: Vec<String> = fns.iter().flat_map(|f| f.opaque.iter().cloned()).collect();
    if !branches.is_empty() {
        status_ok = false;
        for (l, c) in branches.iter().take(4) {
            notes.push(format!("partial: a branch on the data at L{l} ({c}) went only one way in every recorded call; the other path never ran, so it is not in the reconstruction"));
        }
    }
    let mut guesses: Vec<String> = Vec::new();
    for g in fns.iter().flat_map(|f| f.guesses.iter()) {
        if !guesses.contains(g) {
            guesses.push(g.clone());
        }
    }
    for g in guesses.iter().take(3) {
        notes.push(format!("note: {g}"));
    }
    let mut unrolled: Vec<&String> = Vec::new();
    for u in fns.iter().flat_map(|f| f.unrolled.iter()) {
        if !unrolled.contains(&u) {
            unrolled.push(u);
        }
    }
    for u in unrolled.iter().take(2) {
        status_ok = false;
        notes.push(format!("partial: {u}"));
    }
    if !opaque.is_empty() {
        status_ok = false;
        notes.push(format!("partial: calls {} on the data, which the log cannot see into (their recorded results are used)", opaque.join(", ")));
    }
    if notes.iter().any(|n| n.starts_with("partial:")) {
        status_ok = false;
    }
    let first_call = call_texts.first().cloned().unwrap_or_default();
    let first_out = calls.first().map(|c| c.2.join(", ")).unwrap_or_default();
    let detail = if status_ok {
        if ncalls == 1 {
            format!("reproduces {first_out} from {first_call}, the recorded call")
        } else {
            format!("reproduces all {ncalls} recorded calls, the first {first_call} --> {first_out}")
        }
    } else if let Some(f) = &detail_fail {
        format!("{matched} of {ncalls} recorded calls reproduced; {f}")
    } else {
        format!("{matched} of {ncalls} recorded calls reproduced, but see below")
    };
    let const_vals: Vec<Vec<f64>> = nm.consts.iter().map(|(_, v)| v.iter().filter_map(|x| x.as_num()).collect()).collect();
    let ts = Instant::now();
    let structure = structure::describe(g, &texts_lf, &rolled_loops, &fns, &captured_desc, &captured_vals, &const_vals);
    slow("structure", ts);
    // The block as it goes in the log: a verified one asserts its replays (no output, nothing
    // else touched); a partial one lists what the check found.
    let mut code = vec!["do".to_string()];
    let log_prelude: Vec<String> = if status_ok { verify::SAME.lines().map(str::to_string).collect() } else { Vec::new() };
    for l in log_prelude.iter().chain(body.iter()) {
        code.push(if l.is_empty() { String::new() } else { format!("\t{l}") });
    }
    code.push(String::new());
    code.push(if status_ok { "\t-- the recorded calls, replayed (each must give what the script got)".into() } else { "\t-- the recorded calls, as the check replayed them".into() });
    for l in check_lines(false, &results, status_ok) {
        code.push(format!("\t{l}"));
    }
    for (i, c) in inv_checks.iter().enumerate() {
        if status_ok && inv_ok {
            code.push(format!("\tassert({c}, \"inverse {} differs\")", i + 1));
        } else {
            code.push(format!("\t-- inverse {}: {c}", i + 1));
        }
    }
    code.push("end".into());
    // It must compile (the log is checked as a whole): else it is shown as comments.
    if let Err(e) = mlua::chunk::Compiler::new().compile(code.join("\n").as_bytes()) {
        let msg = e.to_string();
        code = code.iter().map(|l| format!("-- {l}")).collect();
        notes.push(format!("partial: the reconstruction does not compile ({}), so it is shown as comments", msg.lines().next().unwrap_or("")));
        status_ok = false;
    }
    let ops: u64 = lifted.iter().map(|l| l.ops as u64).sum::<u64>() + hlist.iter().map(|h| h.lf.ops as u64).sum::<u64>();
    let hout: Vec<(u32, Vec<u32>, u32)> = hlist.iter().rev().map(|h| (h.closure, h.frames.clone(), h.lf.score)).collect();
    Some((ReconAlg { name: root_fn, status: if status_ok { "verified".into() } else { "partial".into() }, detail, structure, notes, code, ops, calls: ncalls, matched }, hout))
}

fn is_secret(g: &Graph, v: Val, secret: &dyn Fn(&[u8]) -> bool) -> bool {
    v.tt == graph::T_STR && g.str_bytes(v.bits as u32).is_some_and(|b| b.len() >= 8 && secret(b))
}

/// "from math.random at L2-L4; " when the table's values came from random calls before `before`.
fn random_source(g: &Graph, c: &[(Val, Val)], before: graph::NodeId) -> String {
    let mut lines: Vec<u32> = Vec::new();
    let mut hit = 0;
    let vals: Vec<Val> = c.iter().map(|(_, v)| *v).filter(|v| v.tt == graph::T_NUM).collect();
    if vals.is_empty() {
        return String::new();
    }
    let mut seen: HashSet<u64> = HashSet::new();
    for i in 0..(before as usize).min(g.nodes.len()) {
        let nd = &g.nodes[i];
        if nd.kind != graph::K::Res || nd.x != 0 {
            continue;
        }
        let cn = g.arg(i as u32, 0);
        if cn == NONE {
            continue;
        }
        let cd = g.node(cn);
        let nm = g.name(cd.s);
        if !(nm == "math.random" || nm.ends_with(":NextInteger") || nm.ends_with(":NextNumber")) {
            continue;
        }
        if vals.contains(&nd.val) && seen.insert(nd.val.bits) {
            hit += 1;
            if let Some(p) = g.proto_of_frame(cd.frame) {
                lines.push(p.line_at(cd.pc));
            }
        }
    }
    if hit == 0 {
        return String::new();
    }
    lines.sort();
    lines.dedup();
    let at = match (lines.first(), lines.last()) {
        (Some(a), Some(b)) if a == b => format!(" at L{a}"),
        (Some(a), Some(b)) => format!(" at L{a}-L{b}"),
        _ => String::new(),
    };
    format!("from math.random{at} ({hit} of {} values); ", vals.len())
}

/// A table's contents at `at` as a literal, nested tables included (up to 4 deep, no cycles).
fn deep_literal(g: &Graph, ix: &Index, tid: u32, at: graph::NodeId, depth: u32) -> Option<String> {
    if depth > 4 {
        return None;
    }
    let c = ix.contents_at(g, tid, at)?;
    if c.len() > 4096 {
        return None;
    }
    emit::table_literal_with(g, &c, &|v| if v.tt == T_TABLE && v.bits as u32 != tid { deep_literal(g, ix, v.bits as u32, at, depth + 1) } else { val_text(g, v) })
}

/// `for r = A, B do L, R = R, bit32.bxor(L, F(R)) end return string.char(L, R)` (or `return L, R`)
/// run backwards: (lines, name, output is a string).
fn feistel_inverse(lines: &[String]) -> Option<(Vec<String>, String, bool)> {
    let t: Vec<&str> = lines.iter().map(|l| l.trim()).filter(|l| !l.is_empty()).collect();
    if t.len() == 8 {
        return feistel_inverse_counted(&t);
    }
    if t.len() != 6 || t[3] != "end" || t[5] != "end" {
        return None;
    }
    let head = t[0].strip_prefix("local function ")?;
    let (name, ps) = head.split_once('(')?;
    let ps: Vec<&str> = ps.trim_end_matches(')').split(", ").collect();
    if ps.len() != 2 {
        return None;
    }
    let (l, r) = (ps[0], ps[1]);
    let fh = t[1].strip_prefix("for ")?.strip_suffix(" do")?;
    let (var, range) = fh.split_once(" = ")?;
    let rs: Vec<&str> = range.split(", ").collect();
    if rs.len() != 2 {
        return None;
    }
    let body = t[2].strip_prefix(&format!("{l}, {r} = {r}, bit32.bxor({l}, "))?.strip_suffix(')')?;
    let chars = match t[4] {
        x if x == format!("return string.char({l}, {r})") => true,
        x if x == format!("return {l}, {r}") => false,
        _ => return None,
    };
    // F(R) with R renamed to L (whole words).
    let mut f = String::new();
    let b = body.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        if body[i..].starts_with(r) && (i == 0 || !word(b[i - 1])) && (i + r.len() >= b.len() || !word(b[i + r.len()])) {
            f.push_str(l);
            i += r.len();
        } else {
            f.push(b[i] as char);
            i += 1;
        }
    }
    let inv = format!("{name}_inverse");
    Some((
        vec![
            format!("-- the inverse (decryption): the same rounds backwards, recovers ({l}, {r}) from the output"),
            format!("local function {inv}({l}, {r})"),
            format!("\tfor {var} = {}, {}, -1 do", rs[1], rs[0]),
            format!("\t\t{l}, {r} = bit32.bxor({r}, {f}), {l}"),
            "\tend".into(),
            format!("\treturn {l}, {r}"),
            "end".into(),
        ],
        inv,
        chars,
    ))
}

/// Luau allows 200 locals per function: past 150, a function's own locals go in one table.
fn many_locals(lines: &mut [String]) {
    let mut names: Vec<String> = Vec::new();
    for l in lines.iter().skip(1) {
        let t = l.trim_start();
        if let Some(rest) = t.strip_prefix("local ") {
            if rest.starts_with("function ") {
                continue;
            }
            let lhs = rest.split(" = ").next().unwrap_or("");
            for n in lhs.split(", ") {
                if !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    names.push(n.to_string());
                }
            }
        }
    }
    if names.len() <= 150 {
        return;
    }
    let set: HashSet<String> = names.into_iter().collect();
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    for (i, l) in lines.iter_mut().enumerate() {
        if i == 0 {
            continue;
        }
        let indent: String = l.chars().take_while(|c| *c == '\t').collect();
        let mut body = l[indent.len()..].to_string();
        if let Some(rest) = body.strip_prefix("local ") {
            if !rest.starts_with("function ") {
                let lhs = rest.split(" = ").next().unwrap_or("");
                if lhs.split(", ").all(|n| set.contains(n)) {
                    body = rest.to_string();
                }
            }
        }
        // Whole words outside string literals.
        let mut out = String::new();
        let cs: Vec<char> = body.chars().collect();
        let mut j = 0;
        let mut q: Option<char> = None;
        while j < cs.len() {
            let c = cs[j];
            if let Some(qc) = q {
                out.push(c);
                if c == '\\' && j + 1 < cs.len() {
                    out.push(cs[j + 1]);
                    j += 2;
                    continue;
                }
                if c == qc {
                    q = None;
                }
                j += 1;
                continue;
            }
            if c == '"' || c == '\'' {
                q = Some(c);
                out.push(c);
                j += 1;
                continue;
            }
            if c == '-' && j + 1 < cs.len() && cs[j + 1] == '-' {
                out.extend(&cs[j..]);
                break;
            }
            if word(c) && (j == 0 || (!word(cs[j - 1]) && cs[j - 1] != '.')) {
                let mut k = j;
                while k < cs.len() && word(cs[k]) {
                    k += 1;
                }
                let w: String = cs[j..k].iter().collect();
                if set.contains(&w) {
                    out.push_str("L_.");
                }
                out.push_str(&w);
                j = k;
                continue;
            }
            out.push(c);
            j += 1;
        }
        *l = format!("{indent}{out}");
    }
    // The table, first thing in the function.
    if lines.len() > 1 {
        let indent: String = lines[1].chars().take_while(|c| *c == '\t').collect();
        lines[1] = format!("{indent}local L_ = {{}} -- (more locals than Luau allows in one function)\n{}", lines[1]);
    }
}

/// Whole-word rename of `from` to `to`.
fn rename_word(text: &str, from: &str, to: &str) -> String {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut f = String::new();
    let mut i = 0;
    while i < b.len() {
        if text[i..].starts_with(from) && (i == 0 || !word(b[i - 1])) && (i + from.len() >= b.len() || !word(b[i + from.len()])) {
            f.push_str(to);
            i += from.len();
        } else {
            f.push(b[i] as char);
            i += 1;
        }
    }
    f
}

/// The same with a round counter kept beside the halves (no debug names):
/// `local v = A; for _ = 1, N do local X = bit32.bxor(L, F(R, v)); L, R, v = R, X, v + S end`.
fn feistel_inverse_counted(t: &[&str]) -> Option<(Vec<String>, String, bool)> {
    let head = t[0].strip_prefix("local function ")?;
    let (name, ps) = head.split_once('(')?;
    let ps: Vec<&str> = ps.trim_end_matches(')').split(", ").collect();
    if ps.len() != 2 || t[5] != "end" || t[7] != "end" {
        return None;
    }
    let (l, r) = (ps[0], ps[1]);
    let (cv, a) = t[1].strip_prefix("local ")?.split_once(" = ")?;
    let a: f64 = a.parse().ok()?;
    let fh = t[2].strip_prefix("for ")?.strip_suffix(" do")?;
    let (var, range) = fh.split_once(" = ")?;
    let n: f64 = range.strip_prefix("1, ")?.parse().ok()?;
    let (x, rhs) = t[3].strip_prefix("local ")?.split_once(" = ")?;
    let body = rhs.strip_prefix(&format!("bit32.bxor({l}, "))?.strip_suffix(')')?;
    let step: f64 = t[4].strip_prefix(&format!("{l}, {r}, {cv} = {r}, {x}, {cv} + "))?.parse().ok()?;
    let chars = match t[6] {
        z if z == format!("return string.char({l}, {r})") => true,
        z if z == format!("return {l}, {r}") => false,
        _ => return None,
    };
    let f = rename_word(body, r, l);
    let last = a + step * (n - 1.0);
    let inv = format!("{name}_inverse");
    Some((
        vec![
            format!("-- the inverse (decryption): the same rounds backwards, recovers ({l}, {r}) from the output"),
            format!("local function {inv}({l}, {r})"),
            format!("\tlocal {cv} = {}", emit::num_text(last)),
            format!("\tfor {var} = 1, {} do", emit::num_text(n)),
            format!("\t\t{l}, {r}, {cv} = bit32.bxor({r}, {f}), {l}, {cv} - {}", emit::num_text(step)),
            "\tend".into(),
            format!("\treturn {l}, {r}"),
            "end".into(),
        ],
        inv,
        chars,
    ))
}
