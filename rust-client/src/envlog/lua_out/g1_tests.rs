//! Replay items of 31 Dec (envteam2 G1, grader E2 #8 #16 #21 #22): the .lua
//! with its guard line deleted makes the same logged calls once each.

use super::tests::*;
use super::*;
use crate::envlog::model::*;

fn cfn(vid: Vid, name: &str) -> Value {
    Value::Func { vid, kind: FuncKind::C, name: Some(name.into()), line: -1, params: vec![], vararg: false }
}

/// E2 #22: a C function the log cannot name is a callable stub, never
/// `nil` (debug.info(nil, "slnaf") killed the owner's OB replay at line 1).
#[test]
fn an_unnamed_c_function_is_a_callable_stub_not_nil() {
    let mut b = B::new("cfn.lua");
    b.ev(1, 2, call(builtin("debug.info"), None, vec![cfn(50, "new"), s("slnaf")], Some(vec![s("[C]"), n(-1.0), s("new"), n(0.0)])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(!t.contains("(nil --[[ C function new"), "{t}");
    assert!(t.contains("debug.info((function(...) end --[[ C function new"), "{t}");
}

/// E2 #22: a C method read off a signal / an enum item (not only off an
/// instance) is written as that member where it is used later.
#[test]
fn a_c_method_read_off_a_signal_is_written_as_its_member() {
    let mut b = B::new("conn.lua");
    let sig = Value::Signal { owner: Box::new(Value::Instance { iref: "iref:game".into(), class: "DataModel".into(), name: "Game".into(), path: vec![], in_datamodel: true, created_by_run: false }), event: "ChildAdded".into() };
    let connect = cfn(60, "Connect");
    b.ev(1, 2, EventKind::Index { target: sig, key: "Connect".into(), value: connect.clone() });
    b.ev(1, 3, call(exec("iscclosure"), None, vec![connect.clone()], Some(vec![Value::Bool { v: true }])));
    let ax = Value::Enum { path: "Enum.Axis.Z".into() };
    let isa = cfn(61, "IsA");
    b.ev(1, 4, EventKind::Index { target: ax, key: "IsA".into(), value: isa.clone() });
    b.ev(1, 5, call(exec("iscclosure"), None, vec![isa], Some(vec![Value::Bool { v: true }])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("iscclosure(game.ChildAdded.Connect)"), "{t}");
    assert!(t.contains("iscclosure(Enum.Axis.Z.IsA)"), "{t}");
    // Only the read's own comment line may still say what it got.
    assert!(!t.lines().any(|l| !l.starts_with("--") && l.contains("C function")), "{t}");
}

/// E2 #22: a constructor known only by its bare name is named by the type
/// it made (`new(udim2) -> Path2DControlPoint` is Path2DControlPoint.new).
#[test]
fn a_bare_constructor_is_named_by_what_it_made() {
    let mut b = B::new("ctor.lua");
    let u = Value::Dt { ty: "UDim2".into(), nums: vec![0.5, 1.0, 0.5, 2.0], text: None, parts: vec![] };
    b.ev(1, 2, call(builtin("new"), None, vec![u], Some(vec![Value::Userdata { vid: 70, ty: "Path2DControlPoint".into() }])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("Path2DControlPoint.new(UDim2.new("), "{t}");
    assert!(!t.contains("C function new"), "{t}");
}

/// E2 #22: a Random the log did not see made (Random.new is quiet) replays
/// as a new Random, not `(nil):NextInteger(...)`.
#[test]
fn an_unbound_random_replays_as_a_new_random() {
    let mut b = B::new("rng.lua");
    let r = Value::Userdata { vid: 80, ty: "Random".into() };
    b.ev(1, 2, call(method("Random", "NextInteger"), Some(r), vec![n(1.0), n(9.0)], Some(vec![n(4.0)])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("Random.new() --[[ Random userdata #80 ]]:NextInteger(1, 9)"), "{t}");
    assert!(!t.contains("(nil --[[ Random"), "{t}");
}

/// E2 #22: a C method read off an object and pcall'd with another value
/// (an anti-tamper probe: folder.IsAncestorOf with a Vector3) is that
/// object's member, never `vector.IsAncestorOf` (no function on replay). A
/// connection's Disconnect read off it is `conn.Disconnect`.
#[test]
fn a_probed_c_method_keeps_the_object_it_was_read_off() {
    let mut b = B::new("probe.lua");
    let folder = inst("iref:local:5", "Folder", vec![seg("Folder", SegVia::NilParent, "Folder")]);
    b.ev(1, 2, call(builtin("Instance.new"), None, vec![s("Folder")], Some(vec![folder.clone()])));
    let f = cfn(90, "IsAncestorOf");
    b.ev(1, 3, EventKind::Index { target: folder.clone(), key: "IsAncestorOf".into(), value: f.clone() });
    let v = Value::Dt { ty: "Vector3".into(), nums: vec![1.0, 2.0, 3.0], text: None, parts: vec![] };
    b.ev(1, 4, call(builtin("pcall"), None, vec![f, v, n(7.0)], Some(vec![Value::Bool { v: false }, s("Expected ':' not '.'")])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("pcall(folder.IsAncestorOf, Vector3.new(1, 2, 3), 7)"), "{t}");
    assert!(!t.contains("Vector3.new(1, 2, 3).IsAncestorOf"), "{t}");
}

fn bindable_with_handler(fired_by_script: bool) -> EnvLog {
    let mut b = B::new("fire.lua");
    let be = inst("iref:local:1", "BindableEvent", vec![seg("BindableEvent", SegVia::NilParent, "BindableEvent")]);
    let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    let h = func(11, None, 3, &["v"]);
    b.ev(1, 2, call(builtin("Instance.new"), None, vec![s("BindableEvent")], Some(vec![be.clone()])));
    b.ev(1, 3, EventKind::Index { target: be.clone(), key: "Event".into(), value: sig.clone() });
    b.ev(1, 3, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
    for (k, (v, tag)) in [("x", "QA_03"), ("y", "QA_04"), ("x", "QA_03")].iter().enumerate() {
        let tid = 2 + k as u32;
        b.ev(1, 9, call(method("BindableEvent", "Fire"), Some(be.clone()), vec![s(v)], None));
        b.thread(tid, 1, SpawnHow::Callback, h.clone());
        if fired_by_script {
            b.log.threads.last_mut().unwrap().at = Caller { chunk: 0, line: 9, func: None, linedefined: 1, closure: Some(1), within: None, hook: None };
        }
        let e = b.ev(tid, 4, call(builtin("print"), None, vec![s(tag), n(k as f64 + 1.0)], None));
        e.caller.closure = Some(11);
    }
    b.log
}

/// E2 #21: a handler whose runs the script's own Fire calls caused gets a
/// run counter, so each Fire replays its own run (3 prints, not 9).
#[test]
fn handler_runs_fired_by_the_script_get_a_run_counter() {
    let out = render_ok(&bindable_with_handler(true));
    let t = &out.text;
    assert!(t.contains("R.runs_"), "{t}");
    assert!(t.contains("== 2 then -- run 2"), "{t}");
    assert!(!t.contains("replaying this body runs every run"), "{t}");
}

/// A handler the engine fired (no script caller) keeps the plain listing:
/// on replay it may run for events the log never saw.
#[test]
fn engine_fired_handler_runs_get_no_counter() {
    let out = render_ok(&bindable_with_handler(false));
    let t = &out.text;
    assert!(!t.contains("R.runs_"), "{t}");
}

/// E2 #8: what a loaded chunk did, when the .lua has its source as the
/// string itself, is listed as comments under the chunk's call (replaying
/// the call makes those calls; they used to run twice).
#[test]
fn a_literal_chunks_calls_are_not_replayed_twice() {
    let mut b = B::new("chunk.lua");
    let root = Value::Func { vid: 47, kind: FuncKind::LoadedChunk { chunk: 1 }, name: None, line: 1, params: vec![], vararg: true };
    let src = "local a = ... ; print('QA_11b inner', a); return a * 2";
    b.ev(1, 2, call(exec("loadstring"), None, vec![s(src)], Some(vec![root.clone()])));
    b.ev(1, 2, EventKind::Load { chunk: 1, origin: CodeOrigin::Literal { text: None }, size: src.len() as u64, sha256: "187759ba3a1c".into(), ok: true, error: None });
    b.ev(1, 3, call(Callee::ScriptFunc { vid: 47, name: None, line: 1 }, None, vec![n(21.0)], Some(vec![n(42.0)])));
    let e = b.ev(1, 1, call(builtin("print"), None, vec![s("QA_11b inner"), n(21.0)], None));
    e.caller.chunk = 1;
    e.caller.closure = Some(47);
    b.ev(1, 3, call(builtin("print"), None, vec![s("QA_11c"), n(42.0)], None));
    let out = render_ok(&b.log);
    let t = &out.text;
    let live: Vec<&str> = t.lines().filter(|l| !l.trim_start().starts_with("--")).collect();
    assert_eq!(live.iter().filter(|l| l.contains("QA_11b inner")).count(), 1, "{t}");
    assert!(t.contains("-- print(\"QA_11b inner\", 21) -- chunk 1 L1; made by the chunk call above"), "{t}");
    assert!(live.iter().any(|l| l.starts_with("print(\"QA_11c\", 42)")), "{t}");
}

/// A chunk whose source the .lua only has as size + sha256 (built at run
/// time) replays as a function that does nothing: its calls stay live.
#[test]
fn a_built_chunks_calls_stay_live() {
    let mut b = B::new("built.lua");
    let root = Value::Func { vid: 48, kind: FuncKind::LoadedChunk { chunk: 1 }, name: None, line: 1, params: vec![], vararg: true };
    let code = Value::Code { size: 21, sha256: "0ad9cb097525".into(), origin: CodeOrigin::Built };
    b.ev(1, 2, call(exec("loadstring"), None, vec![code], Some(vec![root])));
    b.ev(1, 2, EventKind::Load { chunk: 1, origin: CodeOrigin::Built, size: 21, sha256: "0ad9cb097525".into(), ok: true, error: None });
    b.ev(1, 3, call(Callee::ScriptFunc { vid: 48, name: None, line: 1 }, None, vec![], Some(vec![])));
    let e = b.ev(1, 1, call(builtin("print"), None, vec![s("QA_05 concat")], None));
    e.caller.chunk = 1;
    e.caller.closure = Some(48);
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.lines().any(|l| l.starts_with("print(\"QA_05 concat\")")), "{t}");
    assert!(t.contains("or function() end"), "{t}");
}

/// E2 #16: a pcall'd function that yields is logged after what it did
/// before its first yield; that part is inside the pcall, not before it.
#[test]
fn a_yielding_pcalls_first_part_is_inside_it() {
    let mut b = B::new("hoist.lua");
    let f = func(2, None, 1, &[]);
    let inside = |b: &mut B, line: i32, kind: EventKind| {
        let e = b.ev(1, line, kind);
        e.caller.closure = Some(2);
        e.caller.within = Some(2);
    };
    inside(&mut b, 2, call(builtin("print"), None, vec![s("QA_01 inside pcall first")], None));
    b.ev(1, 1, call(builtin("pcall"), None, vec![f], Some(vec![Value::Bool { v: false }, s("x")])));
    inside(&mut b, 7, call(builtin("task.wait"), None, vec![], Some(vec![])));
    inside(&mut b, 8, call(builtin("print"), None, vec![s("QA_03 inside pcall last")], None));
    b.ev(1, 11, call(builtin("print"), None, vec![s("QA_05 after"), Value::Bool { v: false }], None));
    let out = render_ok(&b.log);
    let t = &out.text;
    let p = t.find("pcall(function()").expect(t);
    let first = t.find("QA_01 inside pcall first").expect(t);
    let last = t.find("QA_03 inside pcall last").expect(t);
    assert!(p < first && first < last, "{t}");
    assert!(t.lines().any(|l| l.starts_with("\tprint(\"QA_01 inside pcall first\")")), "{t}");
}

/// A yield counted past its site's budget is made that many times on
/// replay: a generator resumed once per logged yield must not be dead after
/// its first (the owner's OB test: "cannot resume dead coroutine").
#[test]
fn counted_yields_are_made_that_many_times() {
    let mut b = B::new("gen.lua");
    let y = |v: f64| EventKind::Yield { values: vec![Value::Bool { v: true }, n(v)] };
    b.thread(2, 1, SpawnHow::CoroutineWrap, func(5, None, 2, &[]));
    b.ev(1, 2, EventKind::Spawn { how: SpawnHow::CoroutineWrap, child: 2, func: func(5, None, 2, &[]), delay_s: None, args: vec![] });
    b.ev(2, 3, y(1.0));
    b.ev(2, 3, EventKind::Repeat { site: Site { chunk: 0, line: 3, pc: 9 }, of: Box::new(y(27.0)), n: 105, first_seq: 3, last_seq: 110, first: None, varied: true });
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("for _ = 1, 105 do coroutine.yield(true, 27) end"), "{t}");
}

fn proxy_read(with_body: bool) -> EnvLog {
    let mut b = B::new("proxy.lua");
    let mm = func(20, Some("__index"), 3, &["_", "k"]);
    let t = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: None };
    let mt = Value::Table { vid: 11, array: vec![], hash: vec![(s("__index"), mm)], more: 0, depth_cut: false, mt: None };
    b.ev(1, 3, call(builtin("setmetatable"), None, vec![t.clone(), mt.clone()], Some(vec![t.clone()])));
    let with_mt = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: Some(Box::new(mt)) };
    b.ev(1, 4, EventKind::Index { target: with_mt, key: "]]".into(), value: n(2.0) });
    if with_body {
        let e = b.ev(1, 3, call(builtin("print"), None, vec![s("__index:"), s("]]")], None));
        e.caller.closure = Some(20);
    }
    b.ev(1, 4, call(builtin("print"), None, vec![s("QA_05 idx"), n(2.0)], None));
    b.log
}

/// qa18: a plain value read through an __index whose body the log does not
/// have is passed as itself (`proxy["]]"]` replayed nil: the stub returns
/// nothing); the read stays, as its own statement.
#[test]
fn a_plain_value_from_a_bodyless_index_is_passed_as_itself() {
    let out = render_ok(&proxy_read(false));
    let t = &out.text;
    assert!(t.contains("print(\"QA_05 idx\", 2)"), "{t}");
    assert!(t.contains("local _ = proxy[\"]]\"]"), "{t}");
}

/// The owner's env test: an __index whose run is in the log (and returns
/// the value) keeps `print(proxy.Key)`, its trigger, in the call.
#[test]
fn a_value_from_an_index_with_a_logged_body_stays_in_the_call() {
    let out = render_ok(&proxy_read(true));
    let t = &out.text;
    assert!(t.contains("print(\"QA_05 idx\", proxy[\"]]\"])"), "{t}");
}

/// Owner's OB test (OB_06): `setmetatable({}, mt)` with `mt` empty at the
/// call and `mt.__call` set after it (the log sees it only in a later
/// snapshot): the .lua's metatable has the __call, so `t("print", ...)`
/// runs its body on replay instead of calling an empty table.
#[test]
fn a_metamethod_set_after_setmetatable_is_in_the_metatable() {
    let mut b = B::new("mtcall.lua");
    let callf = func(20, Some("x"), 3, &[]);
    let t = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: None };
    let mt0 = Value::Table { vid: 11, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: None };
    let mt1 = Value::Table { vid: 11, array: vec![], hash: vec![(s("__call"), callf.clone())], more: 0, depth_cut: false, mt: None };
    let t1 = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: Some(Box::new(mt1)) };
    b.ev(1, 2, call(builtin("setmetatable"), None, vec![t.clone(), mt0], Some(vec![t.clone()])));
    b.ev(1, 4, call(builtin("type"), None, vec![t1], Some(vec![s("table")])));
    b.ev(1, 5, call(Callee::Unknown { vid: 10 }, None, vec![s("print"), s("OB_06 call operator")], Some(vec![])));
    let e = b.ev(1, 3, call(builtin("print"), None, vec![s("OB_06 call operator")], None));
    e.caller.closure = Some(20);
    e.caller.within = Some(20);
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("setmetatable({}, {__call = "), "{t}");
    assert!(t.contains("proxy(\"print\", \"OB_06 call operator\")"), "{t}");
    assert_eq!(t.matches("print(\"OB_06 call operator\")").count(), 1, "{t}");
}

/// An operator metamethod set later (`__concat`: the log has no statement
/// that runs it) is not moved into the metatable (its run would move into a
/// body nothing calls on replay: OB_05 was lost that way).
#[test]
fn an_operator_metamethod_set_later_is_not_moved_into_the_metatable() {
    let mut b = B::new("mtcat.lua");
    let catf = func(21, Some("x"), 3, &[]);
    let t = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: None };
    let mt0 = Value::Table { vid: 11, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: None };
    let mt1 = Value::Table { vid: 11, array: vec![], hash: vec![(s("__concat"), catf)], more: 0, depth_cut: false, mt: None };
    let t1 = Value::Table { vid: 10, array: vec![], hash: vec![], more: 0, depth_cut: false, mt: Some(Box::new(mt1)) };
    b.ev(1, 2, call(builtin("setmetatable"), None, vec![t.clone(), mt0], Some(vec![t.clone()])));
    b.ev(1, 4, call(builtin("type"), None, vec![t1], Some(vec![s("table")])));
    let e = b.ev(1, 3, call(builtin("print"), None, vec![s("OB_05 concat operator")], None));
    e.caller.closure = Some(21);
    e.caller.within = Some(21);
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("setmetatable({}, {})"), "{t}");
    assert!(!t.contains("__concat"), "{t}");
}

/// Owner's OB test (OB_17): a Heartbeat handler first mentioned in a table
/// inside another handler's body (the VM's register table in the click
/// handler, rendered at the click Connect, before the Heartbeat Connect):
/// its body goes to its own Connect, not to a local inside the click
/// handler that the Connect cannot see (it got an empty stub).
#[test]
fn a_handler_mentioned_in_an_earlier_body_gets_its_body_at_its_connect() {
    let mut b = B::new("hb.lua");
    let h1 = func(30, None, 3, &[]);
    let h2 = func(31, Some("x"), 3, &[]);
    let s1 = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    let s2 = Value::Userdata { vid: 11, ty: "RBXScriptSignal".into() };
    b.ev(1, 2, EventKind::Connect { signal: s1, how: ConnectHow::Connect, func: h1.clone(), conn: Value::Conn { vid: 12 } });
    b.ev(1, 3, EventKind::Connect { signal: s2, how: ConnectHow::Connect, func: h2.clone(), conn: Value::Conn { vid: 13 } });
    b.thread(3, 1, SpawnHow::Callback, h2.clone());
    b.ev(3, 5, call(builtin("print"), None, vec![s("OB_17 vm heartbeat")], None));
    b.thread(2, 1, SpawnHow::Callback, h1.clone());
    let regs = Value::Table { vid: 40, array: vec![n(1.0), h2.clone()], hash: vec![], more: 0, depth_cut: false, mt: None };
    b.ev(2, 4, call(builtin("type"), None, vec![regs], Some(vec![s("table")])));
    b.ev(2, 4, call(builtin("print"), None, vec![s("OB_16 vm click handler")], None));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("type({1, function() --[["), "{t}");
    let p16 = t.find("print(\"OB_16 vm click handler\")").expect(t);
    let p17 = t.find("\n\tprint(\"OB_17 vm heartbeat\")").expect(t);
    assert!(p16 < p17, "{t}");
    assert!(t.contains(":Connect(x)"), "{t}");
}

/// Owner's OB test (OB_26 / OB_27): a handler's pcall'd closure reads
/// `proxy.print`; the proxy's __index (a function no call on this thread
/// handed over) pcalls a helper. That nested pcall is inside the closure's
/// run, not the handler's own code: the closure's one call is one run, so
/// the print after it replays (no run counter splitting it in two).
#[test]
fn a_nested_pcall_from_a_metamethod_does_not_split_the_run() {
    let mut b = B::new("split.lua");
    let h = func(30, None, 3, &[]);
    let f = func(31, None, 3, &[]);
    let g = func(32, None, 3, &[]);
    let be = inst("iref:local:1", "BindableEvent", vec![seg("BindableEvent", SegVia::NilParent, "BindableEvent")]);
    let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    b.ev(1, 2, call(builtin("Instance.new"), None, vec![s("BindableEvent")], Some(vec![be.clone()])));
    b.ev(1, 3, EventKind::Index { target: be.clone(), key: "Event".into(), value: sig.clone() });
    b.ev(1, 3, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
    b.ev(1, 9, call(method("BindableEvent", "Fire"), Some(be.clone()), vec![s("sent")], None));
    b.thread(2, 1, SpawnHow::Callback, h.clone());
    b.log.threads.last_mut().unwrap().at = Caller { chunk: 0, line: 9, func: None, linedefined: 1, closure: Some(1), within: None, hook: None };
    let e = b.ev(2, 3, call(builtin("pcall"), None, vec![f, s("sent")], Some(vec![Value::Bool { v: true }])));
    e.caller.closure = Some(30);
    let e = b.ev(2, 3, call(builtin("tostring"), None, vec![n(1.0)], Some(vec![s("1")])));
    e.caller.closure = Some(31);
    e.caller.within = Some(31);
    // The metamethod (closure 40, never handed over on this thread) pcalls
    // g, which reads the environment.
    let e = b.ev(2, 3, call(builtin("pcall"), None, vec![g, s("print")], Some(vec![Value::Bool { v: true }])));
    e.caller.closure = Some(40);
    e.caller.within = Some(40);
    let e = b.ev(2, 3, call(builtin("type"), None, vec![s("print")], Some(vec![s("string")])));
    e.caller.closure = Some(32);
    e.caller.within = Some(32);
    let e = b.ev(2, 3, call(builtin("print"), None, vec![s("OB_27 second event"), s("sent")], None));
    e.caller.closure = Some(31);
    e.caller.within = Some(31);
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(!t.contains("R.runs_"), "{t}");
    let p = t.find("pcall(function(").expect(t);
    let pr = t.find("print(\"OB_27 second event\", \"sent\")").expect(t);
    assert!(p < pr, "{t}");
    assert!(t.lines().any(|l| l.starts_with("\t\tprint(\"OB_27 second event\"")), "{t}");
}

/// The handler's own code between two runs of the same function still ends
/// the first run (f ran twice, once per logged pcall: a run counter).
#[test]
fn the_threads_own_code_between_runs_still_splits_them() {
    let mut b = B::new("two.lua");
    let h = func(30, None, 3, &[]);
    let f = func(31, None, 3, &[]);
    let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    b.ev(1, 2, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
    b.thread(2, 1, SpawnHow::Callback, h.clone());
    for k in 0..2 {
        let e = b.ev(2, 3, call(builtin("pcall"), None, vec![f.clone()], Some(vec![Value::Bool { v: true }])));
        e.caller.closure = Some(30);
        let e = b.ev(2, 3, call(builtin("print"), None, vec![s("in f"), n(k as f64)], None));
        e.caller.closure = Some(31);
        e.caller.within = Some(31);
        let e = b.ev(2, 4, call(builtin("print"), None, vec![s("main"), n(k as f64)], None));
        e.caller.closure = Some(30);
    }
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("-- run 2"), "{t}");
    assert_eq!(t.matches("print(\"main\"").count(), 2, "{t}");
}

/// Owner's OB test (OB_25): two runs of a handler whose own calls match
/// (`pcall(f, input)`) but whose pcall'd closures printed different things
/// are two runs, not "ran 1 more time with the same calls" (the second
/// closure's body was lost from the handler and orphaned at the end).
#[test]
fn runs_differing_only_inside_a_pcall_are_not_folded() {
    let mut b = B::new("keys.lua");
    let h = func(30, None, 3, &[]);
    let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    b.ev(1, 2, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
    for (k, (tid, msg)) in [(2u32, "OB_no key"), (3u32, "OB_25 key P")].into_iter().enumerate() {
        let f = func(40 + k as u32, None, 3, &[]);
        b.thread(tid, 1, SpawnHow::Callback, h.clone());
        let e = b.ev(tid, 3, call(builtin("pcall"), None, vec![f], Some(vec![Value::Bool { v: true }])));
        e.caller.closure = Some(30);
        let e = b.ev(tid, 3, call(builtin("print"), None, vec![s(msg)], None));
        e.caller.closure = Some(40 + k as u32);
        e.caller.within = Some(40 + k as u32);
    }
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(!t.contains("ran 1 more time"), "{t}");
    assert!(!t.contains("started where the log could not see"), "{t}");
    assert!(t.contains("print(\"OB_25 key P\")"), "{t}");
}

/// Owner's OB test (OB_25 / OB_26 order): a handler whose runs the env
/// logger's simulated input fired (InputBegan: no key, then KeyCode.P) gets
/// the run counter: the replay's sandbox fires it again the same way, once
/// per run, so the second run's print comes at the second press, not at
/// the first.
#[test]
fn simulated_input_handler_runs_get_a_run_counter() {
    let mut b = B::new("sim.lua");
    let h = func(30, None, 3, &[]);
    let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
    b.ev(1, 2, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
    for (tid, msg) in [(2u32, "no key"), (3u32, "OB_25 key P")] {
        b.thread(tid, 1, SpawnHow::Callback, h.clone());
        b.log.threads.last_mut().unwrap().simulated = Some("UserInputService.InputBegan(...)".into());
        let e = b.ev(tid, 3, call(builtin("print"), None, vec![s(msg)], None));
        e.caller.closure = Some(30);
    }
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("R.runs_"), "{t}");
}

/// Owner's OB test (OB_31): a game function the script hooks and then calls
/// (the call has no value, only name/script/line) is one stub: the hook
/// hooks it and the call calls it, so replaying the call runs the hook.
#[test]
fn a_hooked_game_function_and_its_call_are_one_stub() {
    let mut b = B::new("hookgame.lua");
    let target = Value::Func { vid: 50, kind: FuncKind::Game { script: Some("=LocalScript".into()) }, name: Some("x".into()), line: 3, params: vec![], vararg: true };
    let repl = func(51, Some("x"), 3, &[]);
    b.ev(1, 2, call(exec("hookfunction"), None, vec![target, repl], Some(vec![func(52, Some("x"), 3, &[])])));
    b.ev(1, 4, call(Callee::GameFunc { name: Some("x".into()), script: Some("=LocalScript".into()), line: 3 }, None, vec![], Some(vec![s("unlocked")])));
    let e = b.ev(1, 3, call(builtin("print"), None, vec![s("OB_31 inside hook, was"), s("locked")], None));
    e.caller.closure = Some(51);
    e.caller.hook = Some(51);
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("hookfunction(x, function("), "{t}");
    assert!(t.lines().any(|l| l.starts_with("x()")), "{t}");
}

/// Owner's OB test (OB_25) / qa20: when the env logger simulated input, the
/// keys it pressed (every input enum item the log holds, as its simulator
/// learned them) are read at the top of the .lua, so the replay's sandbox
/// presses the same keys (the read of `Enum.KeyCode.P` was only a comment);
/// a log without simulated input gets no such line.
#[test]
fn simulated_input_keys_are_read_up_front() {
    let mk = |sim: bool| {
        let mut b = B::new("keys2.lua");
        let h = func(30, None, 3, &[]);
        let sig = Value::Userdata { vid: 10, ty: "RBXScriptSignal".into() };
        b.ev(1, 2, EventKind::Connect { signal: sig, how: ConnectHow::Connect, func: h.clone(), conn: Value::Conn { vid: 12 } });
        b.thread(2, 1, SpawnHow::Callback, h.clone());
        if sim {
            b.log.threads.last_mut().unwrap().simulated = Some("UserInputService.InputBegan(...)".into());
        }
        let kc = Value::Userdata { vid: 2994, ty: "Enum".into() };
        let e = b.ev(2, 3, EventKind::Index { target: kc, key: "P".into(), value: Value::Enum { path: "Enum.KeyCode.P".into() } });
        e.caller.closure = Some(30);
        let e = b.ev(2, 3, call(builtin("print"), None, vec![s("x")], None));
        e.caller.closure = Some(30);
        render_ok(&b.log).text
    };
    let t = mk(true);
    assert!(t.contains("local _ = {Enum.KeyCode.P}"), "{t}");
    let t = mk(false);
    assert!(!t.contains("local _ = {Enum"), "{t}");
}

/// E2 #6 + OB_31 together: a hooked script function (it stays the script's
/// own, not a game function) and its later call through the same value are
/// one stub, so replaying the call runs the hook.
#[test]
fn a_hooked_script_function_and_its_call_are_one_stub() {
    let mut b = B::new("hookscript.lua");
    let target = Value::Func { vid: 50, kind: FuncKind::Script, name: Some("target".into()), line: 3, params: vec![], vararg: true };
    let repl = func(51, None, 5, &[]);
    b.ev(1, 5, call(exec("hookfunction"), None, vec![target, repl], Some(vec![func(52, Some("target"), 3, &[])])));
    b.ev(1, 6, call(Callee::ScriptFunc { vid: 50, name: Some("target".into()), line: 3 }, None, vec![], Some(vec![s("unlocked")])));
    let out = render_ok(&b.log);
    let t = &out.text;
    assert!(t.contains("hookfunction(target, function("), "{t}");
    assert!(t.contains("script function target, line 3"), "{t}");
    assert!(!t.contains("game function"), "{t}");
    assert!(t.lines().any(|l| l.starts_with("target()")), "{t}");
}
