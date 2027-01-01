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
    assert!(!t.contains("C function"), "{t}");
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



