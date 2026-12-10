//! End to end test of `blindmatch swap`: two processes, each learns the intersection.

use std::io::Write;
use std::process::{Command, Stdio};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_set(name: &str, items: &[&str]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("blindmatch-swap-{}-{name}", std::process::id()));
    let mut f = std::fs::File::create(&path).unwrap();
    for i in items {
        writeln!(f, "{i}").unwrap();
    }
    path
}

fn spawn(set: &std::path::Path, listen: u16, peer: u16) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_blindmatch"))
        .arg("swap")
        .arg(set)
        .args(["--insecure", "--wait-secs", "60"])
        .args(["--listen", &format!("127.0.0.1:{listen}")])
        .args(["--peer", &format!("127.0.0.1:{peer}")])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn sorted_lines(out: &[u8]) -> Vec<String> {
    let mut v: Vec<String> = String::from_utf8_lossy(out)
        .lines()
        .map(String::from)
        .collect();
    v.sort();
    v
}

#[test]
fn both_peers_learn_the_intersection() {
    let (pa, pb) = (free_port(), free_port());
    let a = write_set("a", &["a", "b", "c", "d"]);
    let b = write_set("b", &["c", "d", "e"]);
    // Start order must not matter: the second one starts later.
    let ca = spawn(&a, pa, pb);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let cb = spawn(&b, pb, pa);
    let (oa, ob) = (
        ca.wait_with_output().unwrap(),
        cb.wait_with_output().unwrap(),
    );
    assert!(oa.status.success() && ob.status.success());
    assert_eq!(sorted_lines(&oa.stdout), ["c", "d"]);
    assert_eq!(sorted_lines(&ob.stdout), ["c", "d"]);
    let _ = (std::fs::remove_file(a), std::fs::remove_file(b));
}
