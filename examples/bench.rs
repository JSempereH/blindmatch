//! `cargo run --release --example bench -- 100000`
//!
//! Times each step of the protocol (with DLEQ proofs) and the same steps without proofs.
use std::time::Instant;

use blindmatch::{Padding, Receiver, Sender};

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(100_000);
    let items: Vec<String> = (0..n).map(|i| format!("id-{i}")).collect();
    let half: Vec<String> = (n / 2..n + n / 2).map(|i| format!("id-{i}")).collect();

    let t = Instant::now();
    let sender = Sender::new(&items).unwrap();
    let setup = t.elapsed();
    let t = Instant::now();
    let receiver = Receiver::new(&half, Padding::None).unwrap();
    let request = t.elapsed();

    let t = Instant::now();
    let plain: Vec<_> = receiver
        .batches()
        .map(|b| sender.evaluate(b).unwrap())
        .collect();
    let evaluate = t.elapsed();
    drop(plain);

    let t = Instant::now();
    let responses: Vec<_> = receiver
        .batches()
        .map(|b| sender.reveal(b).unwrap())
        .collect();
    let reveal = t.elapsed();
    let t = Instant::now();
    let common = receiver
        .intersection(sender.public_key(), sender.elements(), &responses)
        .unwrap();
    let finish = t.elapsed();

    println!("n = {n}, intersection = {}", common.len());
    println!("sender setup               {setup:?}");
    println!("receiver request (blind)   {request:?}");
    println!("sender evaluate, no proof  {evaluate:?}");
    println!("sender evaluate + prove    {reveal:?}");
    println!("receiver verify + unblind  {finish:?}");
    println!(
        "total with proofs          {:?}",
        setup + request + reveal + finish
    );
}
