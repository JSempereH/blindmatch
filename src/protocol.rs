//! The PSI protocol without any I/O.
//!
//! ```text
//! Sender holds Y with secret key k, public key pk = k*G.
//! Receiver holds X and a random blind r_x for every item.
//!
//! Sender   -> Receiver : pk, { k*H(y) : y in Y }                        (setup, reusable)
//! Receiver -> Sender   : { r_x*H(x) : x in X }                          (request, in batches)
//! Sender   -> Receiver : { k*r_x*H(x) }, one DLEQ proof per batch       (response)
//!
//! Receiver verifies each proof against pk, computes r_x^-1 * k*r_x*H(x) = k*H(x)
//! and checks it against the setup.
//! ```
//!
//! This is the RFC 9497 VOPRF used as a PSI: the proofs stop the sender from
//! answering with anything but its one key. `Sender::reveal_shuffled` and
//! `Receiver::new_cardinality` implement the cardinality variant, which cannot
//! carry proofs because the sender hides the order of the answers.

use std::collections::HashSet;

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::RngCore;

use crate::error::{Error, Result};
use crate::group::{self, Blinds};
pub use crate::group::{Element, Point, Proof, SecretKey, MAX_BATCH};

/// Points per batch (and per message, and per DLEQ proof) used by this crate.
pub const BATCH_SIZE: usize = 16384;

/// Hides the true size of a set by adding indistinguishable dummy elements.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Padding {
    /// Reveal the exact size.
    #[default]
    None,
    /// Round the size up to a multiple of this number.
    Multiple(usize),
    /// Pad to exactly this size. Fails if the set is larger.
    Exact(usize),
}

impl Padding {
    pub(crate) fn padded_len(self, n: usize) -> Result<usize> {
        match self {
            Padding::None => Ok(n),
            Padding::Multiple(0) => {
                Err(Error::Protocol("padding multiple must be positive".into()))
            }
            Padding::Multiple(m) => Ok(n.div_ceil(m) * m),
            Padding::Exact(t) if t >= n => Ok(t),
            Padding::Exact(t) => Err(Error::PaddingTooSmall {
                items: n,
                target: t,
            }),
        }
    }
}

/// One batch of evaluated elements and the proof that covers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revealed {
    pub evaluated: Vec<Point>,
    /// `None` only for an empty batch or a shuffled (cardinality) response.
    pub proof: Option<Proof>,
}

fn random_inputs(n: usize) -> Vec<Vec<u8>> {
    (0..n)
        .map(|_| {
            let mut b = vec![0u8; 32];
            OsRng.fill_bytes(&mut b);
            b
        })
        .collect()
}

/// Holds the set that is checked against, with a secret key.
///
/// By default every `Sender` has a fresh key. Reusing a key across versions of
/// the set lets receivers diff the setups, so only do it when a stable public
/// key is worth that (see `with_options`).
pub struct Sender {
    key: SecretKey,
    public_key: Point,
    elements: Vec<Element>,
}

impl Sender {
    /// A sender with a fresh key and no padding.
    pub fn new<T: AsRef<[u8]>>(items: &[T]) -> Result<Self> {
        Self::with_options(items, None, Padding::None)
    }

    /// `key: None` generates a fresh key. Padding adds dummy elements that are
    /// indistinguishable from real ones and never match anything.
    pub fn with_options<T: AsRef<[u8]>>(
        items: &[T],
        key: Option<SecretKey>,
        padding: Padding,
    ) -> Result<Self> {
        let key = key.unwrap_or_else(SecretKey::generate);
        let refs: Vec<&[u8]> = items.iter().map(|i| i.as_ref()).collect();
        let mut elements = key.elements(&refs)?;
        elements.sort_unstable();
        elements.dedup();
        let target = padding.padded_len(elements.len())?;
        if target > elements.len() {
            let dummies = random_inputs(target - elements.len());
            let refs: Vec<&[u8]> = dummies.iter().map(|d| d.as_slice()).collect();
            elements.extend(key.elements(&refs)?);
            elements.sort_unstable();
        }
        let public_key = key.public_key();
        Ok(Sender {
            key,
            public_key,
            elements,
        })
    }

    /// The public key `k*G` that receivers verify responses against.
    pub fn public_key(&self) -> &Point {
        &self.public_key
    }

    /// Number of elements, including padding.
    pub fn len(&self) -> usize {
        self.elements.len()
    }

    pub fn is_empty(&self) -> bool {
        self.elements.is_empty()
    }

    /// `k*H(y)` for every y (and padding), sorted. Safe to hand to any receiver.
    pub fn elements(&self) -> &[Element] {
        &self.elements
    }

    /// Evaluate a batch of blinded points and prove the evaluation. The batch must hold
    /// at most `MAX_BATCH` points. Fails with `InvalidPoint` if any point is invalid.
    pub fn reveal(&self, blinded: &[Point]) -> Result<Revealed> {
        if blinded.is_empty() {
            return Ok(Revealed {
                evaluated: vec![],
                proof: None,
            });
        }
        let (evaluated, proof) = self.key.evaluate_with_proof(blinded)?;
        Ok(Revealed {
            evaluated,
            proof: Some(proof),
        })
    }

    /// Evaluate without a proof.
    pub fn evaluate(&self, blinded: &[Point]) -> Result<Vec<Point>> {
        self.key.evaluate(blinded)
    }

    /// Evaluate in random order and without proofs, so a receiver that follows the protocol
    /// (one shared blind) learns only the size of the intersection. A receiver that uses a
    /// different blind per item can still tell which of its items matched.
    pub fn reveal_shuffled(&self, blinded: &[Point]) -> Result<Vec<Point>> {
        let mut out = self.evaluate(blinded)?;
        out.shuffle(&mut OsRng);
        Ok(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Verified,
    Cardinality,
}

/// Holds the set whose overlap with the sender set is wanted.
pub struct Receiver {
    items: Vec<Vec<u8>>,
    blinds: Blinds,
    request: Vec<Point>,
    mode: Mode,
}

impl Receiver {
    /// For `intersection`: one independent blind per item, verified responses.
    /// Duplicates are dropped (first occurrence kept).
    pub fn new<T: AsRef<[u8]>>(items: &[T], padding: Padding) -> Result<Self> {
        Self::build(items, padding, Mode::Verified)
    }

    /// For `cardinality`: one blind shared by all items so the response may be shuffled.
    pub fn new_cardinality<T: AsRef<[u8]>>(items: &[T], padding: Padding) -> Result<Self> {
        Self::build(items, padding, Mode::Cardinality)
    }

    fn build<T: AsRef<[u8]>>(items: &[T], padding: Padding, mode: Mode) -> Result<Self> {
        let mut seen = HashSet::new();
        let items: Vec<Vec<u8>> = items
            .iter()
            .map(|i| i.as_ref())
            .filter(|i| seen.insert(*i))
            .map(|i| i.to_vec())
            .collect();
        let dummies = random_inputs(padding.padded_len(items.len())? - items.len());
        let all: Vec<&[u8]> = items
            .iter()
            .chain(dummies.iter())
            .map(|i| i.as_slice())
            .collect();
        let (blinds, request) = group::blind(&all, mode == Mode::Cardinality)?;
        Ok(Receiver {
            items,
            blinds,
            request,
            mode,
        })
    }

    /// The (deduplicated) items, in request order.
    pub fn items(&self) -> &[Vec<u8>] {
        &self.items
    }

    /// The blinded points to send, padding included.
    pub fn request(&self) -> &[Point] {
        &self.request
    }

    /// The request split into the batches the sender must answer one by one.
    pub fn batches(&self) -> impl Iterator<Item = &[Point]> {
        self.request.chunks(BATCH_SIZE)
    }

    /// Items present in both sets, in request order. `responses` holds one entry per
    /// batch from `Sender::reveal`, in order. Every proof is verified against `public_key`;
    /// pass the key pinned out of band if you have one.
    pub fn intersection(
        &self,
        public_key: &Point,
        setup: &[Element],
        responses: &[Revealed],
    ) -> Result<Vec<Vec<u8>>> {
        if self.mode != Mode::Verified {
            return Err(Error::Protocol(
                "this receiver was built for cardinality".into(),
            ));
        }
        let batches: Vec<&[Point]> = self.batches().collect();
        if responses.len() != batches.len() {
            return Err(Error::Protocol(format!(
                "expected {} response batches, got {}",
                batches.len(),
                responses.len()
            )));
        }
        let mut evaluated = Vec::with_capacity(self.request.len());
        for (batch, response) in batches.iter().zip(responses) {
            if response.evaluated.len() != batch.len() {
                return Err(Error::Protocol("response batch has the wrong size".into()));
            }
            let proof = response.proof.as_ref().ok_or(Error::Verification)?;
            group::verify_proof(public_key, batch, &response.evaluated, proof)?;
            evaluated.extend_from_slice(&response.evaluated);
        }
        let unblinded = self.blinds.unblind(self.items.len(), &evaluated)?;
        let known: HashSet<&Element> = setup.iter().collect();
        Ok(self
            .items
            .iter()
            .zip(&unblinded)
            .filter(|(_, e)| known.contains(e))
            .map(|(i, _)| i.clone())
            .collect())
    }

    /// Size of the intersection, from a shuffled response. There are no proofs in this
    /// mode, so a dishonest sender can make the count wrong (but cannot learn your items).
    pub fn cardinality(&self, setup: &[Element], evaluated: &[Point]) -> Result<usize> {
        if self.mode != Mode::Cardinality {
            return Err(Error::Protocol(
                "this receiver was built for intersection".into(),
            ));
        }
        if evaluated.len() != self.request.len() {
            return Err(Error::Protocol(format!(
                "expected {} points in response, got {}",
                self.request.len(),
                evaluated.len()
            )));
        }
        let known: HashSet<&Element> = setup.iter().collect();
        let unblinded = self.blinds.unblind_shared(evaluated)?;
        Ok(unblinded.iter().filter(|e| known.contains(e)).count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn strs(v: &[&str]) -> Vec<Vec<u8>> {
        v.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    fn run(sender: &[&str], receiver: &[&str]) -> (Sender, Receiver, Vec<Revealed>) {
        let s = Sender::new(&strs(sender)).unwrap();
        let r = Receiver::new(&strs(receiver), Padding::None).unwrap();
        let resp = r.batches().map(|b| s.reveal(b).unwrap()).collect();
        (s, r, resp)
    }

    #[test]
    fn intersection_basic() {
        let (s, r, resp) = run(&["a", "b", "c"], &["b", "c", "z"]);
        assert_eq!(
            r.intersection(s.public_key(), s.elements(), &resp).unwrap(),
            strs(&["b", "c"])
        );
    }

    #[test]
    fn disjoint_and_empty() {
        for (a, b) in [
            (vec!["a"], vec!["b"]),
            (vec![], vec!["b"]),
            (vec!["a"], vec![]),
        ] {
            let (s, r, resp) = run(&a, &b);
            assert!(r
                .intersection(s.public_key(), s.elements(), &resp)
                .unwrap()
                .is_empty());
        }
    }

    #[test]
    fn duplicates_are_removed() {
        let (s, r, resp) = run(&["a", "a", "b"], &["b", "b", "a", "a"]);
        assert_eq!(
            r.intersection(s.public_key(), s.elements(), &resp).unwrap(),
            strs(&["b", "a"])
        );
        assert_eq!(s.len(), 2);
    }

    #[test]
    fn more_than_one_batch() {
        let n = BATCH_SIZE + 10;
        let items: Vec<String> = (0..n).map(|i| format!("id-{i}")).collect();
        let s = Sender::new(&items[..n - 5]).unwrap();
        let r = Receiver::new(&items[5..], Padding::None).unwrap();
        assert_eq!(r.batches().count(), 2);
        let resp: Vec<_> = r.batches().map(|b| s.reveal(b).unwrap()).collect();
        let got = r.intersection(s.public_key(), s.elements(), &resp).unwrap();
        assert_eq!(got.len(), n - 10);
    }

    #[test]
    fn cardinality_shuffled() {
        let sa: Vec<String> = (0..100).map(|i| i.to_string()).collect();
        let ra: Vec<String> = (60..160).map(|i| i.to_string()).collect();
        let s = Sender::new(&sa).unwrap();
        let r = Receiver::new_cardinality(&ra, Padding::None).unwrap();
        let plain = s.evaluate(r.request()).unwrap();
        let shuffled = s.reveal_shuffled(r.request()).unwrap();
        assert_ne!(plain, shuffled);
        assert_eq!(r.cardinality(s.elements(), &plain).unwrap(), 40);
        assert_eq!(r.cardinality(s.elements(), &shuffled).unwrap(), 40);
        // Modes cannot be mixed up.
        assert!(r.intersection(s.public_key(), s.elements(), &[]).is_err());
        let v = Receiver::new(&ra, Padding::None).unwrap();
        assert!(v.cardinality(s.elements(), &plain).is_err());
    }

    #[test]
    fn setup_sorted_and_keys_fresh() {
        let items = strs(&["x", "y", "z"]);
        let (a, b) = (Sender::new(&items).unwrap(), Sender::new(&items).unwrap());
        assert!(a.elements().windows(2).all(|w| w[0] < w[1]));
        assert_ne!(a.elements(), b.elements());
        assert_ne!(a.public_key(), b.public_key());
    }

    #[test]
    fn persistent_key_gives_stable_public_key_and_elements() {
        let key = SecretKey::generate();
        let items = strs(&["x", "y"]);
        let a = Sender::with_options(&items, Some(key.clone()), Padding::None).unwrap();
        let b = Sender::with_options(&items, Some(key.clone()), Padding::None).unwrap();
        assert_eq!(a.public_key(), b.public_key());
        assert_eq!(a.elements(), b.elements());
        assert_eq!(a.public_key(), &key.public_key());
    }

    #[test]
    fn request_randomized_per_receiver() {
        let items = strs(&["x"]);
        let a = Receiver::new(&items, Padding::None).unwrap();
        let b = Receiver::new(&items, Padding::None).unwrap();
        assert_ne!(a.request(), b.request());
    }

    #[test]
    fn independent_blinds_hide_repeated_structure() {
        // Same item twice in separate receivers, and across items of one receiver: all distinct.
        let r = Receiver::new(&strs(&["a", "b", "c"]), Padding::None).unwrap();
        let set: HashSet<_> = r.request().iter().collect();
        assert_eq!(set.len(), 3);
    }

    #[test]
    fn dishonest_sender_is_caught() {
        let (s, r, mut resp) = run(&["a", "b"], &["a", "b"]);
        // Swapping two evaluations, changing one, dropping the proof, or using another key.
        let mut swapped = resp.clone();
        swapped[0].evaluated.swap(0, 1);
        assert!(matches!(
            r.intersection(s.public_key(), s.elements(), &swapped),
            Err(Error::Verification)
        ));

        let other = Sender::new(&strs(&["a", "b"])).unwrap();
        let forged: Vec<_> = r.batches().map(|b| other.reveal(b).unwrap()).collect();
        assert!(matches!(
            r.intersection(s.public_key(), s.elements(), &forged),
            Err(Error::Verification)
        ));
        // Honest answer, but checked against the wrong public key.
        assert!(matches!(
            r.intersection(other.public_key(), s.elements(), &resp),
            Err(Error::Verification)
        ));

        resp[0].proof = None;
        assert!(matches!(
            r.intersection(s.public_key(), s.elements(), &resp),
            Err(Error::Verification)
        ));
        // Wrong shapes.
        assert!(r.intersection(s.public_key(), s.elements(), &[]).is_err());
        let mut short = vec![s.reveal(&r.request()[..1]).unwrap()];
        short[0].proof = s.reveal(&r.request()[..1]).unwrap().proof;
        assert!(matches!(
            r.intersection(s.public_key(), s.elements(), &short),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn sender_rejects_invalid_points() {
        let s = Sender::new(&strs(&["a"])).unwrap();
        assert!(matches!(s.reveal(&[[0u8; 32]]), Err(Error::InvalidPoint)));
        assert!(matches!(
            s.reveal_shuffled(&[[0xffu8; 32]]),
            Err(Error::InvalidPoint)
        ));
        let too_many = vec![s.public_key().to_owned(); MAX_BATCH + 1];
        assert!(s.reveal(&too_many).is_err());
    }

    #[test]
    fn padding_hides_size_and_changes_nothing_else() {
        let items = strs(&["a", "b", "c"]);
        assert_eq!(Padding::Multiple(4).padded_len(5).unwrap(), 8);
        assert_eq!(Padding::Multiple(4).padded_len(8).unwrap(), 8);
        assert_eq!(Padding::Exact(10).padded_len(3).unwrap(), 10);
        assert!(Padding::Exact(2).padded_len(3).is_err());
        assert!(Padding::Multiple(0).padded_len(3).is_err());

        let s = Sender::with_options(&items, None, Padding::Exact(20)).unwrap();
        assert_eq!(s.len(), 20);
        let r = Receiver::new(&strs(&["b", "z"]), Padding::Multiple(16)).unwrap();
        assert_eq!(r.request().len(), 16);
        assert_eq!(r.items().len(), 2);
        let resp: Vec<_> = r.batches().map(|b| s.reveal(b).unwrap()).collect();
        assert_eq!(
            r.intersection(s.public_key(), s.elements(), &resp).unwrap(),
            strs(&["b"])
        );

        // Dummy elements are valid points, so they cannot be told apart by decoding.
        for e in s.elements() {
            assert!(crate::group::decode(e).is_ok());
        }
        // Cardinality with padding.
        let rc = Receiver::new_cardinality(&strs(&["a", "b", "q"]), Padding::Exact(9)).unwrap();
        let ev = s.reveal_shuffled(rc.request()).unwrap();
        assert_eq!(rc.cardinality(s.elements(), &ev).unwrap(), 2);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(12))]

        /// The protocol computes the set intersection for arbitrary small sets (with
        /// arbitrary byte strings, duplicates and the empty string).
        #[test]
        fn matches_set_intersection(
            a in proptest::collection::vec(proptest::collection::vec(0u8..4, 0..3), 0..8),
            b in proptest::collection::vec(proptest::collection::vec(0u8..4, 0..3), 0..8),
        ) {
            let s = Sender::new(&a).unwrap();
            let r = Receiver::new(&b, Padding::None).unwrap();
            let resp: Vec<_> = r.batches().map(|x| s.reveal(x).unwrap()).collect();
            let got: HashSet<Vec<u8>> =
                r.intersection(s.public_key(), s.elements(), &resp).unwrap().into_iter().collect();
            let want: HashSet<Vec<u8>> =
                a.iter().cloned().collect::<HashSet<_>>().intersection(&b.iter().cloned().collect()).cloned().collect();
            prop_assert_eq!(got, want.clone());

            let rc = Receiver::new_cardinality(&b, Padding::None).unwrap();
            let ev = s.reveal_shuffled(rc.request()).unwrap();
            prop_assert_eq!(rc.cardinality(s.elements(), &ev).unwrap(), want.len());
        }

        /// Arbitrary bytes from a peer never panic: they are either valid points or an error.
        #[test]
        fn arbitrary_points_never_panic(bytes in proptest::collection::vec(any::<[u8; 32]>(), 1..6)) {
            let s = Sender::new(&strs(&["a"])).unwrap();
            match s.reveal(&bytes) {
                Ok(r) => prop_assert_eq!(r.evaluated.len(), bytes.len()),
                Err(e) => prop_assert!(matches!(e, Error::InvalidPoint)),
            }
        }

        /// Corrupting any byte of an honest response is detected.
        #[test]
        fn corrupted_responses_are_detected(idx in 0usize..32, which in 0usize..3, bit in 0u8..8) {
            let (s, r, mut resp) = run(&["a", "b", "c"], &["a", "b", "c"]);
            resp[0].evaluated[which][idx] ^= 1 << bit;
            prop_assert!(r.intersection(s.public_key(), s.elements(), &resp).is_err());
        }
    }
}
