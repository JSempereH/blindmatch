//! Cryptographic primitives: RFC 9497 VOPRF(ristretto255, SHA-512).
//!
//! The PSI protocol is built on the verifiable oblivious PRF of RFC 9497
//! (mode 0x01, ciphersuite "ristretto255-SHA512"), so every primitive here is
//! the one the RFC specifies and is tested against the RFC's test vectors:
//!
//! * `HashToGroup`: `expand_message_xmd` (SHA-512, RFC 9380) then the
//!   ristretto255 element derivation (RFC 9496 section 4.3.4).
//! * `HashToScalar` and the batched DLEQ proof (`GenerateProof`,
//!   `VerifyProof`), exactly as in RFC 9497 section 2.2.
//!
//! Sets are compared through the unblinded elements `k * H(y)` rather than the
//! RFC's `Finalize` hash, because `Finalize` binds the input and so cannot be
//! used when the sender shuffles the response (cardinality). The tests still
//! check `Finalize` against the RFC to validate the unblinded elements.
//!
//! ristretto255 is a prime order group, so there are no small subgroups to
//! attack and every valid encoding is a group element. Decoding rejects every
//! non canonical encoding and the identity. Secret scalar multiplication is
//! constant time, secrets are zeroized on drop.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, IsIdentity, VartimeMultiscalarMul};
use rand::rngs::OsRng;
use rand::RngCore;
use rayon::prelude::*;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// A canonical ristretto255 encoding.
pub type Point = [u8; 32];
/// A set element as published by the sender: `k * H(y)`, compressed.
pub type Element = [u8; 32];
/// A serialized DLEQ proof: the scalars `c` and `s`, 32 bytes each, little endian.
pub type Proof = [u8; 64];

/// Cipher suite identifier, reported by `GetInfo`.
pub const SUITE: &str = "blindmatch-v1-voprf-ristretto255-sha512";

/// Largest batch covered by one DLEQ proof: RFC 9497 indexes elements with 2 bytes.
pub const MAX_BATCH: usize = u16::MAX as usize;

/// `contextString` of RFC 9497 section 3.1: "OPRFV1-" || I2OSP(mode, 1) || "-" || identifier.
/// Mode 0x01 is VOPRF.
const CONTEXT: &[u8] = b"OPRFV1-\x01-ristretto255-SHA512";

fn dst(prefix: &str) -> Vec<u8> {
    [prefix.as_bytes(), CONTEXT].concat()
}

// ---- hashing ----------------------------------------------------------------

/// `expand_message_xmd` with SHA-512 (RFC 9380 section 5.3.1). `dst` must be at most 255 bytes.
fn expand_message_xmd(msg: &[u8], dst: &[u8], len: usize) -> Vec<u8> {
    const B: usize = 64; // SHA-512 output size
    const R: usize = 128; // SHA-512 block size
    let ell = len.div_ceil(B);
    assert!(ell <= 255 && len <= u16::MAX as usize && dst.len() <= 255);
    let mut dst_prime = dst.to_vec();
    dst_prime.push(dst.len() as u8);

    let mut h = Sha512::new();
    h.update([0u8; R]);
    h.update(msg);
    h.update((len as u16).to_be_bytes());
    h.update([0u8]);
    h.update(&dst_prime);
    let b0: [u8; B] = h.finalize().into();

    let mut h = Sha512::new();
    h.update(b0);
    h.update([1u8]);
    h.update(&dst_prime);
    let mut bi: [u8; B] = h.finalize().into();

    let mut out = Vec::with_capacity(ell * B);
    out.extend_from_slice(&bi);
    for i in 2..=ell {
        let mut x = [0u8; B];
        for (j, b) in x.iter_mut().enumerate() {
            *b = b0[j] ^ bi[j];
        }
        let mut h = Sha512::new();
        h.update(x);
        h.update([i as u8]);
        h.update(&dst_prime);
        bi = h.finalize().into();
        out.extend_from_slice(&bi);
    }
    out.truncate(len);
    out
}

/// RFC 9497 `HashToGroup` for ristretto255-SHA512.
pub fn hash_to_group(input: &[u8]) -> RistrettoPoint {
    let uniform = expand_message_xmd(input, &dst("HashToGroup-"), 64);
    RistrettoPoint::from_uniform_bytes(uniform.as_slice().try_into().unwrap())
}

/// RFC 9497 `HashToScalar` for ristretto255-SHA512 (512 bits, little endian, reduced mod l).
fn hash_to_scalar(msg: &[u8]) -> Scalar {
    let uniform = expand_message_xmd(msg, &dst("HashToScalar-"), 64);
    Scalar::from_bytes_mod_order_wide(uniform.as_slice().try_into().unwrap())
}

fn i2osp2(n: usize) -> [u8; 2] {
    (n as u16).to_be_bytes()
}

// ---- points and scalars -------------------------------------------------------

/// Decode a point, rejecting non canonical encodings, non points and the identity.
pub fn decode(bytes: &Point) -> Result<RistrettoPoint> {
    let p = CompressedRistretto(*bytes)
        .decompress()
        .ok_or(Error::InvalidPoint)?;
    if p.is_identity() {
        return Err(Error::InvalidPoint);
    }
    Ok(p)
}

fn decode_all(points: &[Point]) -> Result<Vec<RistrettoPoint>> {
    points.par_iter().map(decode).collect()
}

fn random_scalar() -> Scalar {
    loop {
        // 512 uniform bits reduced mod l: bias below 2^-250.
        let mut wide = [0u8; 64];
        OsRng.fill_bytes(&mut wide);
        let s = Scalar::from_bytes_mod_order_wide(&wide);
        wide.zeroize();
        if s != Scalar::ZERO {
            return s;
        }
    }
}

/// Multi scalar multiplication over public data, split across threads.
fn msm(scalars: &[Scalar], points: &[RistrettoPoint]) -> RistrettoPoint {
    const PART: usize = 2048;
    scalars
        .par_chunks(PART)
        .zip(points.par_chunks(PART))
        .map(|(s, p)| RistrettoPoint::vartime_multiscalar_mul(s, p))
        .reduce(RistrettoPoint::identity, |a, b| a + b)
}

// ---- keys ----------------------------------------------------------------------

/// The sender's secret key. Wiped from memory on drop.
#[derive(Clone)]
pub struct SecretKey(Scalar);

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SecretKey {
    pub fn generate() -> Self {
        SecretKey(random_scalar())
    }

    /// Restore a key saved with `to_bytes`. Fails unless the bytes are a canonical non zero scalar.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self> {
        let s: Option<Scalar> = Scalar::from_canonical_bytes(*bytes).into();
        match s {
            Some(s) if s != Scalar::ZERO => Ok(SecretKey(s)),
            _ => Err(Error::Protocol("not a valid secret key".into())),
        }
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    /// `k * G`, the key that lets receivers verify evaluations.
    pub fn public_key(&self) -> Point {
        (self.0 * RISTRETTO_BASEPOINT_POINT).compress().to_bytes()
    }

    /// `k * H(item)` for every item: the sender's set elements.
    pub fn elements(&self, items: &[&[u8]]) -> Result<Vec<Element>> {
        items
            .par_iter()
            .map(|item| {
                let p = self.0 * hash_to_group(item);
                if p.is_identity() {
                    return Err(Error::Protocol("item hashes to the identity".into()));
                }
                Ok(p.compress().to_bytes())
            })
            .collect()
    }

    /// `k * C[i]` for every blinded element, in order.
    pub fn evaluate(&self, blinded: &[Point]) -> Result<Vec<Point>> {
        Ok(self.evaluate_points(&decode_all(blinded)?))
    }

    fn evaluate_points(&self, points: &[RistrettoPoint]) -> Vec<Point> {
        points
            .par_iter()
            .map(|c| (self.0 * c).compress().to_bytes())
            .collect()
    }

    /// RFC 9497 `BlindEvaluate` for a batch: the evaluations plus one DLEQ proof for all of them.
    /// `blinded` must have between 1 and `MAX_BATCH` elements.
    pub fn evaluate_with_proof(&self, blinded: &[Point]) -> Result<(Vec<Point>, Proof)> {
        self.evaluate_with_proof_using(blinded, random_scalar())
    }

    fn evaluate_with_proof_using(
        &self,
        blinded: &[Point],
        mut r: Scalar,
    ) -> Result<(Vec<Point>, Proof)> {
        check_batch(blinded.len())?;
        let c_pts = decode_all(blinded)?;
        let evaluated = self.evaluate_points(&c_pts);
        let proof = self.generate_proof(&self.public_key(), blinded, &c_pts, &evaluated, &r);
        r.zeroize(); // the proof nonce must never be reused or recovered
        Ok((evaluated, proof))
    }

    /// RFC 9497 `GenerateProof` with `ComputeCompositesFast`.
    fn generate_proof(
        &self,
        pk: &Point,
        c: &[Point],
        c_pts: &[RistrettoPoint],
        d: &[Point],
        r: &Scalar,
    ) -> Proof {
        let ds = composite_scalars(pk, c, d);
        let m = msm(&ds, c_pts);
        let z = self.0 * m;
        let t2 = r * RISTRETTO_BASEPOINT_POINT;
        let t3 = r * m;
        let ch = challenge(pk, &m, &z, &t2, &t3);
        let s = r - ch * self.0;
        let mut proof = [0u8; 64];
        proof[..32].copy_from_slice(&ch.to_bytes());
        proof[32..].copy_from_slice(&s.to_bytes());
        proof
    }
}

fn check_batch(n: usize) -> Result<()> {
    if n == 0 || n > MAX_BATCH {
        return Err(Error::Protocol(format!(
            "batch must have 1 to {MAX_BATCH} elements, got {n}"
        )));
    }
    Ok(())
}

/// The `d_i` coefficients of `ComputeComposites` (RFC 9497 section 2.2.1).
fn composite_scalars(pk: &Point, c: &[Point], d: &[Point]) -> Vec<Scalar> {
    let seed_dst = dst("Seed-");
    let mut h = Sha512::new();
    h.update(i2osp2(32));
    h.update(pk);
    h.update(i2osp2(seed_dst.len()));
    h.update(&seed_dst);
    let seed: [u8; 64] = h.finalize().into();

    c.par_iter()
        .zip(d.par_iter())
        .enumerate()
        .map(|(i, (ci, di))| {
            let mut t = Vec::with_capacity(2 + 64 + 2 + 2 + 32 + 2 + 32 + 9);
            t.extend_from_slice(&i2osp2(64));
            t.extend_from_slice(&seed);
            t.extend_from_slice(&i2osp2(i));
            t.extend_from_slice(&i2osp2(32));
            t.extend_from_slice(ci);
            t.extend_from_slice(&i2osp2(32));
            t.extend_from_slice(di);
            t.extend_from_slice(b"Composite");
            hash_to_scalar(&t)
        })
        .collect()
}

fn challenge(
    pk: &Point,
    m: &RistrettoPoint,
    z: &RistrettoPoint,
    t2: &RistrettoPoint,
    t3: &RistrettoPoint,
) -> Scalar {
    let mut t = Vec::with_capacity(5 * 34 + 9);
    t.extend_from_slice(&i2osp2(32));
    t.extend_from_slice(pk);
    for p in [m, z, t2, t3] {
        t.extend_from_slice(&i2osp2(32));
        t.extend_from_slice(&p.compress().to_bytes());
    }
    t.extend_from_slice(b"Challenge");
    hash_to_scalar(&t)
}

/// RFC 9497 `VerifyProof`: checks that every `D[i]` is `k * C[i]` for the `k` behind `pk`.
pub fn verify_proof(
    pk: &Point,
    blinded: &[Point],
    evaluated: &[Point],
    proof: &Proof,
) -> Result<()> {
    if blinded.len() != evaluated.len() {
        return Err(Error::Verification);
    }
    check_batch(blinded.len())?;
    let pk_pt = decode(pk)?;
    let c_pts = decode_all(blinded)?;
    let d_pts = decode_all(evaluated)?;
    let c: Option<Scalar> = Scalar::from_canonical_bytes(proof[..32].try_into().unwrap()).into();
    let s: Option<Scalar> = Scalar::from_canonical_bytes(proof[32..].try_into().unwrap()).into();
    let (Some(c), Some(s)) = (c, s) else {
        return Err(Error::Verification);
    };

    let ds = composite_scalars(pk, blinded, evaluated);
    let m = msm(&ds, &c_pts);
    let z = msm(&ds, &d_pts);
    let t2 = s * RISTRETTO_BASEPOINT_POINT + c * pk_pt;
    let t3 = s * m + c * z;
    if challenge(pk, &m, &z, &t2, &t3) == c {
        Ok(())
    } else {
        Err(Error::Verification)
    }
}

// ---- receiver side ---------------------------------------------------------------

/// Blinding scalars, wiped from memory on drop.
pub struct Blinds {
    /// One blind per input (empty when a single blind is shared).
    scalars: Vec<Scalar>,
    /// The blind shared by all inputs, for cardinality.
    shared: Option<Scalar>,
}

impl Drop for Blinds {
    fn drop(&mut self) {
        self.scalars.zeroize();
        self.shared.zeroize();
    }
}

/// RFC 9497 `Blind` for every input. With `shared` all inputs use one blind (needed for
/// cardinality, where the sender shuffles the response); otherwise each gets its own.
pub fn blind(inputs: &[&[u8]], shared: bool) -> Result<(Blinds, Vec<Point>)> {
    let shared_blind = shared.then(random_scalar);
    let pairs: Vec<(Scalar, Point)> = inputs
        .par_iter()
        .map(|input| {
            let r = shared_blind.unwrap_or_else(random_scalar);
            let p = r * hash_to_group(input);
            if p.is_identity() {
                return Err(Error::Protocol("item hashes to the identity".into()));
            }
            Ok((r, p.compress().to_bytes()))
        })
        .collect::<Result<_>>()?;
    let (mut scalars, points): (Vec<Scalar>, Vec<Point>) = pairs.into_iter().unzip();
    if shared {
        scalars.zeroize();
        scalars.clear();
    }
    Ok((
        Blinds {
            scalars,
            shared: shared_blind,
        },
        points,
    ))
}

impl Blinds {
    /// Unblind the first `n` evaluations, in request order: `r_i^-1 * E_i`.
    /// Evaluations after the first `n` (padding) are skipped.
    pub fn unblind(&self, n: usize, evaluated: &[Point]) -> Result<Vec<Element>> {
        if self.shared.is_some() || evaluated.len() < n || self.scalars.len() < n {
            return Err(Error::Protocol("fewer evaluations than inputs".into()));
        }
        let mut inv = Zeroizing::new(self.scalars[..n].to_vec());
        Scalar::invert_batch_alloc(&mut inv);
        evaluated[..n]
            .par_iter()
            .zip(inv.par_iter())
            .map(|(e, inv)| {
                let e = decode(e)
                    .map_err(|_| Error::Protocol("sender returned an invalid point".into()))?;
                Ok((inv * e).compress().to_bytes())
            })
            .collect()
    }

    /// Unblind evaluations that may be in any order, using the shared blind.
    pub fn unblind_shared(&self, evaluated: &[Point]) -> Result<Vec<Element>> {
        let Some(shared) = &self.shared else {
            return Err(Error::Protocol("blinds are not shared".into()));
        };
        let inv = Zeroizing::new(shared.invert());
        evaluated
            .par_iter()
            .map(|e| {
                let e = decode(e)
                    .map_err(|_| Error::Protocol("sender returned an invalid point".into()))?;
                Ok((*inv * e).compress().to_bytes())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9497 `Finalize`, used only to check the unblinded elements against the RFC outputs.
    fn finalize_hash(input: &[u8], unblinded: &Point) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(i2osp2(input.len()));
        h.update(input);
        h.update(i2osp2(32));
        h.update(unblinded);
        h.update(b"Finalize");
        h.finalize().into()
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }
    fn p(s: &str) -> Point {
        h(s).try_into().unwrap()
    }
    fn scalar(s: &str) -> Scalar {
        Scalar::from_canonical_bytes(h(s).try_into().unwrap()).unwrap()
    }

    struct Vector {
        input: Vec<Vec<u8>>,
        blind: Vec<Scalar>,
        blinded: Vec<Point>,
        evaluated: Vec<Point>,
        proof: Proof,
        proof_r: Scalar,
        output: Vec<Vec<u8>>,
    }

    fn vectors() -> (SecretKey, Point, Vec<Vector>) {
        let text = include_str!("test_vectors/rfc9497_voprf_ristretto255.txt");
        let mut key = None;
        let mut pk = None;
        let mut out = Vec::new();
        let mut cur: Option<std::collections::HashMap<String, String>> = None;
        let finish = |m: Option<std::collections::HashMap<String, String>>,
                      out: &mut Vec<Vector>| {
            if let Some(m) = m {
                let list = |k: &str| -> Vec<Vec<u8>> { m[k].split(',').map(h).collect() };
                out.push(Vector {
                    input: list("Input"),
                    blind: list("Blind")
                        .iter()
                        .map(|b| scalar(&hex::encode(b)))
                        .collect(),
                    blinded: list("BlindedElement")
                        .into_iter()
                        .map(|b| b.try_into().unwrap())
                        .collect(),
                    evaluated: list("EvaluationElement")
                        .into_iter()
                        .map(|b| b.try_into().unwrap())
                        .collect(),
                    proof: h(&m["Proof"]).try_into().unwrap(),
                    proof_r: scalar(&m["ProofRandomScalar"]),
                    output: list("Output"),
                });
            }
        };
        for line in text.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            if line == "[vector]" {
                finish(cur.take(), &mut out);
                cur = Some(Default::default());
                continue;
            }
            let (k, v) = line.split_once(" = ").unwrap();
            match (&mut cur, k) {
                (None, "skSm") => {
                    key = Some(SecretKey::from_bytes(&h(v).try_into().unwrap()).unwrap())
                }
                (None, "pkSm") => pk = Some(p(v)),
                (Some(m), _) => {
                    m.insert(k.to_string(), v.to_string());
                }
                _ => {}
            }
        }
        finish(cur.take(), &mut out);
        (key.unwrap(), pk.unwrap(), out)
    }

    #[test]
    fn rfc9497_public_key() {
        let (key, pk, _) = vectors();
        assert_eq!(key.public_key(), pk);
    }

    #[test]
    fn rfc9497_blind_evaluate_proof_and_output() {
        let (key, pk, vs) = vectors();
        assert_eq!(vs.len(), 3);
        for v in &vs {
            // Blind: HashToGroup and scalar multiplication.
            for ((input, blind), expected) in v.input.iter().zip(&v.blind).zip(&v.blinded) {
                let blinded = (blind * hash_to_group(input)).compress().to_bytes();
                assert_eq!(&blinded, expected, "BlindedElement");
            }
            // Evaluate and prove, with the RFC's fixed proof randomness.
            let (evaluated, proof) = key
                .evaluate_with_proof_using(&v.blinded, v.proof_r)
                .unwrap();
            assert_eq!(evaluated, v.evaluated, "EvaluationElement");
            assert_eq!(proof, v.proof, "Proof");
            // The RFC proof verifies, and so does ours.
            verify_proof(&pk, &v.blinded, &v.evaluated, &v.proof).unwrap();
            // Finalize: unblind and hash.
            for (i, input) in v.input.iter().enumerate() {
                let n = v.blind[i].invert() * decode(&v.evaluated[i]).unwrap();
                let full = finalize_hash(input, &n.compress().to_bytes());
                assert_eq!(full.to_vec(), v.output[i], "Output");
                // The sender's own computation yields the same element.
                let el = key.elements(&[input.as_slice()]).unwrap()[0];
                assert_eq!(el, n.compress().to_bytes());
            }
        }
    }

    #[test]
    fn rfc9497_unblind_api() {
        // The receiver API reproduces the RFC unblinded elements for the batch vector.
        let (_, _, vs) = vectors();
        let v = &vs[2];
        let blinds = Blinds {
            scalars: v.blind.clone(),
            shared: None,
        };
        let elements = blinds.unblind(2, &v.evaluated).unwrap();
        for ((el, input), output) in elements.iter().zip(&v.input).zip(&v.output) {
            assert_eq!(finalize_hash(input, el).to_vec(), *output);
        }
        // Padding evaluations after the real ones are ignored.
        assert_eq!(blinds.unblind(1, &v.evaluated).unwrap().len(), 1);
    }

    #[test]
    fn shared_blind_survives_shuffling() {
        let key = SecretKey::generate();
        let items: Vec<Vec<u8>> = (0..50u8).map(|i| vec![i]).collect();
        let refs: Vec<&[u8]> = items.iter().map(|i| i.as_slice()).collect();
        let (blinds, request) = blind(&refs, true).unwrap();
        let mut evaluated = key.evaluate(&request).unwrap();
        evaluated.reverse();
        let mut got = blinds.unblind_shared(&evaluated).unwrap();
        let mut want = key.elements(&refs).unwrap();
        got.sort();
        want.sort();
        assert_eq!(got, want);
        assert!(blinds.unblind(50, &evaluated).is_err()); // wrong mode
    }

    #[test]
    fn empty_sets_with_shared_blind() {
        // Found by proptest: an empty cardinality receiver once panicked.
        let key = SecretKey::generate();
        let (blinds, request) = blind(&[], true).unwrap();
        assert!(request.is_empty());
        assert!(blinds
            .unblind_shared(&key.evaluate(&request).unwrap())
            .unwrap()
            .is_empty());
        let (blinds, _) = blind(&[], false).unwrap();
        assert!(blinds.unblind(0, &[]).unwrap().is_empty());
    }

    #[test]
    fn expand_message_xmd_properties() {
        // Lengths below, at and above one digest, and a multi block output.
        for len in [1usize, 32, 64, 65, 128, 200] {
            let a = expand_message_xmd(b"msg", b"DST", len);
            assert_eq!(a.len(), len);
            assert_eq!(a, expand_message_xmd(b"msg", b"DST", len));
        }
        assert_ne!(
            expand_message_xmd(b"a", b"DST", 64),
            expand_message_xmd(b"b", b"DST", 64)
        );
        assert_ne!(
            expand_message_xmd(b"a", b"D1", 64),
            expand_message_xmd(b"a", b"D2", 64)
        );
        // The output length is bound into the hash.
        assert_ne!(
            expand_message_xmd(b"a", b"DST", 64)[..32],
            expand_message_xmd(b"a", b"DST", 32)[..]
        );
    }

    #[test]
    fn tampering_is_detected() {
        let key = SecretKey::generate();
        let pk = key.public_key();
        let blinded: Vec<Point> = (0..20u8)
            .map(|i| hash_to_group(&[i]).compress().to_bytes())
            .collect();
        let (evaluated, proof) = key.evaluate_with_proof(&blinded).unwrap();
        verify_proof(&pk, &blinded, &evaluated, &proof).unwrap();

        // A single changed evaluation.
        let other = SecretKey::generate();
        let mut bad = evaluated.clone();
        bad[7] = other.evaluate(&blinded[7..8]).unwrap()[0];
        assert!(matches!(
            verify_proof(&pk, &blinded, &bad, &proof),
            Err(Error::Verification)
        ));
        // Reordered evaluations.
        let mut swapped = evaluated.clone();
        swapped.swap(0, 1);
        assert!(verify_proof(&pk, &blinded, &swapped, &proof).is_err());
        // A different key.
        assert!(verify_proof(&other.public_key(), &blinded, &evaluated, &proof).is_err());
        // Altered proof bits, and non canonical scalars.
        for i in [0usize, 31, 32, 63] {
            let mut p2 = proof;
            p2[i] ^= 1;
            assert!(verify_proof(&pk, &blinded, &evaluated, &p2).is_err());
        }
        let mut huge = proof;
        huge[..32].copy_from_slice(&[0xff; 32]);
        assert!(verify_proof(&pk, &blinded, &evaluated, &huge).is_err());
        // Wrong lengths and empty batches.
        assert!(verify_proof(&pk, &blinded, &evaluated[..19], &proof).is_err());
        assert!(verify_proof(&pk, &[], &[], &proof).is_err());
    }

    #[test]
    fn invalid_points_are_rejected() {
        let key = SecretKey::generate();
        let mut non_canonical = [0xffu8; 32];
        non_canonical[31] = 0x7f;
        let mut odd = hash_to_group(b"p").compress().to_bytes();
        odd[0] |= 1; // ristretto encodings must be even
        for bad in [[0u8; 32], [0xffu8; 32], non_canonical, odd] {
            assert!(
                matches!(key.evaluate(&[bad]), Err(Error::InvalidPoint)),
                "{bad:?}"
            );
            assert!(matches!(
                key.evaluate_with_proof(&[bad]),
                Err(Error::InvalidPoint)
            ));
        }
        let good = hash_to_group(b"g").compress().to_bytes();
        let mut batch = vec![good; 3000];
        batch.push([0u8; 32]);
        assert!(key.evaluate(&batch).is_err());
    }

    #[test]
    fn key_serialization() {
        let k = SecretKey::generate();
        let again = SecretKey::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(k.public_key(), again.public_key());
        assert!(SecretKey::from_bytes(&[0u8; 32]).is_err());
        assert!(SecretKey::from_bytes(&[0xffu8; 32]).is_err()); // not reduced
    }

    #[test]
    fn batch_limits() {
        let k = SecretKey::generate();
        assert!(k.evaluate_with_proof(&[]).is_err());
    }
}
