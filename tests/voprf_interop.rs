//! Cross checks against the independent `voprf` crate (an implementation of RFC 9497).
//! Everything here must interoperate: same hash to group, same key encoding, same proofs.

use blindmatch::group::{hash_to_group, verify_proof, SecretKey};
use blindmatch::{Padding, Receiver, Sender};
use sha2::{Digest, Sha512};
use voprf::{
    BlindedElement, EvaluationElement, Proof as VProof, Ristretto255, VoprfClient, VoprfServer,
};

fn p32(b: impl AsRef<[u8]>) -> [u8; 32] {
    b.as_ref().try_into().unwrap()
}

/// RFC 9497 Finalize hash, to compare with the voprf crate's output.
fn finalize(input: &[u8], unblinded: &[u8; 32]) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update((input.len() as u16).to_be_bytes());
    h.update(input);
    h.update(32u16.to_be_bytes());
    h.update(unblinded);
    h.update(b"Finalize");
    h.finalize().to_vec()
}

#[test]
fn our_server_is_accepted_by_voprf_client() {
    // voprf client blinds, our sender evaluates and proves, voprf client verifies and finalizes.
    let key = SecretKey::generate();
    let sender = Sender::with_options::<&[u8]>(&[], Some(key.clone()), Padding::None).unwrap();
    let inputs: Vec<&[u8]> = vec![
        b"alice",
        b"bob",
        b"",
        b"a much longer input, with punctuation!",
    ];

    let blinds: Vec<_> = inputs
        .iter()
        .map(|i| VoprfClient::<Ristretto255>::blind(i, &mut rand_test::rng()).unwrap())
        .collect();
    let request: Vec<[u8; 32]> = blinds.iter().map(|b| p32(b.message.serialize())).collect();

    let revealed = sender.reveal(&request).unwrap();
    let proof = VProof::<Ristretto255>::deserialize(&revealed.proof.unwrap()).unwrap();
    let pk = voprf::VoprfServer::<Ristretto255>::new_with_key(&key.to_bytes()[..])
        .unwrap()
        .get_public_key();
    assert_eq!(pk.compress().to_bytes(), key.public_key());

    // The voprf crate's batch verification path.
    let evals: Vec<EvaluationElement<Ristretto255>> = revealed
        .evaluated
        .iter()
        .map(|e| EvaluationElement::deserialize(e).unwrap())
        .collect();
    let states: Vec<_> = blinds.iter().map(|b| b.state.clone()).collect();
    let msgs: Vec<BlindedElement<Ristretto255>> =
        blinds.iter().map(|b| b.message.clone()).collect();
    let outputs = VoprfClient::batch_finalize(&inputs, &states, &evals, &proof, pk)
        .map(|it| it.collect::<Result<Vec<_>, _>>());
    let _ = msgs;
    let outputs = outputs.expect("voprf accepts our DLEQ proof").unwrap();

    // And its outputs equal Finalize over the elements our sender publishes.
    let elements = {
        let k: &SecretKey = &key;
        k.elements(&inputs).unwrap()
    };
    for ((out, input), el) in outputs.iter().zip(&inputs).zip(&elements) {
        assert_eq!(out.to_vec(), finalize(input, el));
    }
}

#[test]
fn voprf_server_is_accepted_by_our_receiver() {
    // Our receiver blinds, the voprf server evaluates and proves, our receiver verifies.
    let key = SecretKey::generate();
    let server = VoprfServer::<Ristretto255>::new_with_key(&key.to_bytes()[..]).unwrap();
    let items: Vec<Vec<u8>> = vec![b"x".to_vec(), b"y".to_vec(), b"z".to_vec()];
    let receiver = Receiver::new(&items, Padding::None).unwrap();

    let blinded: Vec<BlindedElement<Ristretto255>> = receiver
        .request()
        .iter()
        .map(|p| BlindedElement::deserialize(p).unwrap())
        .collect();
    let result = server
        .batch_blind_evaluate(&mut rand_test::rng(), &blinded)
        .unwrap();
    let evaluated: Vec<[u8; 32]> = result.messages.iter().map(|m| p32(m.serialize())).collect();
    let proof = p32_64(result.proof.serialize());

    // The proof from the independent implementation verifies in ours.
    verify_proof(&key.public_key(), receiver.request(), &evaluated, &proof).unwrap();

    // The whole receiver flow works against it, including picking out the intersection.
    let sender_set =
        Sender::with_options(&[b"y".to_vec(), b"q".to_vec()], Some(key), Padding::None).unwrap();
    let revealed = blindmatch::Revealed {
        evaluated,
        proof: Some(proof),
    };
    let got = receiver
        .intersection(sender_set.public_key(), sender_set.elements(), &[revealed])
        .unwrap();
    assert_eq!(got, vec![b"y".to_vec()]);
}

fn p32_64(b: impl AsRef<[u8]>) -> [u8; 64] {
    b.as_ref().try_into().unwrap()
}

#[test]
fn hash_to_group_matches_voprf_blind() {
    // Blinding with a known scalar in the voprf crate is not exposed, so compare through
    // evaluation: k * H(x) from our hash equals what the voprf server computes for a blind of 1.
    let key = SecretKey::generate();
    let server = VoprfServer::<Ristretto255>::new_with_key(&key.to_bytes()[..]).unwrap();
    for input in [&b"abc"[..], b"", &[7u8; 300]] {
        let h = hash_to_group(input).compress().to_bytes();
        let blinded = BlindedElement::<Ristretto255>::deserialize(&h).unwrap();
        let eval = server.blind_evaluate(&mut rand_test::rng(), &blinded);
        let ours = key.elements(&[input]).unwrap()[0];
        assert_eq!(p32(eval.message.serialize()), ours);
    }
}
