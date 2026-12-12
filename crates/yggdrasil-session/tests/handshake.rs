//! The ciphertext was produced by the pre-refactor encoder with two RFC 8032
//! test keys. An encoder and decoder making the same mistake cannot pass this test.
use yggdrasil_crypto::ed_to_curve25519_secret;
use yggdrasil_session::{GroupAuth, SESSION_INIT_SIZE, SessionAck, SessionInit, SessionType};
use yggdrasil_types::{PrivateKey, PublicKey};
use yggdrasil_wire::SessionPacketType;

#[test]
fn authenticated_init_and_ack_accept_existing_ciphertext() {
    let from = PublicKey::from_bytes(
        &hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap(),
    )
    .unwrap();
    let receiver = PrivateKey::from_bytes(
        &hex::decode(concat!(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        ))
        .unwrap(),
    )
    .unwrap();
    let secret = ed_to_curve25519_secret(&receiver);
    let auth = GroupAuth::new("test");
    let mut data = hex::decode(concat!(
        "01d720b822a0273f23f407f64a56a4f46c644e4ebe20589338464d8981ea4a5a",
        "77bce433c1d3541864e160bb0cbfc412c52a7a4404b278a88f615e6ee8ff44b9",
        "400103d97f554cda826325bcdf42fdabebc7243aeb8e554dda6b887f815da588",
        "da367374d13008c6907ec21d5a9c0196bac5c54f33cfb79e749da988a3e2379e",
        "e54bc5e67a0502d2501ccef30d37670a6568845123dcb25d691863e095dbc3a3",
        "c0eca7ba677503973bd9036e0ef4d30ab7e98e5861ae867a9d243b4930bfed31",
        "1b",
    ))
    .unwrap();

    assert_eq!(data.len(), SESSION_INIT_SIZE);
    let init = SessionInit::decrypt(&secret, &from, &data, &auth).unwrap();
    assert_eq!(init.current.as_bytes(), &[0x55; 32]);
    assert_eq!(init.next.as_bytes(), &[0xaa; 32]);
    assert_eq!(init.key_seq, 511);
    assert_eq!(init.seq, 0x0102030405060708);
    assert!(SessionInit::decrypt(&secret, &PublicKey::default(), &data, &auth).is_none());
    assert!(SessionAck::decrypt(&secret, &from, &data, &auth).is_none());
    data[0] = 2;
    let ack = SessionAck::decrypt(&secret, &from, &data, &auth).unwrap();
    assert_eq!(ack.inner.seq, init.seq);
    assert!(SessionAck::decrypt(&secret, &from, &data, &GroupAuth::default()).is_none());
    assert!(SessionAck::decrypt(&secret, &from, &data[1..], &auth).is_none());
    data[65] ^= 1;
    assert!(SessionAck::decrypt(&secret, &from, &data, &auth).is_none());
}

#[test]
fn session_and_wire_agree_on_all_tags() {
    for byte in 0..=u8::MAX {
        let session = SessionType::from_byte(byte);
        let wire = SessionPacketType::try_from(byte).ok();
        assert_eq!(session.map(|s| s as u8), wire.map(u8::from));
        assert_eq!(wire.is_some(), byte < 4);
    }
    assert_eq!(SessionType::from_byte(0), Some(SessionType::Dummy));
    assert_eq!(SessionType::from_byte(1), Some(SessionType::Init));
    assert_eq!(SessionType::from_byte(2), Some(SessionType::Ack));
    assert_eq!(SessionType::from_byte(3), Some(SessionType::Traffic));
}
