use std::fmt::Debug;

use yggdrasil_types::{PrivateKey, PublicKey, Signature};
use yggdrasil_wire::{
    PathBroken, PathLookup, PathNotify, PathNotifyInfo, RouterAnnounce, RouterSigReq, RouterSigRes,
    Traffic, WireDecode, WireEncode,
};

fn encode<T: WireEncode>(value: &T) -> Vec<u8> {
    let mut bytes = vec![0xa5];
    value.wire_encode(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 1 + value.wire_size());
    assert_eq!(bytes.remove(0), 0xa5);
    bytes
}

fn check_packet<T: WireEncode + WireDecode + Debug + PartialEq>(value: &T, strict: bool) {
    let mut bytes = encode(value);
    for cut in 0..bytes.len() {
        assert!(T::wire_decode(&mut &bytes[..cut]).is_err(), "cut at {cut}");
    }
    let mut data = bytes.as_slice();
    assert_eq!(&T::wire_decode(&mut data).unwrap(), value);
    assert!(data.is_empty());
    bytes.push(0xa5);
    let mut data = bytes.as_slice();
    let decoded = T::wire_decode(&mut data);
    if strict {
        assert!(decoded.is_err());
    } else {
        assert_eq!(&decoded.unwrap(), value);
    }
    assert_eq!(data, [0xa5]);
}

#[test]
fn signed_path_bytes_are_exactly_the_encoded_sequence_and_terminated_coordinates() {
    let key = PrivateKey::from_seed(&[42; 32]);
    let mut info = PathNotifyInfo {
        seq: 300,
        path: vec![1, 128, 16384],
        sig: Signature::default(),
    };
    info.sign(&key);
    let fields = [0xac, 2, 1, 0x80, 1, 0x80, 0x80, 1, 0];
    assert_eq!(info.bytes_for_sig(), fields);
    let mut expected = fields.to_vec();
    expected.extend_from_slice(key.sign(&fields).as_bytes());
    assert_eq!(encode(&info), expected);
    assert!(info.verify(&key.public_key()));
    check_packet(&info, true);
    let mut changed = info.clone();
    changed.path.push(1);
    assert!(!changed.verify(&key.public_key()));
    changed = info.clone();
    changed.seq += 1;
    assert!(!changed.verify(&key.public_key()));

    let source = key.public_key();
    let dest = PublicKey::from([3; 32]);
    let path = vec![127, 128];
    let watermark = u64::MAX;
    check_packet(
        &PathLookup {
            source,
            dest,
            from: path.clone(),
        },
        true,
    );
    check_packet(
        &PathBroken {
            source,
            dest,
            path: path.clone(),
            watermark,
        },
        true,
    );
    check_packet(
        &PathNotify {
            source,
            dest,
            path,
            watermark,
            info,
        },
        true,
    );
}

#[test]
fn nested_router_fields_leave_the_next_field_for_their_caller() {
    let key = PrivateKey::from_seed(&[7; 32]);
    let node = key.public_key();
    let req = RouterSigReq::new(300, u64::MAX);
    check_packet(&req, false);
    let res = RouterSigRes::signed(req, 0, &node, &key);
    check_packet(&res, false);
    let ann = RouterAnnounce {
        key: node,
        parent: node,
        sig: res.psig,
        sig_res: res,
    };
    check_packet(&ann, false);
}

#[test]
fn traffic_requires_the_full_header_and_owns_every_trailing_byte() {
    let source = PublicKey::from([1; 32]);
    let dest = PublicKey::from([2; 32]);
    let mut traffic = Traffic::new(source, dest, vec![]);
    traffic.path = vec![1, 129];
    traffic.from = vec![8];
    let mut bytes = encode(&traffic);
    for cut in 0..bytes.len() {
        assert!(Traffic::wire_decode(&mut &bytes[..cut]).is_err());
    }
    for payload in [vec![], vec![0xa5, 0, 255]] {
        traffic.payload = payload;
        bytes.extend_from_slice(&traffic.payload);
        let mut data = bytes.as_slice();
        assert_eq!(Traffic::wire_decode(&mut data).unwrap(), traffic);
        assert!(data.is_empty());
    }
}
