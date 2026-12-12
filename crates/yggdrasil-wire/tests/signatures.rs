use yggdrasil_types::{PrivateKey, Signature};
use yggdrasil_wire::{RouterAnnounce, RouterSigReq, RouterSigRes, WireDecode, WireEncode};

#[test]
fn signatures_bind_both_keys_and_the_exact_encoded_fields() {
    let node = PrivateKey::generate();
    let parent = PrivateKey::generate();
    let req = RouterSigReq::new(128, 0);
    let mut res = RouterSigRes {
        req,
        port: 129,
        psig: Signature::default(),
    };
    let msg = res.bytes_for_sig(&node.public_key(), &parent.public_key());
    assert_eq!(&msg[..32], node.public_key().as_bytes());
    assert_eq!(&msg[32..64], parent.public_key().as_bytes());
    assert_eq!(&msg[64..], &[128, 1, 0, 129, 1]);
    res.psig = parent.sign(&msg);
    assert!(res.check(&node.public_key(), &parent.public_key()));
    assert!(!res.check(&parent.public_key(), &node.public_key()));

    let ann = RouterAnnounce {
        key: node.public_key(),
        parent: parent.public_key(),
        sig_res: res,
        sig: node.sign(&msg),
    };
    assert!(ann.check());
    let mut data = vec![];
    ann.wire_encode(&mut data).unwrap();
    assert_eq!(&data[..msg.len()], msg);
    for index in [0, 32, 64, 66, 67, msg.len(), data.len() - 1] {
        let mut bad = data.clone();
        bad[index] ^= 1;
        assert!(
            !RouterAnnounce::wire_decode(&mut bad.as_slice())
                .unwrap()
                .check()
        );
    }
}

#[test]
fn only_self_rooted_nodes_can_use_port_zero_even_with_correct_signatures() {
    let parent = PrivateKey::generate();
    for (node, expected) in [(&parent, true), (&PrivateKey::generate(), false)] {
        let mut res = RouterSigRes {
            req: RouterSigReq::new(1, 2),
            port: 0,
            psig: Signature::default(),
        };
        let msg = res.bytes_for_sig(&node.public_key(), &parent.public_key());
        res.psig = parent.sign(&msg);
        assert_eq!(
            res.check(&node.public_key(), &parent.public_key()),
            expected
        );
        let announcement = RouterAnnounce {
            key: node.public_key(),
            parent: parent.public_key(),
            sig_res: res,
            sig: node.sign(&msg),
        };
        assert_eq!(announcement.check(), expected);
    }
}
