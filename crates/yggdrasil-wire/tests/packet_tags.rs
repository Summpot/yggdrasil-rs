use yggdrasil_wire::{
    PathBroken, PathLookup, PathNotify, RouterAnnounce, RouterSigReq, RouterSigRes,
    SessionPacketType, Traffic, WirePacket, WirePacketType,
};

#[test]
fn every_typed_packet_has_its_historical_tag_and_unknown_values_stay_unknown() {
    let tags = [
        WirePacketType::Dummy,
        WirePacketType::KeepAlive,
        RouterSigReq::TYPE,
        RouterSigRes::TYPE,
        RouterAnnounce::TYPE,
        WirePacketType::ProtoBloomFilter,
        PathLookup::TYPE,
        PathNotify::TYPE,
        PathBroken::TYPE,
        Traffic::TYPE,
    ];
    let sessions = [
        SessionPacketType::Dummy,
        SessionPacketType::Init,
        SessionPacketType::Ack,
        SessionPacketType::Traffic,
    ];
    for byte in 0..=u8::MAX {
        let frame = WirePacketType::try_from(byte).ok();
        assert_eq!(frame.as_ref(), tags.get(byte as usize));
        if let Some(tag) = frame {
            assert_eq!(u8::from(tag), byte);
        }
        let session = SessionPacketType::try_from(byte).ok();
        assert_eq!(session.as_ref(), sessions.get(byte as usize));
        if let Some(tag) = session {
            assert_eq!(u8::from(tag), byte);
        }
    }
    assert_eq!(PathLookup::wire_type(), PathLookup::TYPE);
    assert_eq!(PathNotify::wire_type(), PathNotify::TYPE);
    assert_eq!(PathBroken::wire_type(), PathBroken::TYPE);
    assert_eq!(Traffic::wire_type(), Traffic::TYPE);
}
