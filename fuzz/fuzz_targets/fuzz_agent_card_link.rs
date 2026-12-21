#![no_main]
use libfuzzer_sys::fuzz_target;
use x0x::groups::card::AgentCard;

fuzz_target!(|data: &[u8]| {
    let _ = AgentCard::from_v3_bytes(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = AgentCard::from_link(s);
        let _ = x0x_identity::card_wire::decode_card_link_json(s);
    }
});
