#![no_main]
use libfuzzer_sys::fuzz_target;
use x0x::groups::card::{decode_card_link_json, AgentCard};

fuzz_target!(|data: &[u8]| {
    let _ = AgentCard::from_v3_bytes(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = AgentCard::from_link(s);
        let _ = decode_card_link_json(s);
    }
});
