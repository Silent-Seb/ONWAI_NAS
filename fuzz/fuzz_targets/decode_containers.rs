//! The first octet picks the decoder; the rest is its input.
#![no_main]

use libfuzzer_sys::fuzz_target;
use nas_atsss::container::{AtsssContainer, EthernetMeasurementAssistance, IpMeasurementAssistance};
use nas_containers::sms::cp::CpMessage;
use nas_containers::sms::rp::RpMessage;
use nas_containers::sms::tpdu::{Body, Context, Tpdu};
use nas_policy::ursp::Ursp;
use nas_wire::IeValue;

fuzz_target!(|data: &[u8]| {
    let Some((&first, bytes)) = data.split_first() else {
        return;
    };
    match first % 8 {
        0 => {
            if let Ok(c) = AtsssContainer::decode(bytes) {
                let _ = c.to_value();
            }
        }
        1 => {
            let _ = IpMeasurementAssistance::decode_ip(bytes);
            let _ = EthernetMeasurementAssistance::decode_ethernet(bytes);
        }
        2 => {
            let _ = nas_atsss::pmfp::Message::decode(bytes).map(|m| m.encode());
        }
        3 => {
            let _ = Ursp::decode(bytes).map(|u| u.encode());
        }
        4 => {
            let _ = CpMessage::decode(bytes).map(|m| m.encode());
        }
        5 => {
            let _ = RpMessage::decode(bytes).map(|m| m.encode());
        }
        _ => {
            let context = Context { from_centre: first & 8 != 0, in_error: first & 16 != 0 };
            if let Ok(t) = Tpdu::decode(bytes, context) {
                if let Body::Deliver { user_data, data_coding_scheme, .. } | Body::Submit { user_data, data_coding_scheme, .. } =
                    &t.body
                {
                    let _ = (user_data.header(), user_data.text(*data_coding_scheme, t.has_header()));
                }
                let _ = t.encode();
            }
        }
    }
});
