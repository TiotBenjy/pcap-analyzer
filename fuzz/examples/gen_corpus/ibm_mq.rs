//! `ibm_mq`: IBM MQ streams of the showcase, and segments written by hand (continued message,
//! version-4 object descriptor, transmission queue header), behind a selector byte (bit 7: pure
//! parser, else the `ibm_mq` analyzer).

use netsift_fixtures::ibm_mq::{self, wire};
use netsift_fuzz::push_segment;

use super::{Flow, Out, Result, Seeds, scenario, segments_of};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("ibm_mq", &ibm_mq::ibm_mq_showcase)],
    flow,
    handmade,
};

fn flow(out: &mut Out, name: &str, flow: &Flow) -> Result {
    let sport = flow.key.server.port;
    if flow.udp || !matches!(sport, ibm_mq::PORT | ibm_mq::CUSTOM_PORT) {
        return Ok(());
    }
    let segs = segments_of(flow);
    for sel in [u8::from(sport == ibm_mq::CUSTOM_PORT), 0x80] {
        let mut d = vec![sel];
        d.extend_from_slice(&segs);
        out.put("ibm_mq", name, &d)?;
    }
    Ok(())
}

fn handmade(out: &mut Out) -> Result {
    use wire::{Charset, IdSpec, MdSpec, OdSpec, Order, Tsh, seg};
    let (order, cs) = (Order::Big, Charset::Ascii);
    let id = Tsh::new(order, seg::INITIAL_DATA).encode(&IdSpec::new("A.SVRCONN", "QM").encode(order, cs));
    // MQPUT1 with a version-4 MQOD and a message longer than its segment.
    let od = OdSpec {
        version: 4,
        ..OdSpec::queue("Q.LONG")
    };
    let mut body = wire::api_header(order, 0, 0, 0, 0);
    body.extend(od.encode(order, cs));
    body.extend(MdSpec::datagram("u", 6, "a", 1).encode(order, cs));
    body.extend(wire::pmo(order, 3, 8, 0, cs));
    body.extend(70_000u32.to_be_bytes());
    body.extend([b'm'; 64]);
    let put1 = Tsh::new(order, seg::PUT1).conversation(1, 1).encode(&body);
    // Message channel segment.
    let mut xqh = wire::xqh(order, "Q", "QM2", &MdSpec::datagram("u", 6, "a", 2), cs);
    xqh.extend(b"data");
    let xqh = Tsh::new(order, seg::MESSAGE_DATA).encode(&xqh);
    for (name, client) in [("id", vec![id.clone()]), ("put1", vec![id.clone(), put1]), ("xqh", vec![id, xqh])] {
        // Parser (bit 7), then analyzer on port 1414.
        for sel in [0x80, 0x00] {
            let mut d = vec![sel];
            for s in &client {
                push_segment(&mut d, true, 0, s);
            }
            out.put("ibm_mq", name, &d)?;
        }
    }
    // TLS server names (bit 6 of the selector), from the IBM MQ documentation examples.
    for sni in [
        "to2e-qmgr1.chl.mq.ibm.com",
        "74-6f-2e-71-6d-67-72-1.chl.mq.ibm.com",
        "app12e-svrconn.chl.mq.ibm.com",
    ] {
        let mut d = vec![0x40];
        d.extend_from_slice(sni.as_bytes());
        out.put("ibm_mq", "sni", &d)?;
    }
    Ok(())
}
