//! Test harness of the group crates (feature `test-util`): feeds synthetic packets through a
//! flow table into one analyzer.

use netsift_dissect::Decoded;
use netsift_fixtures::Packet;
use netsift_flow::{Direction, FlowConfig, FlowCtx, FlowSink, FlowTable, PacketCtx, StreamCtx};

use crate::analyzer::Analyzer;

struct Sink<'a, R> {
    analyzer: &'a mut dyn Analyzer<R>,
    out: Vec<R>,
}

impl<R> FlowSink for Sink<'_, R> {
    fn on_packet(&mut self, ctx: &PacketCtx, pkt: &Decoded<'_>) {
        self.analyzer.on_packet(ctx, pkt, &mut self.out);
    }
    fn on_stream(&mut self, ctx: &StreamCtx, dir: Direction, data: &[u8]) {
        self.analyzer.on_stream(ctx, dir, data, &mut self.out);
    }
    fn on_flow_end(&mut self, ctx: &FlowCtx) {
        self.analyzer.on_flow_end(ctx, &mut self.out);
    }
}

/// Runs `packets` (in time order) through a default flow table into `analyzer`, then ends every
/// flow and the analyzer; returns the emitted records.
pub fn run<R>(analyzer: &mut dyn Analyzer<R>, packets: &[Packet]) -> Vec<R> {
    let mut table = FlowTable::new(FlowConfig::default());
    let mut sink = Sink {
        analyzer,
        out: Vec::new(),
    };
    for (frame, p) in packets.iter().enumerate() {
        let wire_len = u32::try_from(p.data.len()).unwrap_or(u32::MAX);
        table.process(
            p.ts_ns,
            0,
            frame as u64,
            p.linktype,
            wire_len,
            &p.data,
            &mut sink,
        );
    }
    table.finish(&mut sink);
    sink.analyzer.finish(&mut sink.out);
    sink.out
}

/// Runs `packets` through every analyzer of `shards` at once, as the shards of one import (bounds
/// shared between shards, ADR-023): each analyzer has its own flow table and sees every packet,
/// frame after frame, so that the flows of every shard are open together; `after(frame)` is
/// called once all of them processed the frame. Then ends every flow and analyzer; returns the
/// records of each shard.
pub fn run_shards<R>(
    shards: &mut [&mut dyn Analyzer<R>],
    packets: &[Packet],
    mut after: impl FnMut(usize),
) -> Vec<Vec<R>> {
    let mut tables: Vec<FlowTable> = shards
        .iter()
        .map(|_| FlowTable::new(FlowConfig::default()))
        .collect();
    let mut outs: Vec<Vec<R>> = shards.iter().map(|_| Vec::new()).collect();
    for (frame, p) in packets.iter().enumerate() {
        let wire_len = u32::try_from(p.data.len()).unwrap_or(u32::MAX);
        for ((analyzer, table), out) in shards.iter_mut().zip(&mut tables).zip(&mut outs) {
            let mut sink = Sink {
                analyzer: &mut **analyzer,
                out: std::mem::take(out),
            };
            table.process(
                p.ts_ns,
                0,
                frame as u64,
                p.linktype,
                wire_len,
                &p.data,
                &mut sink,
            );
            *out = sink.out;
        }
        after(frame);
    }
    for ((analyzer, table), out) in shards.iter_mut().zip(&mut tables).zip(&mut outs) {
        let mut sink = Sink {
            analyzer: &mut **analyzer,
            out: std::mem::take(out),
        };
        table.finish(&mut sink);
        sink.analyzer.finish(&mut sink.out);
        *out = sink.out;
    }
    outs
}
