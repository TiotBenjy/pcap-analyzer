//! The analyzer trait (frozen at the end of phase 1, see `docs/ARCHITECTURE.md`), generic over
//! the record type since P5.23 (ADR-034).
//!
//! Each group crate (`netsift-analyze-local`, `-web`, `-files`, `-messaging`, `-traffic`)
//! implements [`Analyzer<R>`] with its own record enum (`WebRecord`...). The registry crate
//! (`netsift-analyze`) assembles the application-wide `Record` enum from the group enums and wraps
//! every analyzer with [`lift`] into an `Analyzer<Record>`: adding a record variant to a group only
//! recompiles that group and the crates above it, never the other groups.

use std::fmt;
use std::marker::PhantomData;

use netsift_dissect::Decoded;
use netsift_flow::{Direction, FlowCtx, PacketCtx, StreamCtx};

/// Stable identifier of an analyzer (`"core"`, `"dns"`, `"http"`...): lower case, ASCII.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AnalyzerId(pub &'static str);

impl AnalyzerId {
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for AnalyzerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Reference to an extracted object stored in the session's `blobs/` directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlobRef {
    /// SHA-256 of the content, which is also its file name (`blobs/ab/abcdef...`).
    pub sha256: [u8; 32],
    /// Size of the content in bytes.
    pub size: u64,
}

impl BlobRef {
    /// Lower-case hexadecimal digest.
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;
        self.sha256
            .iter()
            .fold(String::with_capacity(64), |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            })
    }
}

/// Destination of the records `R` emitted by analyzers. The engine buffers them and forwards
/// them in batches to the single store writer.
///
/// A new method must be forwarded in `IntoSink` (below, used by [`lift`]), or lifted
/// analyzers silently get its default.
pub trait RecordSink<R> {
    fn emit(&mut self, record: R);

    /// Stores an extracted object (file, image, certificate...) and returns its reference, to
    /// be put in a record. Intended implementation (engine, task P3.6): the shard hashes the
    /// content and writes it under `blobs/` itself, deduplicated by SHA-256; blob contents never
    /// travel through the writer channel, only their [`BlobRef`]. Returns `None` when blobs
    /// are not supported (the default) or the object could not be stored: the analyzer then
    /// records the metadata without content.
    fn put_blob(&mut self, _data: &[u8]) -> Option<BlobRef> {
        None
    }

    /// Same as [`RecordSink::put_blob`] for extracted files that are not bounded by their
    /// analyzer (HTTP objects): the engine charges them to the blob budget of the session
    /// (`IngestOptions::max_blob_bytes`) and returns `None` once it is spent. Bounded
    /// metadata blobs (certificates) use `put_blob` and are never refused for budget.
    fn put_object(&mut self, data: &[u8]) -> Option<BlobRef> {
        self.put_blob(data)
    }
}

/// Collects records in memory (tests, small buffers).
impl<R> RecordSink<R> for Vec<R> {
    fn emit(&mut self, record: R) {
        self.push(record);
    }
}

/// A protocol analyzer emitting records of type `R` (its group's record enum).
///
/// - One instance per flow shard: an analyzer never shares mutable state with another shard.
///   Every packet of a flow (both directions, every IP fragment) reaches the same shard, in
///   capture order.
/// - All time is packet time (`ts_ns`), never the wall clock.
/// - Global aggregations (counters, top N) are done in SQL at read time: records must be
///   mergeable whatever the number of shards (see the merge rules of `netsift-store`).
/// - Captures are hostile input: never panic, bound every buffer.
///
/// A new method must be forwarded in `Lifted` (below, used by [`lift`]), or lifted analyzers
/// silently get its default.
pub trait Analyzer<R>: Send {
    /// Stable identifier, see [`AnalyzerId`].
    fn id(&self) -> AnalyzerId;

    /// Every decoded packet, after IP defragmentation.
    fn on_packet(&mut self, _ctx: &PacketCtx, _pkt: &Decoded<'_>, _out: &mut dyn RecordSink<R>) {}

    /// In-order reassembled TCP payload of one direction of a flow.
    fn on_stream(
        &mut self,
        _ctx: &StreamCtx,
        _dir: Direction,
        _data: &[u8],
        _out: &mut dyn RecordSink<R>,
    ) {
    }

    /// End of a flow (closed, timed out, evicted or end of capture), exactly once per flow.
    fn on_flow_end(&mut self, _ctx: &FlowCtx, _out: &mut dyn RecordSink<R>) {}

    /// End of the capture (or cancellation), after every flow has ended: flush what is left.
    fn finish(&mut self, _out: &mut dyn RecordSink<R>) {}
}

/// Wraps an analyzer of records `R` into an analyzer of records `O` (`O: From<R>`): what the
/// registry does with every group analyzer to get an `Analyzer<Record>`. Generic over the
/// concrete analyzer, so the calls into it stay static; each emitted record costs one `From`
/// conversion and one more indirect call.
pub fn lift<A, R, O>(analyzer: A) -> Box<dyn Analyzer<O>>
where
    A: Analyzer<R> + 'static,
    R: 'static,
    O: From<R> + 'static,
{
    Box::new(Lifted {
        inner: analyzer,
        record: PhantomData,
    })
}

/// See [`lift`].
struct Lifted<A, R> {
    inner: A,
    record: PhantomData<fn(R)>,
}

impl<A, R, O> Analyzer<O> for Lifted<A, R>
where
    A: Analyzer<R>,
    O: From<R>,
{
    fn id(&self) -> AnalyzerId {
        self.inner.id()
    }

    fn on_packet(&mut self, ctx: &PacketCtx, pkt: &Decoded<'_>, out: &mut dyn RecordSink<O>) {
        self.inner.on_packet(ctx, pkt, &mut IntoSink(out));
    }

    fn on_stream(
        &mut self,
        ctx: &StreamCtx,
        dir: Direction,
        data: &[u8],
        out: &mut dyn RecordSink<O>,
    ) {
        self.inner.on_stream(ctx, dir, data, &mut IntoSink(out));
    }

    fn on_flow_end(&mut self, ctx: &FlowCtx, out: &mut dyn RecordSink<O>) {
        self.inner.on_flow_end(ctx, &mut IntoSink(out));
    }

    fn finish(&mut self, out: &mut dyn RecordSink<O>) {
        self.inner.finish(&mut IntoSink(out));
    }
}

/// A sink of `O` seen as a sink of `R` (`O: From<R>`); blobs go through unchanged.
struct IntoSink<'a, O>(&'a mut dyn RecordSink<O>);

impl<R, O: From<R>> RecordSink<R> for IntoSink<'_, O> {
    fn emit(&mut self, record: R) {
        self.0.emit(O::from(record));
    }

    fn put_blob(&mut self, data: &[u8]) -> Option<BlobRef> {
        self.0.put_blob(data)
    }

    fn put_object(&mut self, data: &[u8]) -> Option<BlobRef> {
        self.0.put_object(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    enum Outer {
        Inner(u8),
    }

    impl From<u8> for Outer {
        fn from(v: u8) -> Self {
            Self::Inner(v)
        }
    }

    struct Emitter;

    impl Analyzer<u8> for Emitter {
        fn id(&self) -> AnalyzerId {
            AnalyzerId("emitter")
        }

        fn finish(&mut self, out: &mut dyn RecordSink<u8>) {
            out.emit(7);
            let blob = out.put_blob(b"blob").map(|b| b.size);
            let object = out.put_object(b"object").map(|b| b.size);
            out.emit(u8::try_from(blob.unwrap_or(0) + object.unwrap_or(0)).unwrap_or(0));
        }
    }

    /// Accepts blobs, refuses objects: shows that both calls reach the outer sink.
    #[derive(Default)]
    struct Outers(Vec<Outer>);

    impl RecordSink<Outer> for Outers {
        fn emit(&mut self, record: Outer) {
            self.0.push(record);
        }

        fn put_blob(&mut self, data: &[u8]) -> Option<BlobRef> {
            Some(BlobRef {
                sha256: [0; 32],
                size: data.len() as u64,
            })
        }

        fn put_object(&mut self, _data: &[u8]) -> Option<BlobRef> {
            None
        }
    }

    #[test]
    fn lifted_analyzer_converts_records_and_forwards_blobs() {
        let mut lifted: Box<dyn Analyzer<Outer>> = lift(Emitter);
        assert_eq!(lifted.id(), AnalyzerId("emitter"));
        let mut out = Outers::default();
        lifted.finish(&mut out);
        assert_eq!(out.0, vec![Outer::Inner(7), Outer::Inner(4)]);
    }

    #[test]
    fn blob_ref_hex() {
        let blob = BlobRef {
            sha256: [0xab; 32],
            size: 1,
        };
        assert_eq!(blob.to_hex(), "ab".repeat(32));
    }
}
