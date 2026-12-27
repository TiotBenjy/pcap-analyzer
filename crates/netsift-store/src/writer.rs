//! The batched writer of the core ([`netsift_store_core::writer`]), writing [`StoreRecord`]s and
//! running [`SESSION_FINALIZERS`] after the last one.

pub use netsift_store_core::writer::{Abandon, FinalizeWatch, WriterConfig, WriterStats};

use crate::finalize::SESSION_FINALIZERS;
use crate::records::StoreRecord;
use crate::{Result, Session};

/// Cloneable handle used by producers to feed the writer.
pub type StoreSender = netsift_store_core::StoreSender<StoreRecord>;

/// Owner of the writer thread.
#[derive(Debug)]
pub struct StoreWriter(netsift_store_core::StoreWriter<StoreRecord>);

impl StoreWriter {
    /// Moves the session connection to a new writer thread (see
    /// [`netsift_store_core::StoreWriter::spawn`]), which runs [`SESSION_FINALIZERS`] after the
    /// last record.
    pub fn spawn(session: Session, config: WriterConfig) -> Result<Self> {
        netsift_store_core::StoreWriter::spawn(session, config, SESSION_FINALIZERS).map(Self)
    }

    /// Progress of the end-of-import steps, published by the writer thread while they run.
    pub fn finalize_watch(&self) -> FinalizeWatch {
        self.0.finalize_watch()
    }

    /// Handle that stops the writer when its database is to be discarded (ADR-069).
    pub fn abandon_handle(&self) -> Abandon {
        self.0.abandon_handle()
    }

    /// A new producer handle.
    pub fn sender(&self) -> StoreSender {
        self.0.sender()
    }

    /// Sends one record (see [`StoreSender::send`]).
    pub fn send(&self, record: StoreRecord) -> Result<()> {
        self.0.send(record)
    }

    /// Sends several records (see [`StoreSender::send_batch`]).
    pub fn send_batch(&self, records: Vec<StoreRecord>) -> Result<()> {
        self.0.send_batch(records)
    }

    /// Writes everything still queued, commits, closes the connection and returns the
    /// statistics, or the first error met by the writer.
    pub fn finish(self) -> Result<WriterStats> {
        self.0.finish()
    }
}
