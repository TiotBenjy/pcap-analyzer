//! Registry of the built-in analyzers, instantiated once per flow shard.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use netsift_analyze_core::analyzer::{Analyzer, AnalyzerId, lift};
use netsift_analyze_core::geo::GeoDb;
use netsift_analyze_files::{FilesConfig, ftp::FtpAnalyzer, smb::SmbAnalyzer};
use netsift_analyze_local::{
    LocalConfig, arp::ArpAnalyzer, ethernet::EthernetAnalyzer, ssdp::SsdpAnalyzer,
    wifi::WifiAnalyzer,
};
use netsift_analyze_messaging::{
    MessagingConfig, ibm_mq::IbmMqAnalyzer, mqtt::MqttAnalyzer, mqtt_sn::MqttSnAnalyzer,
    sip::SipAnalyzer, telnet::TelnetAnalyzer,
};
use netsift_analyze_traffic::{
    TrafficConfig, connections::ConnectionsAnalyzer, core::CoreAnalyzer,
    credentials::CredentialsAnalyzer, ports::PortsAnalyzer, servers::ServersAnalyzer,
};
use netsift_analyze_web::{WebConfig, dns::DnsAnalyzer, http::HttpAnalyzer, tls::TlsAnalyzer};

use crate::record::Record;

/// Settings and shared resources passed to every analyzer constructor: the settings of each
/// group crate (one field per analyzer inside), plus the resources shared by every shard. Built
/// with `AnalyzerConfig::default()` then field updates (the struct is non-exhaustive, so new
/// fields never break callers).
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct AnalyzerConfig {
    // --- per-group settings: registration point, one field per group crate, sorted ---
    pub files: FilesConfig,
    pub local: LocalConfig,
    pub messaging: MessagingConfig,
    pub traffic: TrafficConfig,
    pub web: WebConfig,
    // --- shared resources (read-only, shared by every shard), sorted ---
    /// `blobs/` directory of the session being imported (set by the engine).
    pub blobs_dir: Option<Arc<PathBuf>>,
    /// Country database (set by the engine when one is available): `hosts.country`.
    pub geo: Option<Arc<GeoDb>>,
}

impl AnalyzerConfig {
    /// Prepares the settings of one import run by `shards` shards: each shard gets its share of
    /// the global bounds (ADR-023) and the budgets shared between shards are fresh (ADR-032).
    /// Each group crate knows its own bounds.
    pub fn for_import(&mut self, shards: usize) {
        self.files.for_import(shards);
        self.local.for_import(shards);
        self.messaging.for_import(shards);
        self.traffic.for_import(shards);
        self.web.for_import(shards);
    }
}

/// Constructor of one analyzer instance. Closures may capture shared resources.
pub type Factory = Arc<dyn Fn(&AnalyzerConfig) -> Box<dyn Analyzer<Record>> + Send + Sync>;

/// Wraps a constructor into a [`Factory`].
pub fn factory(
    f: impl Fn(&AnalyzerConfig) -> Box<dyn Analyzer<Record>> + Send + Sync + 'static,
) -> Factory {
    Arc::new(f)
}

/// Built-in analyzers. Registration point: each analyzer adds **one line** in the sorted zone,
/// built from the settings of its group and lifted into an `Analyzer<Record>`.
fn builtin() -> Vec<(AnalyzerId, Factory)> {
    vec![
        (
            CoreAnalyzer::ID,
            factory(|c| lift(CoreAnalyzer::new(&c.traffic).with_geo(c.geo.clone()))),
        ),
        // --- analyzers: one line each, sorted alphabetically by id ---
        (
            ArpAnalyzer::ID,
            factory(|c| lift(ArpAnalyzer::new(&c.local))),
        ),
        (
            ConnectionsAnalyzer::ID,
            factory(|c| lift(ConnectionsAnalyzer::new(&c.traffic))),
        ),
        (
            CredentialsAnalyzer::ID,
            factory(|c| lift(CredentialsAnalyzer::new(&c.traffic))),
        ),
        (DnsAnalyzer::ID, factory(|c| lift(DnsAnalyzer::new(&c.web)))),
        (
            EthernetAnalyzer::ID,
            factory(|c| lift(EthernetAnalyzer::new(&c.local))),
        ),
        (
            FtpAnalyzer::ID,
            factory(|c| lift(FtpAnalyzer::new(&c.files))),
        ),
        (
            HttpAnalyzer::ID,
            factory(|c| lift(HttpAnalyzer::new(&c.web))),
        ),
        (
            IbmMqAnalyzer::ID,
            factory(|c| lift(IbmMqAnalyzer::new(&c.messaging))),
        ),
        (
            MqttAnalyzer::ID,
            factory(|c| lift(MqttAnalyzer::new(&c.messaging))),
        ),
        (
            MqttSnAnalyzer::ID,
            factory(|c| lift(MqttSnAnalyzer::new(&c.messaging))),
        ),
        (
            PortsAnalyzer::ID,
            factory(|c| lift(PortsAnalyzer::new(&c.traffic))),
        ),
        (
            ServersAnalyzer::ID,
            factory(|c| lift(ServersAnalyzer::new(&c.traffic))),
        ),
        (
            SipAnalyzer::ID,
            factory(|c| lift(SipAnalyzer::new(&c.messaging))),
        ),
        (
            SmbAnalyzer::ID,
            factory(|c| lift(SmbAnalyzer::new(&c.files))),
        ),
        (
            SsdpAnalyzer::ID,
            factory(|c| lift(SsdpAnalyzer::new(&c.local))),
        ),
        (
            TelnetAnalyzer::ID,
            factory(|c| lift(TelnetAnalyzer::new(&c.messaging))),
        ),
        (TlsAnalyzer::ID, factory(|c| lift(TlsAnalyzer::new(&c.web)))),
        (
            WifiAnalyzer::ID,
            factory(|c| lift(WifiAnalyzer::new(&c.local))),
        ),
    ]
}

/// The set of analyzers run by an import. Cheap to clone and shareable between threads: it
/// only holds constructors.
#[derive(Clone)]
pub struct Registry {
    config: AnalyzerConfig,
    factories: Vec<(AnalyzerId, Factory)>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registry")
            .field("config", &self.config)
            .field("analyzers", &self.ids())
            .finish_non_exhaustive()
    }
}

impl Default for Registry {
    fn default() -> Self {
        Self::builtin(AnalyzerConfig::default())
    }
}

impl Registry {
    /// Every built-in analyzer.
    pub fn builtin(config: AnalyzerConfig) -> Self {
        Self {
            config,
            factories: builtin(),
        }
    }

    /// No analyzer (add some with [`Registry::with`]).
    pub fn empty(config: AnalyzerConfig) -> Self {
        Self {
            config,
            factories: Vec::new(),
        }
    }

    /// Adds an analyzer (replaces a registered one with the same id).
    #[must_use]
    pub fn with(
        mut self,
        id: AnalyzerId,
        constructor: impl Fn(&AnalyzerConfig) -> Box<dyn Analyzer<Record>> + Send + Sync + 'static,
    ) -> Self {
        self.factories.retain(|(i, _)| *i != id);
        self.factories.push((id, factory(constructor)));
        self
    }

    /// Keeps only the analyzers whose id satisfies `keep`.
    #[must_use]
    pub fn filtered(mut self, keep: impl Fn(AnalyzerId) -> bool) -> Self {
        self.factories.retain(|(id, _)| keep(*id));
        self
    }

    /// Identifiers of the registered analyzers, in call order.
    pub fn ids(&self) -> Vec<AnalyzerId> {
        self.factories.iter().map(|(id, _)| *id).collect()
    }

    pub fn config(&self) -> &AnalyzerConfig {
        &self.config
    }

    /// Mutable settings (the engine sets the shared resources of the session).
    pub fn config_mut(&mut self) -> &mut AnalyzerConfig {
        &mut self.config
    }

    /// Fresh instances for one shard, in registration order.
    pub fn build_shard(&self) -> Vec<Box<dyn Analyzer<Record>>> {
        self.factories
            .iter()
            .map(|(_, f)| f(&self.config))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_starts_with_core_and_ids_match_instances() {
        let registry = Registry::default();
        let ids = registry.ids();
        assert_eq!(ids.first(), Some(&AnalyzerId("core")));
        let instances = registry.build_shard();
        assert_eq!(
            instances.iter().map(|a| a.id()).collect::<Vec<_>>(),
            ids,
            "registered id and Analyzer::id must agree"
        );
        // Analyzers after `core` are sorted.
        let rest: Vec<_> = ids.iter().skip(1).collect();
        let mut sorted = rest.clone();
        sorted.sort();
        assert_eq!(rest, sorted);
    }

    #[test]
    fn filter_and_replace() {
        // Keep only `core`, then drop it: every other built-in analyzer is filtered out too.
        let registry = Registry::default().filtered(|id| id == CoreAnalyzer::ID);
        assert_eq!(registry.ids(), vec![CoreAnalyzer::ID]);
        let registry = registry.filtered(|id| id != CoreAnalyzer::ID);
        assert_eq!(registry.ids().len(), 0);
        let registry = registry
            .with(CoreAnalyzer::ID, |c| lift(CoreAnalyzer::new(&c.traffic)))
            .with(CoreAnalyzer::ID, |c| lift(CoreAnalyzer::new(&c.traffic)));
        assert_eq!(registry.ids(), vec![CoreAnalyzer::ID]);
        assert_eq!(registry.build_shard().len(), 1);
    }
}
