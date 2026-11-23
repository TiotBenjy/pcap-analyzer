//! `mmdb`: country databases, raw and gzip.

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use netsift_geo::test_util::MmdbBuilder;

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

fn handmade(out: &mut Out) -> Result {
    let dbs = [
        MmdbBuilder::new()
            .database_type("DBIP-Country-Lite")
            .network(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 0)), 24, "AU")
            .network(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 0)), 24, "US")
            .build(),
        MmdbBuilder::new()
            .database_type("GeoLite2-Country")
            .network(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 0)),
                32,
                "US",
            )
            .network(IpAddr::V4(Ipv4Addr::new(81, 2, 69, 0)), 24, "GB")
            .build(),
    ];
    for db in &dbs {
        out.put("mmdb", "db", db)?;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(db)?;
        out.put("mmdb", "dbgz", &gz.finish()?)?;
    }
    Ok(())
}
