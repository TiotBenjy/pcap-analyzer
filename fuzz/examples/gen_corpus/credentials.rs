//! Credentials showcase: one exchange of every credential emitter.

use netsift_fixtures::credentials;

use super::{Seeds, scenario};

pub const SEEDS: Seeds = Seeds {
    sources: || vec![scenario("credentials", &credentials::credentials_showcase)],
    ..Seeds::NONE
};
