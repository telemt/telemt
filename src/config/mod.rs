//! Configuration.

pub(crate) mod defaults;
pub mod hot_reload;
mod load;
pub(crate) mod observation;
mod types;

pub use load::ProxyConfig;
pub(crate) use load::{
    ConfigSourceGraph, LoadedConfig, ParsedConfigSource, UserAuthEntry, UserAuthSnapshot,
};
pub use types::*;
