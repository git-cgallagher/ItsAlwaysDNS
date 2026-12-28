//! ItsAlwaysDNS: per-domain DNS routing for developers on full-tunnel VPNs.

pub mod api;
pub mod browser;
pub mod cache;
pub mod client;
pub mod config;
pub mod daemon;
pub mod dns;
pub mod engine;
pub mod guard;
pub mod health;
pub mod netstate;
pub mod platform;
pub mod pool;
pub mod proxyproto;
pub mod querylog;
pub mod resolvers;
pub mod rules;
pub mod server;
pub mod upstream;
pub mod yogadns;
