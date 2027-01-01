#[cfg(all(feature = "runtime", feature = "admin"))]
compile_error!(
    "features `runtime` and `admin` are mutually exclusive; build each binary with --no-default-features --features runtime|admin"
);

#[cfg(not(any(feature = "runtime", feature = "admin")))]
compile_error!("exactly one of features `runtime` or `admin` must be enabled");

pub mod auth;
pub mod config;
#[cfg(feature = "runtime")]
pub mod context_signer;
pub mod http;
pub mod models;
#[cfg(feature = "runtime")]
pub mod policy;
#[cfg(feature = "runtime")]
pub mod rate_limit;
pub mod store;
pub mod telemetry;
