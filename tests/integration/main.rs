//! Integration tests of the real `kubernetes-cedar-authorizer` binary, over HTTPS. One test target, so
//! `cargo test --test integration` runs them all.

mod authorize_cases;
mod http_contract;
mod support;
