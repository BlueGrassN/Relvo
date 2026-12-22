//! Fixed vocabulary for a route-scoped error snapshot. Both endpoints
//! validate it. A route diagnostic never needs free-form agent log text.
pub const TARGET: &str = "relvo.rule";

#[must_use]
pub fn valid(message: &str) -> bool {
    matches!(
        message,
        "timeout"
            | "dns"
            | "refused"
            | "address_in_use"
            | "ssrf"
            | "limit"
            | "policy"
            | "throttled"
            | "authorization"
            | "transport"
            | "no_route"
            | "reset"
            | "aborted"
            | "broken_pipe"
            | "apply"
            | "udp"
            | "tcp"
            | "listener"
            | "unknown"
    )
}
