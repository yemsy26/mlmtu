//! Instrumented network transports and target resolution.
//!
//! Provides [`FragmentedStream`], an async transport wrapper that caps the
//! size of each underlying write to emulate reduced path MTUs and
//! segmenting middleboxes, which matters for hybrid post-quantum TLS 1.3
//! `ClientHello` messages (RFC 8446, Section 4.1.2; FIPS 203 ML-KEM-768
//! key shares) that exceed a single TCP segment. Also provides
//! [`resolve_target`] with [`IpFamily`] filtering (`IPv4` / `IPv6`).

pub mod fragmenter;
pub mod resolve;

pub use fragmenter::{FragmentedStream, MetricsHandle, StreamMetrics};
pub use resolve::{resolve_all_targets, resolve_target, IpFamily};
