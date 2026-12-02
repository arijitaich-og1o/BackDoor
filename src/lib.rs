//! BackDoor: backdoor detection for machine-learning models.
//!
//! * [`scan`]  - static analysis of local model files (never executes them)
//! * [`probe`] - behavioural trigger testing of a live model over its API
//! * [`grpc`]  - both of the above as a gRPC service

pub mod grpc;
pub mod probe;
pub mod report;
pub mod scan;
