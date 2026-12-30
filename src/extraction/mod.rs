pub mod collision;
pub mod decoder;
pub mod engine;
#[cfg(feature = "rar")]
mod engine_rar;
pub mod error;
mod preflight;
pub mod sparse_writer;
pub mod worker;

pub use collision::CollisionPolicy;
pub use engine::{
    sort_entries_by_order, EntryOrder, ExtractionEngine, ExtractionOptions, ExtractionProgress,
    ExtractionSummary, ResumeOptions, SelectionMatcher, DEFAULT_MAX_ENTRIES,
};
pub use error::ExtractionError;
pub use sparse_writer::SparseWriter;
