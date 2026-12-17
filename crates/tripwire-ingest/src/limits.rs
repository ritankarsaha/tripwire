use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_depth: usize,
    pub time_budget: Duration,
    pub max_archive_ratio: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 * 1024 * 1024,
            max_files: 100_000,
            max_depth: 64,
            time_budget: Duration::from_secs(60),
            max_archive_ratio: 100,
        }
    }
}
