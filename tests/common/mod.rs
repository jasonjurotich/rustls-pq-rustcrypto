//! Shared bookkeeping for the Wycheproof test files.
#![allow(dead_code)]

use wycheproof::TestResult;

/// Counts the vectors of one set and collects every mismatch, so one run
/// reports all failures instead of stopping at the first.
pub struct Tally {
    name: String,
    run: usize,
    failures: Vec<String>,
}

impl Tally {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            run: 0,
            failures: Vec::new(),
        }
    }

    /// `accepted`: the code under test accepted the input (verified the
    /// signature, completed the exchange, decrypted, ...).
    /// `valid` must be accepted, `invalid` must be refused, `acceptable` may go
    /// either way (Wycheproof's word for "legal but weak or unusual").
    pub fn check(&mut self, tc_id: usize, comment: &str, expected: TestResult, accepted: bool) {
        self.run += 1;
        let ok = match expected {
            TestResult::Valid => accepted,
            TestResult::Invalid => !accepted,
            TestResult::Acceptable => true,
        };
        if !ok {
            self.failures.push(format!(
                "{} tcId {tc_id} ({comment}): expected {expected:?}, code under test {}",
                self.name,
                if accepted { "ACCEPTED it" } else { "refused it" }
            ));
        }
    }

    /// Records a failure that is not a plain accept/refuse mismatch
    /// (for example a wrong shared secret).
    pub fn fail(&mut self, tc_id: usize, comment: &str, why: &str) {
        self.run += 1;
        self.failures
            .push(format!("{} tcId {tc_id} ({comment}): {why}", self.name));
    }

    pub fn finish(self) -> usize {
        assert!(self.run > 0, "{}: no vectors ran", self.name);
        assert!(
            self.failures.is_empty(),
            "{} of {} Wycheproof vectors failed:\n{}",
            self.failures.len(),
            self.run,
            self.failures.join("\n")
        );
        println!("{}: {} vectors passed", self.name, self.run);
        self.run
    }
}
