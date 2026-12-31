//! Shared harness of the timing tests (tests/timing.rs, tests/timing_round2.rs):
//! inputs, Welch t-test, measuring loop. Read tests/timing.rs for the method.
#![allow(dead_code)]

pub use std::hint::black_box;
use std::time::Instant;

/// xorshift64*: deterministic and fast; fine for test inputs (not for keys
/// anyone uses).
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        out.iter_mut().for_each(|b| *b = self.next() as u8);
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.fill(&mut a);
        a
    }
}

pub fn samples() -> u64 {
    std::env::var("TIMING_SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200_000)
}

/// Running mean and variance per class (Welford), so a run of any length uses
/// constant memory.
#[derive(Clone, Default)]
pub struct Welch {
    n: [f64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl Welch {
    fn push(&mut self, class: usize, x: f64) {
        self.n[class] += 1.0;
        let d = x - self.mean[class];
        self.mean[class] += d / self.n[class];
        self.m2[class] += d * (x - self.mean[class]);
    }

    fn t(&self) -> f64 {
        if self.n[0] < 2.0 || self.n[1] < 2.0 {
            return 0.0;
        }
        let v0 = self.m2[0] / (self.n[0] - 1.0);
        let v1 = self.m2[1] / (self.n[1] - 1.0);
        let se = (v0 / self.n[0] + v1 / self.n[1]).sqrt();
        if se == 0.0 {
            return 0.0;
        }
        (self.mean[0] - self.mean[1]) / se
    }
}

/// Percentiles where the slow tail is cut off (100 = nothing cut).
pub const CROPS: [f64; 7] = [100.0, 99.0, 95.0, 90.0, 80.0, 70.0, 50.0];
pub const SUSPICIOUS: f64 = 4.5;
pub const LEAK: f64 = 10.0;

/// Times `op` on inputs made by `prep` (prep is NOT timed). `reps` repeats the
/// op inside one measurement, for operations shorter than the clock tick.
/// Returns the largest |t| over all crops.
pub fn measure<I, O>(
    name: &str,
    reps: u32,
    seed: u64,
    mut prep: impl FnMut(usize, &mut Rng) -> I,
    mut op: impl FnMut(&I) -> O,
) -> f64 {
    set_dit();
    let control = std::env::var("TIMING_CONTROL").is_ok_and(|v| v == "1");
    let mut rng = Rng(seed ^ seed_offset());
    let mut time = |rng: &mut Rng| {
        let class = (rng.next() & 1) as usize;
        // Control run: both classes random, so any |t| above 4.5 is the test itself.
        let input = prep(if control { 1 } else { class }, rng);
        let start = Instant::now();
        for _ in 0..reps {
            black_box(op(black_box(&input)));
        }
        (class, start.elapsed().as_nanos() as f64)
    };

    // Warm-up run: sets the crop thresholds, then is thrown away.
    let pilot_n = 10_000;
    let mut pilot: Vec<f64> = (0..pilot_n).map(|_| time(&mut rng).1).collect();
    pilot.sort_by(f64::total_cmp);
    let limits: Vec<f64> = CROPS
        .iter()
        .map(|p| {
            if *p >= 100.0 {
                f64::INFINITY
            } else {
                pilot[((p / 100.0) * pilot_n as f64) as usize]
            }
        })
        .collect();

    let mut tests = vec![Welch::default(); CROPS.len()];
    let n = samples();
    for _ in 0..n {
        let (class, ns) = time(&mut rng);
        for (w, limit) in tests.iter_mut().zip(&limits) {
            if ns <= *limit {
                w.push(class, ns);
            }
        }
    }

    let ts: Vec<f64> = tests.iter().map(Welch::t).collect();
    let worst = ts.iter().fold(0.0_f64, |m, t| m.max(t.abs()));
    let verdict = if worst > LEAK {
        "LEAK"
    } else if worst > SUSPICIOUS {
        "suspicious, run longer"
    } else {
        "no leak seen"
    };
    let per_crop: Vec<String> = CROPS
        .iter()
        .zip(&ts)
        .map(|(p, t)| format!("{p}%:{t:+.2}"))
        .collect();
    println!(
        "{name}: {n} samples, mean {:.0} ns vs {:.0} ns, max |t| {worst:.2} -> {verdict} [{}]",
        tests[0].mean[0] / f64::from(reps),
        tests[0].mean[1] / f64::from(reps),
        per_crop.join(" ")
    );
    worst
}

pub fn check(name: &str, worst: f64) {
    assert!(worst <= LEAK, "{name}: time depends on the secret (|t| = {worst:.2})");
}

/// Fixed-vs-random designs only REPORT: on Apple M5 (2026-12-29) they flagged
/// ML-KEM, X25519 and ECDSA (|t| 145-540, differences of 0.03-0.35%) because one
/// input repeated millions of times runs slightly differently from fresh data
/// (the both-random control was clean; DIT did not change it). The fresh-secret
/// tests below decide pass or fail.
pub fn report(name: &str, worst: f64) {
    if worst > LEAK {
        println!("{name}: fixed-vs-random |t| {worst:.2} (repeated-data effect; see the fresh-secret test)");
    }
}

/// TIMING_DIT=1: turn on Arm DIT (Data Independent Timing) for this thread
/// before measuring. On Apple M3 and newer DIT also turns off the data
/// memory-dependent prefetcher that GoFetch (2024) used to leak keys from
/// constant-time code.
pub fn set_dit() {
    #[cfg(target_arch = "aarch64")]
    if std::env::var("TIMING_DIT").is_ok_and(|v| v == "1") {
        // SAFETY: sets one PSTATE bit of this thread; no memory is touched.
        unsafe { core::arch::asm!(".arch_extension dit", "msr DIT, #1") };
    }
}

/// A random 32-byte secret whose number of 1 bits is at least 128 (class 1)
/// or below 128 (class 0).
pub fn secret_by_weight(class: usize, rng: &mut Rng) -> [u8; 32] {
    loop {
        let s = rng.array::<32>();
        let ones: u32 = s.iter().map(|b| b.count_ones()).sum();
        if usize::from(ones >= 128) == class {
            return s;
        }
    }
}

/// TIMING_SEED=n: a different random stream for the same test, to see whether
/// a borderline |t| grows (a real effect) or falls back (chance).
pub fn seed_offset() -> u64 {
    std::env::var("TIMING_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0)
}
