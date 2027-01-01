use std::f64::consts::PI;
use std::sync::Mutex;

pub const BANDS: usize = 31;
const FS: f64 = 48_000.0;
const Q: f64 = 4.318;
pub const FREQS: [f64; BANDS] = [
    20.0, 25.0, 31.5, 40.0, 50.0, 63.0, 80.0, 100.0, 125.0, 160.0, 200.0, 250.0, 315.0, 400.0, 500.0, 630.0,
    800.0, 1000.0, 1250.0, 1600.0, 2000.0, 2500.0, 3150.0, 4000.0, 5000.0, 6300.0, 8000.0, 10000.0, 12500.0,
    16000.0, 20000.0,
];

type Coeffs = [f64; 5];

fn peaking(freq: f64, db: f64) -> Coeffs {
    let a = 10f64.powf(db / 40.0);
    let w = 2.0 * PI * freq / FS;
    let alpha = w.sin() / (2.0 * Q);
    let a0 = 1.0 + alpha / a;
    let b1 = -2.0 * w.cos() / a0;
    [(1.0 + alpha * a) / a0, b1, (1.0 - alpha * a) / a0, b1, (1.0 - alpha / a) / a0]
}

fn response_db(c: &Coeffs, freq: f64) -> f64 {
    let w = 2.0 * PI * freq / FS;
    let power = |x: f64, y: f64, z: f64| {
        let re = x + y * w.cos() + z * (2.0 * w).cos();
        let im = y * w.sin() + z * (2.0 * w).sin();
        re * re + im * im
    };
    10.0 * (power(c[0], c[1], c[2]) / power(1.0, c[3], c[4])).log10()
}

fn solve(mut m: Vec<[f64; BANDS]>, mut v: [f64; BANDS]) -> [f64; BANDS] {
    for col in 0..BANDS {
        for row in col + 1..BANDS {
            let f = m[row][col] / m[col][col];
            for k in col..BANDS {
                m[row][k] -= f * m[col][k];
            }
            v[row] -= f * v[col];
        }
    }
    for row in (0..BANDS).rev() {
        for k in row + 1..BANDS {
            v[row] -= m[row][k] * v[k];
        }
        v[row] /= m[row][row];
    }
    v
}

fn design(target: &[f64; BANDS]) -> [Coeffs; BANDS] {
    let matrix: Vec<[f64; BANDS]> = (0..BANDS)
        .map(|i| std::array::from_fn(|j| response_db(&peaking(FREQS[j], 1.0), FREQS[i])))
        .collect();
    let mut gains = [0.0; BANDS];
    for _ in 0..8 {
        let filters: [Coeffs; BANDS] = std::array::from_fn(|j| peaking(FREQS[j], gains[j]));
        let error = std::array::from_fn(|i| target[i] - filters.iter().map(|c| response_db(c, FREQS[i])).sum::<f64>());
        let step = solve(matrix.clone(), error);
        for j in 0..BANDS {
            gains[j] += step[j];
        }
    }
    std::array::from_fn(|j| peaking(FREQS[j], gains[j]))
}

#[derive(Clone)]
pub struct Eq {
    filters: Option<[Coeffs; BANDS]>,
    state: [[f64; 2]; BANDS],
}

impl Eq {
    pub const fn flat() -> Self {
        Eq { filters: None, state: [[0.0; 2]; BANDS] }
    }

    pub fn set(&mut self, bands: &[f64; BANDS]) {
        self.filters = bands.iter().any(|g| *g != 0.0).then(|| design(bands));
    }

    pub fn reset(&mut self) {
        self.state = [[0.0; 2]; BANDS];
    }

    pub fn process(&mut self, samples: &mut [i16], gain_db: f64) {
        if self.filters.is_none() && gain_db == 0.0 {
            return;
        }
        let gain = 10f64.powf(gain_db / 20.0);
        for sample in samples {
            let mut x = *sample as f64 * gain;
            if let Some(filters) = &self.filters {
                for (c, z) in filters.iter().zip(self.state.iter_mut()) {
                    let y = c[0] * x + z[0];
                    z[0] = c[1] * x - c[3] * y + z[1];
                    z[1] = c[2] * x - c[4] * y;
                    x = y;
                }
            }
            *sample = x.round().clamp(-32768.0, 32767.0) as i16;
        }
    }
}

pub static EQ: Mutex<Eq> = Mutex::new(Eq::flat());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn centers_match_sliders() {
        let shapes: [fn(usize) -> f64; 4] = [
            |_| 6.0,
            |i| if i == 17 { 1.0 } else { 0.0 },
            |i| if i < 10 { 12.0 } else { -12.0 },
            |i| if i % 2 == 0 { 6.0 } else { -6.0 },
        ];
        for shape in shapes {
            let target: [f64; BANDS] = std::array::from_fn(shape);
            let filters = design(&target);
            let worst = (0..BANDS)
                .map(|i| (filters.iter().map(|c| response_db(c, FREQS[i])).sum::<f64>() - target[i]).abs())
                .fold(0.0, f64::max);
            println!("worst {worst}");
            assert!(worst < 0.1);
        }
    }
}
