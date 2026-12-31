//! The home-internet proposal's town and supply tables (D-0795).
//!
//! Toy numbers for a proposal the repository has not adopted. Every habit, price
//! and distribution below is an assumption. "Hosts" and "people" are simulated.
//! Floating point throughout: nothing here may ever decide a payout.

struct Rng(u64);
impl Rng {
    fn f(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
    fn n(&mut self) -> f64 {
        (-2.0 * (1.0 - self.f()).ln()).sqrt() * (std::f64::consts::TAU * self.f()).cos()
    }
}
fn town(r: &mut Rng, homes: f64, farm: f64, act: f64) -> [f64; 7] {
    const N: usize = 10_000;
    let (deliver, view, rent) = (10.0, 150.0, 10.0 / 30.0);
    let mut fame = vec![0.0; N];
    let mut cap = vec![0.0; N];
    let mut net = vec![0.0; N];
    for i in 0..N {
        if r.f() < 0.10 {
            fame[i] = (1.0 - r.f()).powf(-1.0 / 1.16)
        }
        if r.f() < homes {
            cap[i] = (0.6 * r.n()).exp()
        }
    }
    let (fs, cs): (f64, f64) = (fame.iter().sum(), cap.iter().sum());
    let (mut hosts, mut auth, mut spend, mut raw, mut gb) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for x in net.iter_mut() {
        let hours = 1.2 * (0.8 * r.n() - 0.32).exp();
        let gb3 = 3.0 * 50.0 * (0.9 * r.n()).exp();
        let keep = gb3 * rent;
        let per_h = 0.9 * deliver + view;
        let h = hours.min((600.0 - keep - act).max(0.0) / per_h);
        let pay = keep + act + h * per_h;
        *x -= pay;
        spend += pay;
        hosts += keep + act + h * 0.9 * deliver;
        auth += h * view;
        raw += gb3;
        gb += h * 0.9;
    }
    let (mut he, mut ce) = (vec![], vec![]);
    for i in 0..N {
        let e = cap[i] / cs * hosts * (1.0 - farm);
        if e > 0.0 {
            he.push(e)
        }
        let a = fame[i] / fs * auth;
        if a > 0.0 {
            ce.push(a)
        }
        net[i] += e + a;
    }
    he.sort_by(|a, b| a.total_cmp(b));
    ce.sort_by(|a, b| a.total_cmp(b));
    let k = he.len() as f64;
    [
        spend / N as f64,
        he[he.len() / 2],
        ce[ce.len() / 2],
        net.iter().filter(|x| **x > 0.0).count() as f64 * 100.0 / N as f64,
        raw * (1.0 - farm) / k,
        gb * (1.0 - farm) / k,
        (hosts - gb * deliver) / hosts * 100.0,
    ]
}
fn main() {
    // `coin`'s ordinary day of words, in millionths of a daily share.
    let words = 2369.0;
    // 10,000 people, one average day, thousandths of a share, 200 different towns.
    println!("ECON    middle town (5th..95th percentile of 200 towns)");
    for (name, homes, farm) in [
        ("30% of homes host", 0.3, 0.0),
        ("10% of homes host", 0.1, 0.0),
        ("30% host, farms take 80%", 0.3, 0.8),
    ] {
        let mut rows: Vec<[f64; 7]> = (0..200)
            .map(|t| town(&mut Rng(7000 + t), homes, farm, words / 1000.0))
            .collect();
        print!("ECON    {name:26}");
        for (k, label) in [
            "spend",
            "host-middle",
            "author-middle",
            "ahead%",
            "GB/host",
            "out-GB/day",
            "storage%",
        ]
        .iter()
        .enumerate()
        {
            rows.sort_by(|a, b| a[k].total_cmp(&b[k]));
            print!(
                " | {label} {:.1} ({:.1}..{:.1})",
                rows[100][k], rows[10][k], rows[189][k]
            );
        }
        println!();
    }
    println!("SUPPLY  one coin per identity root per day, nothing else; steady population");
    for y in [1, 5, 10, 34, 50, 100] {
        let d = 365.0 * y as f64;
        let k = 0.99f64.powf(1.0 / 30.0);
        let melt = (1.0 - k.powf(d)) / (1.0 - k);
        println!("SUPPLY  year {y:3}: {d:6.0} coins each, growing {:.1}% a year | with 1% a month returned: {melt:.0}", 100.0 / y as f64);
    }
}
