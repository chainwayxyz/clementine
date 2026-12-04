use rand::SeedableRng;
use rand::rngs::StdRng;
use std::time::Instant;

use ark_secp256k1::Fr;
use vsss::gsv_vsss::{Polynomial, Secp256k1, ShareCommits};

const N: usize = 181;
const K: usize = 7;

fn main() {
    println!("=== Starting Pure VSSS Benchmark ===");

    let mut rng = StdRng::seed_from_u64(42);
    let n = N;
    let k = K;
    let total_shares = n + k + 1; // index 0 (secret) + n (open) + k (hidden)
    let coord_bits = 254; // 254 bits per coordinate
    let num_polynomials = coord_bits * 2 * 2; // 254 bits * 2 values per bit * 2 coordinates (x, y)

    println!(
        "Configuration: N = {} (degree/opened), K = {} (hidden), Total Shares = {}",
        n, k, total_shares
    );
    println!(
        "Number of polynomials to generate and evaluate: {}",
        num_polynomials
    );

    let t_start = Instant::now();

    // Generate polynomials
    let mut polynomials = Vec::with_capacity(num_polynomials);
    for _ in 0..num_polynomials {
        polynomials.push(Polynomial::<Fr>::rand(&mut rng, n));
    }
    let t_poly = t_start.elapsed();
    println!(
        "Step 1: Generate {} random polynomials of degree {} in {:?}",
        num_polynomials, n, t_poly
    );

    // Generate shares (evaluate at 0..total_shares)
    let t_start = Instant::now();
    let mut all_shares = Vec::with_capacity(num_polynomials);
    for poly in &polynomials {
        all_shares.push(poly.shares(total_shares));
    }
    let t_eval = t_start.elapsed();
    println!(
        "Step 2: Evaluate polynomials to create shares in {:?}",
        t_eval
    );

    let total_time = t_poly + t_eval;
    println!("Total pure VSSS creation time: {:?}", total_time);
    println!("==============================================");

    // Create ShareCommits
    let secp = Secp256k1::new();
    let mut share_commits = Vec::with_capacity(num_polynomials);
    for shares in &all_shares {
        let scalars: Vec<Fr> = shares.iter().map(|(_, f)| *f).collect();
        share_commits.push(ShareCommits(secp.generator_batch_mul(&scalars)));
    }

    // Benchmark self consistency verification
    let t_start = Instant::now();
    for commit in &share_commits {
        commit
            .verify_self_consistence(n)
            .expect("verification failed");
    }
    let t_verify = t_start.elapsed();
    println!(
        "Step 3: Self verification consistency check for {} share commits in {:?}",
        num_polynomials, t_verify
    );

    println!("==============================================");
    println!("=== Benchmark Completed Successfully ===");
}
