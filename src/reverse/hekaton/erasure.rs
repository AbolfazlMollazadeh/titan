//! Systematic Reed-Solomon erasure code over GF(256) with a Cauchy matrix: any `k`
//! of the shards restore the data. It repairs loss; it has nothing to do with security.

struct Gf {
    exp: [u8; 512],
    log: [u8; 256],
}
static GF: Gf = {
    let (mut exp, mut log, mut x, mut i) = ([0u8; 512], [0u8; 256], 1u16, 0);
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 256 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    Gf { exp, log }
};
fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 { 0 } else { GF.exp[usize::from(GF.log[usize::from(a)]) + usize::from(GF.log[usize::from(b)])] }
}
fn inv(a: u8) -> u8 {
    GF.exp[255 - usize::from(GF.log[usize::from(a)])]
}
/// Factor of data shard `c` in parity shard `r`; `k + r` must stay below 256.
fn factor(k: usize, r: usize, c: usize) -> u8 {
    inv((k + r) as u8 ^ c as u8)
}
/// d += f * s
fn add(d: &mut [u8], s: &[u8], f: u8) {
    if f == 0 {
        return;
    }
    // Two tables of 16 entries instead of one of 256 keep this fast for short shards.
    let lo: [u8; 16] = std::array::from_fn(|i| mul(i as u8, f));
    let hi: [u8; 16] = std::array::from_fn(|i| mul((i as u8) << 4, f));
    for (a, b) in d.iter_mut().zip(s) {
        *a ^= lo[usize::from(b & 15)] ^ hi[usize::from(b >> 4)];
    }
}
pub fn parity(data: &[&[u8]], r: usize, size: usize) -> Vec<u8> {
    let mut p = vec![0u8; size];
    for (c, s) in data.iter().enumerate() {
        add(&mut p, s, factor(data.len(), r, c));
    }
    p
}
/// `have`: `k` different shards of equal length, numbered from 0, parity from `k`.
pub fn restore(k: usize, have: Vec<(usize, Vec<u8>)>) -> Option<Vec<Vec<u8>>> {
    let mut out: Vec<Option<Vec<u8>>> = vec![None; k];
    let mut par = Vec::new();
    for (i, s) in have {
        if i < k { out[i] = Some(s) } else { par.push((i - k, s)) }
    }
    let miss: Vec<usize> = (0..k).filter(|i| out[*i].is_none()).collect();
    if par.len() < miss.len() {
        return None;
    }
    par.truncate(miss.len());
    let mut m: Vec<Vec<u8>> = Vec::new();
    for (r, s) in &mut par {
        for (c, d) in out.iter().enumerate() {
            if let Some(d) = d {
                add(s, d, factor(k, *r, c));
            }
        }
        m.push(miss.iter().map(|c| factor(k, *r, *c)).collect());
    }
    // Gauss-Jordan elimination.
    for i in 0..miss.len() {
        let p = (i..miss.len()).find(|r| m[*r][i] != 0)?;
        m.swap(i, p);
        par.swap(i, p);
        let f = inv(m[i][i]);
        m[i].iter_mut().chain(par[i].1.iter_mut()).for_each(|v| *v = mul(*v, f));
        let (row, shard) = (m[i].clone(), std::mem::take(&mut par[i].1));
        for r in (0..miss.len()).filter(|r| *r != i) {
            let f = m[r][i];
            add(&mut m[r], &row, f);
            add(&mut par[r].1, &shard, f);
        }
        par[i].1 = shard;
    }
    for (c, (_, s)) in miss.into_iter().zip(par) {
        out[c] = Some(s);
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn any_k_shards_restore_the_data() {
        let mut seed = 7u32;
        let mut rnd = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 16) as usize
        };
        for _ in 0..400 {
            let (k, r) = (1 + rnd() % 51, rnd() % 60);
            let data: Vec<Vec<u8>> = (0..k).map(|_| (0..40).map(|_| rnd() as u8).collect()).collect();
            let refs: Vec<&[u8]> = data.iter().map(|d| &d[..]).collect();
            let mut all: Vec<(usize, Vec<u8>)> = data.iter().cloned().enumerate().collect();
            all.extend((0..r).map(|i| (k + i, parity(&refs, i, 40))));
            while all.len() > k {
                let i = rnd() % all.len();
                all.swap_remove(i);
            }
            assert_eq!(restore(k, all).unwrap(), data);
        }
    }
    #[test]
    fn too_few_shards_are_refused() {
        assert!(restore(3, vec![(0, vec![1]), (4, vec![2])]).is_none());
    }
}
