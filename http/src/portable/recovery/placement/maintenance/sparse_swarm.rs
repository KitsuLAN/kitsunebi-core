// SPDX-License-Identifier: AGPL-3.0-or-later
//! One stripe, fourteen independent journals and four empty replacement volumes.
use super::*;
use tempfile::{TempDir, tempdir};

const N: u64 = 9 * G + 731;
const GOAL: Goal = Goal {
    participants: 4,
    domains: 4,
};
const FULL: Budget = Budget {
    write_bytes: 1 << 20,
    stripes: 16,
};

fn sample() -> Vec<u8> {
    let mut bytes = vec![0; N as usize];
    blake3::Hasher::new()
        .update(b"kn-home-drill-91")
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

struct Lab {
    disks: TempDir,
    archive: Archive,
}

impl Lab {
    fn open(&self, id: &str, k: usize) -> Result<Assembly> {
        let dir = self.disks.path().join(id);
        let (root, size) = self.archive.objects()[k];
        let t = Target {
            root,
            size,
            scope: [91; 32],
            representation: 0,
        };
        let j = Journal::open_packed(
            &dir.join(format!("pack{k}")),
            1,
            *blake3::hash(id.as_bytes()).as_bytes(),
            size.div_ceil(G),
        )?;
        let mut a = Assembly::resume(&dir.join(format!("out{k}")), t, j, |_, _| true)?;
        a.retain_proofs(1 << 20)?;
        Ok(a)
    }

    fn load(&self, i: usize) -> Result<Keeper> {
        let id = format!("v{i:02}");
        let mut s = Keeper::new(self.archive.volunteer(&id, &id, 18000)?);
        for k in 0..OBJECTS {
            if self
                .disks
                .path()
                .join(&id)
                .join(format!("pack{k}"))
                .exists()
            {
                s.attach(self.open(&id, k)?)?;
            }
        }
        Ok(s)
    }

    fn seed() -> Result<Self> {
        let origin = tempdir()?;
        let input = origin.path().join("source");
        fs::write(&input, sample())?;
        let mut e = Exporter::open(&input, 1 << 20, |_, _| true)?;
        let (root, size) = e.identity();
        let lanes = e.write_recovery(origin.path(), 1 << 20, |_, _| true)?;
        let lab = Self {
            disks: tempdir()?,
            archive: Archive::new(root, size, &lanes)?,
        };
        for i in 0..18 {
            let mut s = lab.load(i)?;
            fs::create_dir(lab.disks.path().join(s.id()))?;
            if i < DATA {
                let transfer = tempdir()?;
                let at = i as u64 * G;
                let end = (at + G).min(N);
                e.write(&transfer.path().join("one.knt"), at..end, |_, _| true)?;
                let mut a = lab.open(s.id(), 0)?;
                assert_eq!(a.scan(transfer.path(), |_| true)?.media_bytes, end - at);
                transfer.close()?;
            } else if i < DATA + PARITY {
                let k = i - DATA + 1;
                s.attach(lab.open(s.id(), k)?)?;
                let path = origin.path().join(format!("{}.kne1", k - 1));
                assert_eq!(s.seed_file(k, &path, || false)?, lanes[k - 1].size);
            }
        }
        drop(e);
        origin.close()?;
        Ok(lab)
    }

    fn round(&self, sites: &mut [Keeper], budget: Budget) -> Result<Round> {
        maintain(sites, GOAL, budget, |id, k| self.open(id, k), || false)
    }
}

fn check_layout(sites: &mut [Keeper], threshold: usize) -> Result<()> {
    let risk = audit(sites, GOAL, &mut || false)?.observed;
    assert_eq!(risk.participants.lost.len(), threshold);
    assert_eq!(risk.domains.lost.len(), threshold);
    for s in sites {
        assert!(s.member.used() <= s.member.capacity);
        assert!(s.assembly(0).is_none_or(|a| a.report().missing_bytes > 0));
        let c = &s.member.coverage;
        let symbols =
            (0..10).filter(|&g| c[0].has(g)).count() + c[1..].iter().filter(|x| x.has(0)).count();
        assert!(symbols <= 1);
    }
    Ok(())
}

// The receiver is outside the roster and never supplies fragments to repair.
fn receive(sites: &[Keeper], dest: &Path) -> Result<()> {
    let (root, size) = sites[0].member.archive.objects()[0];
    let mut a = Assembly::new(dest, root, size)?;
    let rs = codec()?;
    for at in (0..size).step_by(GROUP) {
        let record = match find(sites, 0, at / G)? {
            Some(r) => r,
            None => restore(sites, at / G, &rs)?,
        };
        let bytes = tree::decode(root, size, at, (at + G).min(size), &record)
            .map_err(|_| Error::Integrity)?;
        a.store(at, &bytes)?;
    }
    a.publish(|_, _| true)?;
    Ok(())
}

#[test]
fn loss_damage_rebuild_and_restart() -> Result<()> {
    let lab = Lab::seed()?;
    let mut sites = (0..18).map(|i| lab.load(i)).collect::<Result<Vec<_>>>()?;
    check_layout(&mut sites, 5)?;
    for (id, threshold) in [("v00", 4), ("v01", 3), ("v13", 2)] {
        sites.retain(|s| s.id() != id);
        check_layout(&mut sites, threshold)?;
    }
    sites.retain(|s| s.id() != "v09");
    let suffix = format!(".{}.knj1", Journal::packed_stride(N % G));
    let path = fs::read_dir(lab.disks.path().join("v09/pack0"))?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .find(|p| p.to_string_lossy().ends_with(&suffix))
        .unwrap();
    let mut bytes = fs::read(&path)?;
    bytes[64 + 17] ^= 1;
    fs::write(path, bytes)?;
    let damaged = lab.load(9)?;
    sites.push(damaged);
    assert!(find(&sites, 0, 9)?.is_none());
    check_layout(&mut sites, 1)?;
    sites.pop();
    check_layout(&mut sites, 1)?;
    let blocked = lab.round(
        &mut sites,
        Budget {
            write_bytes: 0,
            stripes: 0,
        },
    )?;
    assert!(blocked.budget_limited);
    assert_eq!(blocked.copied_bytes + blocked.rebuilt_bytes, 0);
    let receiver = tempdir()?;
    let dest = receiver.path().join("archive");
    fs::write(&dest, b"previous")?;
    let fifth = sites.remove(0);
    check_layout(&mut sites, 0)?;
    let failed = lab.round(&mut sites, FULL)?;
    assert_eq!(failed.copied_bytes + failed.rebuilt_bytes, 0);
    assert!(matches!(receive(&sites, &dest), Err(Error::Integrity)));
    assert_eq!(fs::read(&dest)?, b"previous");
    sites.push(fifth);
    receive(&sites, &dest)?;
    assert_eq!(fs::read(&dest)?, sample());
    receiver.close()?;

    let start = std::time::Instant::now();
    let repair = lab.round(&mut sites, FULL)?;
    eprintln!(
        "repair {:?}, rebuilt={}, copied={}, stripes={}",
        start.elapsed(),
        repair.rebuilt_bytes,
        repair.copied_bytes,
        repair.stripes
    );
    assert!(repair.after.meets(GOAL));
    assert_eq!(
        repair.rebuilt_bytes,
        2 * G + 731 + lab.archive.objects()[4].1
    );
    assert_eq!(repair.copied_bytes, 0);
    drop(sites);
    let mut restarted = (2..9)
        .chain(10..13)
        .chain(14..18)
        .map(|i| lab.load(i))
        .collect::<Result<Vec<_>>>()?;
    check_layout(&mut restarted, 5)?;
    let idle = lab.round(&mut restarted, FULL)?;
    assert_eq!(idle.copied_bytes + idle.rebuilt_bytes, 0);
    // Force reconstruction using the newly rebuilt lane and data.
    restarted.drain(..4);
    let out = tempdir()?;
    receive(&restarted, &out.path().join("file"))?;
    assert_eq!(fs::read(out.path().join("file"))?, sample());
    Ok(())
}

#[test]
#[ignore = "exhaustive 3003 disk-backed KNE1 reconstructions"]
fn exhaustive_loss_boundary() -> Result<()> {
    let lab = Lab::seed()?;
    let mut sites = (0..DATA + PARITY)
        .map(|i| lab.load(i))
        .collect::<Result<Vec<_>>>()?;
    check_layout(&mut sites, 5)?;
    let rs = codec()?;
    let mut counts = [0; 2];
    let start = std::time::Instant::now();
    for mask in 0u32..1 << (DATA + PARITY) {
        let lost = mask.count_ones() as usize;
        if !(4..=5).contains(&lost) {
            continue;
        }
        let (live, offline): (Vec<_>, Vec<_>) = sites.into_iter().partition(|s| {
            let index = s.id()[1..].parse::<usize>().unwrap();
            mask & (1 << index) == 0
        });
        let result = stripe(&live, 0, &rs);
        if lost == 4 {
            let data = result?;
            let mut hasher = blake3::Hasher::new();
            for (i, b) in data.iter().enumerate() {
                hasher.update(&b[..GROUP.min(N as usize - i * GROUP)]);
            }
            assert_eq!(
                hasher.finalize().as_bytes(),
                &lab.archive.objects()[0].0,
                "mask={mask:#x}"
            );
        } else {
            assert!(matches!(result, Err(Error::Integrity)), "mask={mask:#x}");
        }
        counts[lost - 4] += 1;
        sites = live;
        sites.extend(offline);
    }
    assert_eq!(counts, [1001, 2002]);
    eprintln!(
        "four={}, five={}, elapsed={:?}",
        counts[0],
        counts[1],
        start.elapsed()
    );
    Ok(())
}
