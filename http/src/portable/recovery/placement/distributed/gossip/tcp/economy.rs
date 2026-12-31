// SPDX-License-Identifier: AGPL-3.0-or-later
//! Volatile hints only. They never contribute to placement or authorization.
use super::*;

#[derive(Default)]
pub(super) struct Receipts {
    // Sender index within one policy head, keyed separately per destination.
    cursor: BTreeMap<String, usize>,
    entries: BTreeMap<(String, usize), ([u8; 32], i64)>,
}

impl Receipts {
    // Keep ordered contact streams intact. Rotate the remaining inventory
    // budget even if the first publishers issue another heartbeat every round.
    pub(super) fn select(&mut self, peer: &str, offers: &mut Vec<Offer>, now: i64, ttl: i64) {
        offers.retain(|o| !self.known(peer, o, now, ttl));
        if offers.len() <= MAX_ITEMS {
            return;
        }
        let start = self.cursor.get(peer).copied().unwrap_or_default();
        offers.sort_by_key(|o| match o.kind {
            Kind::Inventory(i, _) => 1 + (i + MAX_MEMBERS - start) % MAX_MEMBERS,
            _ => 0,
        });
        offers.truncate(MAX_ITEMS);
        if let Some(Kind::Inventory(i, _)) = offers.last().map(|o| o.kind) {
            self.cursor.insert(peer.to_owned(), (i + 1) % MAX_MEMBERS);
        }
    }

    pub(super) fn known(&self, peer: &str, offer: &Offer, now: i64, ttl: i64) -> bool {
        let Kind::Inventory(i, _) = offer.kind else {
            return false;
        };
        self.entries
            .get(&(peer.to_owned(), i))
            .is_some_and(|(digest, at)| {
                *digest == offer.digest && now >= *at && now.saturating_sub(*at) < ttl / 2
            })
    }

    pub(super) fn confirm(&mut self, peer: &str, offer: &Offer, flag: u8, now: i64) {
        if let Kind::Inventory(i, _) = offer.kind {
            if flag <= 1 {
                self.entries
                    .insert((peer.to_owned(), i), (offer.digest, now));
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Stability {
    pub(super) candidate: Option<(blake3::Hash, i64)>,
    healthy_since: Option<i64>,
}

impl Stability {
    pub(super) fn settled(&mut self, outputs: &Groups, now: i64, delay: i64) -> bool {
        // Heartbeat counters change even for identical missing groups.
        let mut h = blake3::Hasher::new();
        for slot in outputs {
            h.update(&(slot.len() as u64).to_le_bytes());
            for group in slot {
                h.update(&group.to_le_bytes());
            }
        }
        let key = h.finalize();
        if let Some((old, since)) = self.candidate {
            if old == key && now >= since {
                return now.saturating_sub(since) >= delay;
            }
        }
        self.candidate = Some((key, now));
        false
    }

    pub(super) fn reclaim(&mut self, healthy: bool, now: i64, delay: i64) -> bool {
        if !healthy {
            self.healthy_since = None;
            return false;
        }
        self.candidate = None;
        let since = self.healthy_since.get_or_insert(now);
        if now < *since {
            *since = now;
        }
        now.saturating_sub(*since) >= delay
    }
}

// Only CLI helper slots are disposable. Permanent keepers and ordinary
// Node callers never opt into this path. Keep each cleanup pass bounded.
pub(super) fn trim(site: &mut Keeper, cancel: &mut impl FnMut() -> bool) -> Result<()> {
    for a in site.slots.values_mut() {
        let (j, t) = a.packed.as_ref().ok_or(Error::Invalid)?;
        if j.packed_usage()?.0 == 0 {
            continue;
        }
        let mut groups = Vec::new();
        for (word, bits) in a.seen.iter().enumerate() {
            if cancel() {
                return Err(Error::Cancelled);
            }
            let mut left = *bits;
            while left != 0 && groups.len() < 128 {
                groups.push((word * 64 + left.trailing_zeros() as usize) as u32);
                left &= left - 1;
            }
            if groups.len() == 128 {
                break;
            }
        }
        if groups.is_empty() {
            continue;
        }
        j.release_verified(*t, &groups)?;
        for g in groups {
            a.seen[g as usize / 64] &= !(1u64 << (g % 64));
            a.report.missing_bytes += G.min(a.size - u64::from(g) * G);
        }
        if j.packed_usage()?.0 == 0 {
            a.proofs.as_ref().ok_or(Error::Invalid)?.file.set_len(0)?;
            a.retain_proofs(64 * 1024 * 1024)?;
        }
        a.checkpoint()?;
        site.member.coverage = Default::default();
        break;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hundred_changing_reports_share_bounded_offers_with_contacts() {
        let mut history = Receipts::default();
        let mut seen = BTreeSet::new();
        for round in 1..=3 {
            let mut list: Vec<_> = (0..100)
                .map(|i| Offer {
                    kind: Kind::Inventory(i, round),
                    len: LIMIT,
                    digest: [255; 32],
                })
                .collect();
            for k in 0..OBJECTS {
                list.push(Offer {
                    kind: Kind::Card(k),
                    len: CARD,
                    digest: [255; 32],
                });
                for serial in 1..=5 {
                    list.push(Offer {
                        kind: Kind::Contact(k, serial),
                        len: MAX_FILE,
                        digest: [255; 32],
                    });
                }
            }
            history.select("peer", &mut list, 42, 12);
            assert_eq!(list.len(), MAX_ITEMS);
            assert!(serde_json::to_vec(&list).unwrap().len() <= 16384);
            for (idx, o) in list.iter().enumerate() {
                match o.kind {
                    Kind::Inventory(i, _) => {
                        seen.insert(i);
                    }
                    Kind::Card(k) => assert_eq!(idx, k * 6),
                    Kind::Contact(k, s) => assert_eq!(idx, k * 6 + s as usize),
                }
            }
        }
        assert_eq!(seen.len(), 100);
    }
    #[test]
    fn receipts_expire_and_do_not_hide_changes() {
        let mut a = Receipts::default();
        let mut o = Offer {
            kind: Kind::Inventory(3, 1),
            len: 100,
            digest: [1; 32],
        };
        a.confirm("a", &o, 2, 10);
        assert!(!a.known("a", &o, 11, 20));
        for flag in [0, 1] {
            a.confirm("a", &o, flag, 10);
            assert!(a.known("a", &o, 19, 20));
            assert!(!a.known("b", &o, 19, 20));
            assert!(!a.known("a", &o, 9, 20));
            assert!(!a.known("a", &o, 20, 20));
        }
        o.digest = [2; 32];
        assert!(!a.known("a", &o, 11, 20));
        o.kind = Kind::Contact(3, 1);
        a.confirm("a", &o, 1, 10);
        assert!(!a.known("a", &o, 11, 20));
    }

    #[test]
    fn wait_for_the_same_holes_and_continuous_health() {
        let mut s = Stability::default();
        let mut groups = Groups::default();
        groups[0].insert(3);
        assert!(!s.settled(&groups, 100, 3));
        assert!(!s.settled(&groups, 102, 3));
        groups[1].insert(0);
        assert!(!s.settled(&groups, 103, 3));
        assert!(s.settled(&groups, 106, 3));
        assert!(!s.reclaim(true, 110, 5));
        assert!(!s.reclaim(false, 114, 5));
        assert!(!s.reclaim(true, 115, 5));
        assert!(!s.reclaim(true, 109, 5));
        assert!(s.reclaim(true, 114, 5));
        assert!(!s.settled(&groups, 115, 3));
    }

    #[test]
    fn helper_cleanup_is_bounded_and_can_resume() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("source");
        fs::write(&file, vec![13; 128 * GROUP + 731])?;
        let mut e = Exporter::open(&file, 1 << 20, |_, _| true)?;
        let (root, size) = e.identity();
        let lanes = e.write_recovery(dir.path(), 1 << 22, |_, _| true)?;
        let archive = Archive::new(root, size, &lanes)?;
        let open = || -> Result<Keeper> {
            let t = Target {
                root,
                size,
                scope: [93; 32],
                representation: 0,
            };
            let j = Journal::open_packed(&dir.path().join("packed"), 1, [33; 32], 129)?;
            let mut a = Assembly::resume(&dir.path().join("out"), t, j, |_, _| true)?;
            a.retain_proofs(1 << 20)?;
            let mut s = Keeper::new(archive.volunteer("h", "local", 1 << 23)?);
            s.attach(a)?;
            Ok(s)
        };
        let mut s = open()?;
        assert_eq!(s.seed_file(0, &file, || false)?, size);
        let full = s.packed_bytes()?;
        assert!(matches!(trim(&mut s, &mut || true), Err(Error::Cancelled)));
        assert_eq!(s.packed_bytes()?, full);
        trim(&mut s, &mut || false)?;
        drop(s);
        let mut s = open()?;
        assert_eq!(s.assembly(0).unwrap().report().missing_bytes, 128 * G);
        assert!(s.assembly(0).unwrap().fragment(128)?.is_some());
        trim(&mut s, &mut || false)?;
        assert_eq!(s.packed_bytes()?, 0);
        assert_eq!(s.assembly(0).unwrap().report().missing_bytes, size);
        assert_eq!(s.seed_file(0, &file, || false)?, size);
        Ok(())
    }
}
