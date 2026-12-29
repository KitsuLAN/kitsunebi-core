// SPDX-License-Identifier: AGPL-3.0-or-later
use kitsunebi_core::tree::TreeBuilder;
use kitsunebi_http::{Error, InstallOptions, Session, StartupProfile};
use std::fs;

const G: u64 = 16384;
const SLOT: u64 = G + 8 + 32 * 64;

struct Fixture {
    dir: tempfile::TempDir,
    root: [u8; 32],
    size: u64,
    profile: StartupProfile,
}

impl Fixture {
    fn new(size: u64, order: impl Iterator<Item = u64>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data: Vec<_> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut builder = TreeBuilder::new();
        let mut tree = builder.update(&data);
        let (root, tail) = builder.finish();
        tree.extend(tail);
        fs::write(dir.path().join("data"), data).unwrap();
        fs::write(dir.path().join("tree"), tree).unwrap();
        let f = Self {
            dir,
            root,
            size,
            profile: StartupProfile::new(512).unwrap(),
        };
        let train = f.session(0);
        train.track(Some(&f.profile));
        f.profile.begin_run().unwrap();
        for group in order {
            train
                .read(group * G..((group + 1) * G).min(size), None)
                .unwrap();
        }
        assert_eq!(f.profile.end_run(), 0);
        f
    }

    fn session(&self, slots: u64) -> Session {
        let path = self.dir.path();
        Session::from_files(
            self.root,
            self.size,
            &path.join("data"),
            Some(&path.join("tree")),
            Some((&path.join(slots.to_string()), slots * SLOT)),
        )
        .unwrap()
    }
    fn plan(&self, s: &Session, budget: u64) -> kitsunebi_http::InstallPlan {
        let options = InstallOptions {
            network_budget: budget,
            disk_budget: 16 << 20,
            memory_budget: 64 << 20,
            tree_bytes: 1 << 20,
            bytes_per_second: 10 << 20,
            latency_us: 20000,
            decode_bytes_per_second: 500 << 20,
        };
        s.plan_install(
            options,
            Some((&self.profile, self.size)),
            None,
            None,
            |_, _| true,
        )
        .unwrap()
    }
}

#[test]
fn replay_slot_conflict() {
    let f = Fixture::new(257 * G, (0..64).chain([256]).chain(64..255));
    for slots in [256, 257] {
        let s = f.session(slots);
        for pass in 1..=3 {
            let plan = f.plan(&s, if pass == 1 { 16 << 20 } else { 0 });
            let e = plan.estimate();
            let c = plan.coverage();
            assert_eq!(c.requested_bytes, 256 * G);
            assert_eq!(c.disk_bytes, 256 * G);
            assert_eq!(c.memory_only_bytes, 0);
            assert_eq!(c.slot_conflicts, u64::from(slots == 256));
            assert_eq!(c.deferred_bytes, 0);
            assert_eq!(e.selected_bytes, 256 * G);
            assert_eq!(e.fits, 1);
            if pass > 1 {
                assert_eq!(
                    (e.local_bytes, e.transfer_bytes, e.transfer_requests),
                    (256 * G, 0, 0)
                );
            }
            plan.execute(&s, None, None, |_, _| true).unwrap();
            assert_eq!(s.stats().data_bytes, 256 * G);
            assert_eq!(s.stats().repeated_bytes, 0);
        }
        // Ordinary reads also use the selected layout and recheck displaced records.
        for i in [0, 256, 1, 254] {
            let at = i * G;
            assert_eq!(s.read(at..at + 1, None).unwrap(), [(at % 251) as u8]);
        }
        assert_eq!(s.stats().data_bytes, 256 * G);
        let fresh = f.session(slots);
        let plan = f.plan(&fresh, 16 << 20);
        assert_eq!(plan.estimate().local_bytes, 256 * G);
        plan.execute(&fresh, None, None, |_, _| true).unwrap();
        assert_eq!(fresh.stats().data_bytes, 0);
        assert_eq!(f.plan(&fresh, 0).estimate().transfer_bytes, 0);
    }
}

#[test]
fn bounded_admission_tail_cancel_and_budget() {
    let f = Fixture::new(256 * G + 731, [0, 256].into_iter().chain(1..256));
    for slots in [0, 1, 128] {
        let s = f.session(slots);
        let plan = f.plan(&s, 16 << 20);
        let c = plan.coverage();
        assert_eq!(c.requested_bytes, f.size);
        let disk_bytes = if slots > 1 {
            (slots - 1) * G + 731
        } else {
            slots * G
        };
        assert_eq!(c.disk_bytes, disk_bytes);
        assert_eq!(
            c.memory_only_bytes,
            if slots > 1 { 128 * G } else { 127 * G + 731 }
        );
        assert_eq!(c.deferred_bytes, (129 - slots) * G);
        assert_eq!(c.slot_conflicts, if slots == 0 { 0 } else { 257 - slots });
        assert_eq!(plan.estimate().selected_bytes, f.size - c.deferred_bytes);
        let denied = f.plan(&s, plan.estimate().transfer_bytes - 1);
        assert_eq!(denied.estimate().fits, 0);
        assert!(matches!(
            denied.execute(&s, None, None, |_, _| true),
            Err(Error::Limit)
        ));
        assert_eq!(s.stats().data_bytes, 0);
        assert!(matches!(
            plan.execute(&s, None, None, |done, _| done == 0),
            Err(Error::Cancelled)
        ));
        let remaining = f.plan(&s, 16 << 20);
        remaining.execute(&s, None, None, |_, _| true).unwrap();
        assert_eq!(s.stats().data_bytes, f.size - c.deferred_bytes);
        let replay = f.plan(&s, 0);
        assert_eq!(replay.estimate().transfer_bytes, 0);
        replay.execute(&s, None, None, |_, _| true).unwrap();
    }
}

#[test]
fn external_eviction_still_stops_before_unapproved_transfer() {
    let f = Fixture::new(257 * G, 0..256);
    let s = f.session(256);
    f.plan(&s, 16 << 20)
        .execute(&s, None, None, |_, _| true)
        .unwrap();
    let plan = f.plan(&s, 0);
    assert_eq!(plan.estimate().fits, 1);
    f.session(256).read(256 * G..257 * G, None).unwrap();
    assert!(matches!(
        plan.execute(&s, None, None, |_, _| true),
        Err(Error::Stale)
    ));
    assert_eq!(s.stats().data_bytes, 256 * G);
    assert_eq!(f.plan(&s, 0).estimate().fits, 0);
}
