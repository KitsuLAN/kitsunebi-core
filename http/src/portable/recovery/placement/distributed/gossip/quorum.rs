// SPDX-License-Identifier: AGPL-3.0-or-later
//! One immutable vote per keeper, stripe, policy head and time slot.
//! Freeze the first ballot before signing. Later inventories may change
//! availability, never votes. The profile still requires one worker.
use super::*;

const AVAILABLE: u8 = 0x80;
const VOTE: u8 = 0x7f;

pub(super) struct Ballot {
    pub(super) end: i64,
    bytes: Vec<u8>,
}

pub(super) struct Election {
    start: i64,
    end: i64,
    pub(super) owned: Vec<bool>,
    reports: usize,
    required: usize,
}

impl Election {
    pub(super) fn valid(&self, now: i64) -> bool {
        now >= self.start.saturating_add(2) && now < self.end.saturating_sub(2)
    }
}

fn present(v: &Volunteer, stripe: usize) -> bool {
    let first = (stripe * DATA) as u64;
    (first..first + DATA as u64).any(|g| v.coverage[0].has(g))
        || v.coverage[1..].iter().any(|c| c.has(stripe as u64))
}

fn choose(old: Option<u8>, available: &[Vec<u8>], row: usize) -> u8 {
    if let Some(b) = old {
        return b & VOTE;
    }
    let n = available.len();
    (0..n)
        .map(|i| (row + i) % n)
        .find(|&i| available[i].get(row).is_some_and(|b| b & AVAILABLE != 0))
        .map_or(0, |i| (i + 1) as u8)
}

fn won(ballots: &[Ballot], row: usize, candidate: u8, required: usize) -> bool {
    ballots
        .iter()
        .filter(|b| b.bytes[row] & VOTE == candidate)
        .count()
        >= required
}

// Even racing first announcements cannot sign two different votes.
// Keep the full choice so a crash before inventory publication is resumable.
fn commit_votes(dir: &Path, name: &str, choices: &mut [u8]) -> Result<()> {
    let votes: Vec<_> = choices.iter().map(|b| b & VOTE).collect();
    if let Some(first) = load(&dir.join(name))? {
        if first.len() != choices.len() || first.iter().any(|&v| v as usize > MAX_MEMBERS) {
            return Err(Error::Integrity);
        }
        for (byte, v) in choices.iter_mut().zip(first) {
            *byte = (*byte & AVAILABLE) | v;
        }
    } else {
        freeze(dir, name, &votes)?;
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

impl Gossip<'_> {
    fn vote_path(&self, end: i64) -> String {
        format!("quorum-{}-{end}.vote", blake3::Hash::from(self.head))
    }

    pub(super) fn prune_ballot(&self, previous: Option<&Record>, now: i64) -> Result<()> {
        if let Some(old) = previous
            .and_then(|r| r.ballot.as_ref())
            .filter(|b| b.end < self.epoch_end(now))
        {
            match fs::remove_file(self.state.join(self.vote_path(old.end))) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub(super) fn epoch_end(&self, now: i64) -> i64 {
        now.saturating_add(self.ttl - now.rem_euclid(self.ttl))
    }

    fn voters(&self) -> Vec<&Peer> {
        let mut voters: Vec<_> = self.peers.iter().filter(|p| self.stores(p)).collect();
        voters.sort_unstable_by_key(|p| &p.member.id);
        voters
    }

    fn rows(&self) -> usize {
        self.campaign.keepers[0].archive.0[0].1.div_ceil(STRIPE) as usize
    }

    pub(super) fn parse_ballot(
        &self,
        snapshot: &mut &[u8],
        current: bool,
        at: i64,
    ) -> Result<Option<Ballot>> {
        let expected = current && self.handoff().is_some_and(Handoff::quorum);
        let Some(data) = snapshot.strip_prefix(b"KQV1") else {
            return if expected {
                Err(Error::Invalid)
            } else {
                Ok(None)
            };
        };
        let rows = self.rows();
        if rows > 262144 || data.len() < rows || (current && !expected) {
            return Err(Error::Invalid);
        }
        let (votes, rest) = data.split_at(rows);
        *snapshot = rest;
        if !expected {
            return Ok(None);
        }
        let n = self.voters().len();
        if votes.iter().any(|b| (b & VOTE) as usize > n) {
            return Err(Error::Invalid);
        }
        Ok(Some(Ballot {
            end: self.epoch_end(at),
            bytes: votes.to_vec(),
        }))
    }

    // Before accepting a stripe reserve it locally for this entire policy.
    // A crash can conservatively pin extra rows, never enable a return trip.
    fn pins(&self) -> Result<Vec<u8>> {
        let size = self.rows().div_ceil(8);
        if let Some(bytes) = load(&self.state.join("quorum.pins"))? {
            if bytes.len() != 32 + size {
                return Err(Error::Integrity);
            }
            if bytes[..32] == self.head {
                return Ok(bytes);
            }
        }
        let mut bytes = self.head.to_vec();
        bytes.resize(size + 32, 0);
        Ok(bytes)
    }

    pub(super) fn pin_incoming(&self, k: usize, groups: &[u32]) -> Result<()> {
        let mut pins = self.pins()?;
        for &group in groups {
            let row = if k == 0 {
                group as usize / DATA
            } else {
                group as usize
            };
            if row >= self.rows() {
                return Err(Error::Invalid);
            }
            pins[32 + row / 8] |= 1 << (row % 8);
        }
        save(&self.state, "quorum.pins", &pins)
    }

    pub(super) fn write_ballot(
        &self,
        msg: &mut Vec<u8>,
        h: &Handoff,
        local: &Volunteer,
        previous: Option<&Record>,
        now: i64,
        cancel: &mut impl FnMut() -> bool,
    ) -> Result<()> {
        let voters = self.voters();
        let rows = self.rows();
        let end = self.epoch_end(now);
        let prior = previous
            .and_then(|r| r.ballot.as_ref())
            .filter(|b| b.end == end);
        let mut offers = vec![Vec::new(); voters.len()];
        let me = voters.iter().position(|p| p.member.id == self.owner);
        for (i, p) in voters.iter().enumerate() {
            if !self.shared_sender(p, h) {
                continue;
            }
            if Some(i) == me {
                let pins = self.pins()?;
                if self.balancing()? && local.used() > h.bytes {
                    offers[i] = (0..rows)
                        .map(|row| {
                            if pins[32 + row / 8] & (1 << (row % 8)) == 0 && present(local, row) {
                                AVAILABLE
                            } else {
                                0
                            }
                        })
                        .collect();
                }
            } else if prior.is_none() {
                if let Some(r) = self.local(p, now)?.filter(|r| r.until > now) {
                    if let Some(b) = r.ballot {
                        offers[i] = b.bytes;
                        for (row, v) in offers[i].iter_mut().enumerate() {
                            if !present(&r.member, row) {
                                *v = 0;
                            }
                        }
                    }
                }
            }
        }
        msg.extend(b"KQV1");
        for row in 0..rows {
            if row % 1024 == 0 && cancel() {
                return Err(Error::Cancelled);
            }
            let flag = me.and_then(|i| offers[i].get(row)).copied().unwrap_or(0);
            let vote = if me.is_some() {
                choose(prior.map(|b| b.bytes[row]), &offers, row)
            } else {
                0
            };
            msg.push(flag | vote);
        }
        if prior.is_none() && me.is_some() {
            let at = msg.len() - rows;
            commit_votes(&self.state, &self.vote_path(end), &mut msg[at..])?;
        }
        Ok(())
    }

    pub(super) fn election(&self, id: &str, now: i64) -> Result<Election> {
        let voters = self.voters();
        let required = voters.len() / 2 + 1;
        let end = self.epoch_end(now);
        let mut ballots = Vec::new();
        let mut source = None;
        for (i, p) in voters.iter().enumerate() {
            let Some(b) = self
                .local(p, now)?
                .and_then(|r| r.ballot)
                .filter(|b| b.end == end)
            else {
                continue;
            };
            if p.member.id == id {
                source = Some((i as u8 + 1, ballots.len()));
            }
            ballots.push(b);
        }
        let mut result = Election {
            start: end.saturating_sub(self.ttl),
            end,
            owned: vec![false; self.rows()],
            reports: ballots.len(),
            required,
        };
        if let Some((number, index)) = source {
            if ballots.len() >= required && result.valid(now) {
                let pins = if id == self.owner {
                    Some(self.pins()?)
                } else {
                    None
                };
                for (row, flag) in result.owned.iter_mut().enumerate() {
                    *flag = ballots[index].bytes[row] & AVAILABLE != 0
                        && !pins
                            .as_ref()
                            .is_some_and(|p| p[32 + row / 8] & (1 << (row % 8)) != 0)
                        && won(&ballots, row, number, required);
                }
            }
        }
        Ok(result)
    }

    /// Local authority, distinct from durability of the underlying archive.
    pub fn quorum_status(&self, now: i64) -> Result<Option<QuorumStatus>> {
        if !self.handoff().is_some_and(Handoff::quorum) {
            return Ok(None);
        }
        let e = self.election(&self.owner, now)?;
        let active = self.balancing()?
            && self.check_tip().is_ok()
            && (self.term[0]..self.term[1]).contains(&now);
        Ok(Some(QuorumStatus {
            end: e.end,
            required: e.required,
            reports: e.reports,
            owned: if active {
                e.owned.iter().filter(|v| **v).count()
            } else {
                0
            },
        }))
    }
}

#[derive(Serialize, Debug)]
pub struct QuorumStatus {
    pub end: i64,
    pub required: usize,
    pub reports: usize,
    pub owned: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_vote_per_slot_even_when_eligibility_changes() {
        let offers = [
            vec![AVAILABLE, AVAILABLE],
            vec![AVAILABLE, AVAILABLE],
            vec![],
        ];
        assert_eq!(choose(None, &offers, 0), 1);
        assert_eq!(choose(None, &offers, 1), 2);
        let after = [vec![], vec![AVAILABLE, AVAILABLE], vec![]];
        assert_eq!(choose(Some(AVAILABLE | 1), &after, 0), 1);
        assert_eq!(choose(Some(0), &after, 0), 0);
        assert_eq!(choose(None, &after, 0), 2);
        assert_eq!(choose(None, &[vec![], vec![]], 0), 0);
    }

    #[test]
    fn persisted_vote_survives_restart_and_changed_availability() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = [1 | AVAILABLE, 2, 0];
        commit_votes(dir.path(), "ballot", &mut first).unwrap();
        let mut later = [2, 1 | AVAILABLE, 3];
        commit_votes(dir.path(), "ballot", &mut later).unwrap();
        assert_eq!(later, [1, 2 | AVAILABLE, 0]);
        assert!(commit_votes(dir.path(), "ballot", &mut [1]).is_err());
    }

    #[test]
    fn partition_cannot_lower_the_threshold() {
        let ballots: Vec<_> = [1, 1, 2, 2, 1]
            .into_iter()
            .map(|vote| Ballot {
                end: 20,
                bytes: vec![vote],
            })
            .collect();
        assert!(!won(&ballots[..2], 0, 1, 3));
        assert!(!won(&ballots[2..], 0, 2, 3));
        assert!(won(&ballots, 0, 1, 3));
        assert!(!won(&ballots, 0, 2, 3));
        let e = Election {
            start: 10,
            end: 20,
            reports: 5,
            required: 3,
            owned: vec![true],
        };
        for now in [9, 10, 11, 18, 19, 20, 21] {
            assert!(!e.valid(now));
        }
        for now in 12..18 {
            assert!(e.valid(now));
        }
    }
}
