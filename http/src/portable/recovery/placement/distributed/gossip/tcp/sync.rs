// SPDX-License-Identifier: AGPL-3.0-or-later
//! KPS1 runs inside mutually authenticated TLS, before the signed data handshake.
use super::*;

const BATCH: u32 = 16;
const MAX_RECORD: u32 = 65536;

impl Node<'_> {
    pub(super) fn sync_policy(&mut self, link: &mut Link<'_>) -> Result<()> {
        if link.tls.is_none() {
            return Err(Error::Invalid);
        }
        let g = &mut self.gossip;
        let local = g.revision;
        let mut info = [0u8; 36];
        info[..32].copy_from_slice(&g.scope);
        info[32..].copy_from_slice(&local.to_le_bytes());
        link.send(&info)?;
        let mut remote = [0; 36];
        link.recv(&mut remote)?;
        if remote[..32] != g.scope {
            return Err(Error::Stale);
        }
        let other = u32::from_le_bytes(remote[32..].try_into().unwrap());
        if other > 256 {
            return Err(Error::Limit);
        }
        let common = local.min(other);
        let head = g.history[common as usize];
        link.send(&head)?;
        let mut theirs = [0; 32];
        link.recv(&mut theirs)?;
        if head != theirs {
            // A peer assertion is not evidence sufficient to replace or lock our branch.
            link.stats.policy_conflicts += 1;
            return Err(Error::Stale);
        }
        let count = local.abs_diff(other).min(BATCH);
        for n in common + 1..=common + count {
            link.wait()?;
            if local > other {
                let bytes = read(&g.state.join(format!("policy-{n}")), u64::from(MAX_RECORD))?;
                if blake3::hash(&bytes).as_bytes() != &g.history[n as usize] {
                    return Err(Error::Integrity);
                }
                link.send(&(bytes.len() as u32).to_le_bytes())?;
                link.send(&bytes)?;
                link.stats.policy_sent += 1;
            } else {
                let mut len = [0; 4];
                link.recv(&mut len)?;
                let len = u32::from_le_bytes(len);
                if !(64..=MAX_RECORD).contains(&len) {
                    return Err(Error::Limit);
                }
                let mut bytes = vec![0; len as usize];
                link.recv(&mut bytes)?;
                link.wait()?;
                g.apply_update(&self.routes[0], &bytes)?;
                link.stats.policy_received += 1;
                let me = g
                    .peers
                    .iter()
                    .find(|p| p.member.id == g.owner)
                    .ok_or(Error::Invalid)?;
                if !(g.stores(me) || g.allowed(me, Right::Relay)) {
                    return Err(Error::Invalid);
                }
            }
        }
        // An authenticated ack keeps the last record from being lost on a bounded pass.
        if count > 0 {
            let expected = g.history[(common + count) as usize];
            if local > other {
                let mut ack = [0; 32];
                link.recv(&mut ack)?;
                if ack != expected {
                    return Err(Error::Integrity);
                }
            } else {
                link.send(&expected)?;
            }
        }
        if local.abs_diff(other) > BATCH {
            link.stats.policy_pending += 1;
            return Err(Error::Stale);
        }
        Ok(())
    }
}

impl Node<'_> {
    // The signed hellos bind the campaign and policy before any catalog bytes.
    pub(super) fn sync_catalog(&self, link: &mut Link<'_>) -> Result<()> {
        let route = &self.routes[0];
        let local = route.catalog.export()?;
        let digest = blake3::hash(&local);
        link.send(digest.as_bytes())?;
        let mut other = [0; 32];
        link.recv(&mut other)?;
        if digest.as_bytes() == &other {
            return Ok(());
        }
        const MAX: usize = 16 * 1024;
        if local.len() > MAX {
            return Err(Error::Limit);
        }
        link.send(&(local.len() as u32).to_le_bytes())?;
        link.send(&local)?;
        let mut size = [0; 4];
        link.recv(&mut size)?;
        let size = u32::from_le_bytes(size) as usize;
        if !(1..=MAX).contains(&size) {
            return Err(Error::Limit);
        }
        let mut remote = vec![0; size];
        link.recv(&mut remote)?;
        if blake3::hash(&remote).as_bytes() != &other {
            return Err(Error::Integrity);
        }
        link.wait()?;
        let (_, seq, root) = &self.gossip.release;
        route
            .catalog
            .reconcile(&remote, &route.policy, *seq, *root)?;
        // Both sides must accept the same snapshot before inventory exchange.
        let agreed = blake3::hash(&route.catalog.export()?);
        link.send(agreed.as_bytes())?;
        link.recv(&mut other)?;
        if agreed.as_bytes() != &other {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
