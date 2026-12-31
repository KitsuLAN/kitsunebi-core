// SPDX-License-Identifier: AGPL-3.0-or-later
//! Manager-approved changes within the original release, round and local budgets.
use super::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub key: String,
    pub domain: String,
    pub bytes: u64,
    pub helper: bool,
    /// Existing peers which may accept this participant's incoming connections.
    pub via: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub from: String,
    pub to: String,
    pub bytes: u64,
}

impl Handoff {
    pub fn quorum(&self) -> bool {
        self.from == "@quorum"
    }
    pub(super) fn shared(&self) -> bool {
        self.from == "*" || self.quorum()
    }
}

#[derive(Default, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Membership {
    pub add: BTreeMap<String, Enrollment>,
    pub retire: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff: Option<Handoff>,
    pub quotas: BTreeMap<String, u64>,
}

#[derive(Clone, Default)]
pub(super) struct Changes {
    pub(super) handoff: Option<Handoff>,
    pub(super) retired: BTreeMap<String, String>,
    pub(super) via: BTreeMap<String, BTreeSet<String>>,
}

impl Gossip<'_> {
    pub fn handoff(&self) -> Option<&Handoff> {
        self.changes.handoff.as_ref()
    }
    pub fn member(&self, id: &str) -> Option<Enrollment> {
        let p = self.peers.iter().find(|p| p.member.id == id)?;
        Some(Enrollment {
            key: blake3::Hash::from(p.key.to_bytes()).to_string(),
            domain: p.member.domain.clone(),
            bytes: p.member.capacity,
            helper: p.helper,
            via: self.changes.via.get(id).cloned().unwrap_or_default(),
        })
    }

    pub fn members(&self) -> impl Iterator<Item = &str> {
        self.peers.iter().map(|p| p.member.id.as_str())
    }

    pub(super) fn revise(
        &self,
        delta: Option<Membership>,
        rights: &Permissions,
    ) -> Result<(Vec<Peer>, Changes)> {
        let mut peers = self.peers.clone();
        let mut changes = self.changes.clone();
        changes.handoff = None;
        if let Some(delta) = delta {
            for id in delta.retire {
                let i = peers
                    .iter()
                    .position(|p| p.member.id == id)
                    .ok_or(Error::Invalid)?;
                let p = peers.remove(i);
                changes
                    .retired
                    .insert(id, blake3::Hash::from(p.key.to_bytes()).to_string());
            }
            if peers.len() + delta.add.len() > MAX_MEMBERS || changes.retired.len() > 256 {
                return Err(Error::Limit);
            }
            for (id, bytes) in delta.quotas {
                if bytes == 0 {
                    return Err(Error::Invalid);
                }
                peers
                    .iter_mut()
                    .find(|p| p.member.id == id)
                    .ok_or(Error::Invalid)?
                    .member
                    .capacity = bytes;
            }
            let existing: BTreeSet<_> = peers.iter().map(|p| p.member.id.clone()).collect();
            for (id, m) in delta.add {
                if m.bytes == 0
                    || m.via.is_empty()
                    || !m.via.is_subset(&existing)
                    || changes.retired.contains_key(&id)
                    || existing.contains(&id)
                    || !rights.0.contains_key(&m.key)
                    || changes.retired.values().any(|k| k == &m.key)
                {
                    return Err(Error::Invalid);
                }
                let bytes = blake3::Hash::from_hex(&m.key).map_err(|_| Error::Invalid)?;
                let key = VerifyingKey::from_bytes(bytes.as_bytes()).map_err(|_| Error::Invalid)?;
                if peers.iter().any(|p| p.key == key) {
                    return Err(Error::Invalid);
                }
                let member = self.campaign.keepers[0]
                    .archive
                    .volunteer(&id, &m.domain, m.bytes)?;
                changes.via.insert(id, m.via);
                peers.push(Peer {
                    verified: Default::default(),
                    member,
                    key,
                    helper: m.helper,
                    file: format!("{}.kng", blake3::hash(key.as_bytes())),
                });
            }
            if let Some(h) = delta.handoff {
                let keeper = |id: &str| {
                    peers
                        .iter()
                        .find(|p| {
                            p.member.id == id
                                && !p.helper
                                && rights.allows(p.key.as_bytes(), Right::Store)
                        })
                        .ok_or(Error::Invalid)
                };
                if h.quorum()
                    && (!cfg!(feature = "swarm-tcp")
                        || self.ttl < 8
                        || self.campaign.keepers[0].archive.0[0].1.div_ceil(STRIPE) > 262144)
                {
                    return Err(Error::Limit);
                }
                if h.shared() {
                    // A shared floor is not a new storage quota. The source set
                    // is fixed by the signed roster, never by online reports.
                    let stores = peers
                        .iter()
                        .filter(|p| !p.helper && rights.allows(p.key.as_bytes(), Right::Store));
                    if h.to != "*"
                        || !stores.clone().any(|p| {
                            rights.allows(p.key.as_bytes(), Right::Relay)
                                && p.member.capacity >= h.bytes
                                && stores
                                    .clone()
                                    .any(|q| q.key != p.key && q.member.capacity > 0)
                        })
                    {
                        return Err(Error::Invalid);
                    }
                } else {
                    let from = keeper(&h.from)?;
                    let eligible = if h.to == "*" {
                        peers.iter().any(|p| {
                            p.member.id != h.from
                                && !p.helper
                                && p.member.capacity > 0
                                && rights.allows(p.key.as_bytes(), Right::Store)
                        })
                    } else {
                        keeper(&h.to)?.member.capacity > 0
                    };
                    if h.from == h.to
                        || h.bytes > from.member.capacity
                        || !eligible
                        || !rights.allows(from.key.as_bytes(), Right::Relay)
                    {
                        return Err(Error::Invalid);
                    }
                    peers
                        .iter_mut()
                        .find(|p| p.member.id == h.from)
                        .ok_or(Error::Invalid)?
                        .member
                        .capacity = h.bytes;
                }
                changes.handoff = Some(h);
            }
            if !peers
                .iter()
                .any(|p| !p.helper && rights.allows(p.key.as_bytes(), Right::Store))
            {
                return Err(Error::Invalid);
            }
        }
        if changes
            .retired
            .values()
            .any(|k| rights.0.get(k).is_some_and(|r| !r.is_empty()))
            || peers.iter().any(|p| {
                !rights
                    .0
                    .contains_key(&blake3::Hash::from(p.key.to_bytes()).to_string())
            })
        {
            return Err(Error::Invalid);
        }
        Ok((peers, changes))
    }
}
