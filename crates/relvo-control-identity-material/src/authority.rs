use std::collections::{BTreeMap, BTreeSet};

use relvo_crypto::{
    crl::{MAX_CRL_AGE_SECS, MAX_REVOKED_SERIALS, verify_wire_crl},
    ed25519::VerifyingKey,
};

use super::{
    Baseline, CandidateLeaves, EligibilityRow, IssuanceRow, LeafRole, LeafRow, LocalInputs,
    MaterialError, NodeId, PanelRecords, PublicKey, Serial, SignedCrl, full_hash,
    is_stage_b_serial,
    leaf::{CheckedLeaves, Issuer, Leaf},
};

pub(super) struct Authority<'a> {
    baseline: Baseline<'a>,
    issuer: Issuer,
    panel_key: VerifyingKey,
    leaves: BTreeMap<Serial, LeafRow>,
    crl: SignedCrl<'a>,
    revoked: BTreeSet<Serial>,
    fresh_until: i64,
}

impl<'a> Authority<'a> {
    pub(super) fn new(inputs: &LocalInputs<'a>) -> Result<Self, MaterialError> {
        let baseline = inputs.trust.baseline;
        if inputs.leaf_binding != baseline
            || !baseline.window.is_ordered()
            || baseline.version == 0
            || !(1..=64).contains(&baseline.epoch.len())
            || !baseline
                .epoch
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(MaterialError::View);
        }
        let panel_key = nonweak_key(&inputs.trust.panel_key).ok_or(MaterialError::Anchor)?;
        if full_hash(panel_key.as_bytes()) != baseline.panel_id {
            return Err(MaterialError::Anchor);
        }
        let issuer = Issuer::new(inputs.trust.issuer_der, baseline.issuer_der_hash)?;
        let leaves = index_leaves(inputs.leaves)?;
        let crl = inputs.crl;
        if crl.epoch != baseline.epoch
            || crl.version != baseline.version
            || crl.signature.len() != 64
            || full_hash(crl.signature) != baseline.crl_signature_hash
        {
            return Err(MaterialError::RevocationObject);
        }
        let fresh_until = crl
            .issued_at
            .checked_add(MAX_CRL_AGE_SECS)
            .ok_or(MaterialError::Clock)?;
        let revoked = index_revoked(crl.serials, &leaves)?;
        Ok(Self {
            baseline,
            issuer,
            panel_key,
            leaves,
            crl,
            revoked,
            fresh_until,
        })
    }

    pub(super) fn check<'b>(
        &self,
        leaves: CandidateLeaves<'b>,
        now: i64,
    ) -> Result<CheckedLeaves<'b>, MaterialError> {
        if !self.baseline.window.contains(now)
            || !(self.crl.issued_at..self.fresh_until).contains(&now)
        {
            return Err(MaterialError::Window);
        }
        // V1 signs a set of serials, not an issuer. The pinned complete DER
        // and inventory binding above supply the only issuer for that set.
        verify_wire_crl(
            self.baseline.epoch,
            self.baseline.version,
            self.crl.issued_at,
            self.crl.serials,
            self.crl.signature,
            &self.panel_key,
        )
        .map_err(|_| MaterialError::RevocationSignature)?;

        let checked = self.issuer.check(leaves, now, self.panel_key.to_bytes())?;
        self.check_leaf(&checked.service, LeafRole::Service)?;
        self.check_leaf(&checked.node, LeafRole::Node)?;
        Ok(checked)
    }

    fn check_leaf(&self, leaf: &Leaf<'_>, role: LeafRole) -> Result<(), MaterialError> {
        let row = self
            .leaves
            .get(&leaf.serial)
            .ok_or(MaterialError::LeafInventory)?;
        if row.role != role || row.der_hash != leaf.der_hash {
            return Err(MaterialError::LeafInventory);
        }
        if self.revoked.contains(&leaf.serial) {
            return Err(MaterialError::Revoked);
        }
        Ok(())
    }
}

fn index_leaves(rows: &[LeafRow]) -> Result<BTreeMap<Serial, LeafRow>, MaterialError> {
    let mut index = BTreeMap::new();
    let mut hashes = BTreeSet::new();
    for row in rows {
        if !is_stage_b_serial(&row.serial) || !hashes.insert(row.der_hash) {
            return Err(MaterialError::LeafInventory);
        }
        unique(&mut index, row.serial, *row, MaterialError::LeafInventory)?;
    }
    Ok(index)
}

fn index_revoked(
    serials: &[String],
    leaves: &BTreeMap<Serial, LeafRow>,
) -> Result<BTreeSet<Serial>, MaterialError> {
    if serials.len() > MAX_REVOKED_SERIALS {
        return Err(MaterialError::RevocationObject);
    }
    let mut previous = None;
    let mut revoked = BTreeSet::new();
    for encoded in serials {
        let mut serial = [0; 20];
        if encoded.len() != 40
            || !encoded
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || hex::decode_to_slice(encoded, &mut serial).is_err()
            || !is_stage_b_serial(&serial)
            || previous.is_some_and(|last| last >= serial)
            || !leaves.contains_key(&serial)
        {
            return Err(MaterialError::RevocationObject);
        }
        previous = Some(serial);
        revoked.insert(serial);
    }
    Ok(revoked)
}

pub(super) struct PanelIndex {
    issuances: BTreeMap<Serial, IssuanceRow>,
    registrations: BTreeMap<NodeId, PublicKey>,
    eligibility: BTreeMap<NodeId, EligibilityRow>,
}

impl PanelIndex {
    pub(super) fn new(
        rows: PanelRecords<'_>,
        authority: &Authority<'_>,
    ) -> Result<Self, MaterialError> {
        if rows.binding != authority.baseline {
            return Err(MaterialError::View);
        }
        let mut issuances = BTreeMap::new();
        for issuance in rows.issuances {
            if issuance.node == [0; 16]
                || !issuance.validity.is_ordered()
                || authority.leaves.get(&issuance.serial).is_none_or(|leaf| {
                    leaf.role != LeafRole::Node || leaf.der_hash != issuance.der_hash
                })
            {
                return Err(MaterialError::Issuance);
            }
            unique(
                &mut issuances,
                issuance.serial,
                *issuance,
                MaterialError::Issuance,
            )?;
        }
        let mut registrations = BTreeMap::new();
        for registration in rows.registrations {
            if registration.node == [0; 16] || nonweak_key(&registration.key).is_none() {
                return Err(MaterialError::Registration);
            }
            unique(
                &mut registrations,
                registration.node,
                registration.key,
                MaterialError::Registration,
            )?;
        }
        let mut eligibility = BTreeMap::new();
        for row in rows.eligibility {
            if row.node == [0; 16] || !row.validity.is_ordered() {
                return Err(MaterialError::Eligibility);
            }
            unique(&mut eligibility, row.node, *row, MaterialError::Eligibility)?;
        }
        Ok(Self {
            issuances,
            registrations,
            eligibility,
        })
    }

    pub(super) fn check(&self, node: &Leaf<'_>, now: i64) -> Result<(), MaterialError> {
        let issuance = self
            .issuances
            .get(&node.serial)
            .ok_or(MaterialError::Issuance)?;
        if issuance.der_hash != node.der_hash
            || issuance.spki_hash != node.spki_hash
            || issuance.validity != node.validity
        {
            return Err(MaterialError::Issuance);
        }
        node.require_node_assignment(issuance.node)?;
        let key = self
            .registrations
            .get(&issuance.node)
            .ok_or(MaterialError::Registration)?;
        if node.ed25519.as_ref() != Some(key) {
            return Err(MaterialError::Registration);
        }
        let eligibility = self
            .eligibility
            .get(&issuance.node)
            .ok_or(MaterialError::Eligibility)?;
        if &eligibility.key != key
            || !eligibility.allow_public_control_identity
            || eligibility.disabled
            || !eligibility.validity.contains(now)
        {
            return Err(MaterialError::Eligibility);
        }
        Ok(())
    }
}

fn nonweak_key(bytes: &PublicKey) -> Option<VerifyingKey> {
    VerifyingKey::from_bytes(bytes)
        .ok()
        .filter(|key| !key.is_weak())
}

fn unique<K: Ord, V>(
    map: &mut BTreeMap<K, V>,
    key: K,
    value: V,
    error: MaterialError,
) -> Result<(), MaterialError> {
    use std::collections::btree_map::Entry;
    let Entry::Vacant(slot) = map.entry(key) else {
        return Err(error);
    };
    slot.insert(value);
    Ok(())
}
